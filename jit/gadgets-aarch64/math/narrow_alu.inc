# Part of math.S, which #includes it here: the byte and 16-bit ALU, SAHF and
# LAHF, fused compare-and-branch, and the four rounds that took instructions
# off the interpreter. Not assembled on its own: the pieces share math.S's
# macros, defined as it goes, and its AMD64_NF switch, so they are assembled in
# order as one file into libish_emu_math.

# =====================================================================================
# amd64 BYTE (8-bit) integer ALU on REGISTER operands (mod==3) -- the cc1 hot path.
# These were the top remaining C bridges for cc1 (op byte r/m8,imm8 = amd64_jit_reg_imm_op
# /modrm_imm; byte op r/m8,r8 = amd64_jit_reg_reg_op). All are CACHE-AWARE (no flush):
# they read the FULL 64-bit register (cache-aware via amd64_read_low_or_mem), operate on
# one byte, and write the full modified value back (amd64_write_low_or_mem size 64). This
# uniformly handles low bytes (AL-DIL, R8B-R15B) AND the legacy high bytes (AH/CH/DH/BH):
# gen.c passes a corrected register id plus a is_high flag (bit shift 0 or 8). Flags are
# computed at 8-bit width: SUB/CMP CF via the 0-255-operand borrow (cc), ADD CF via bit 8,
# OF by hand at bit 7, and ZF/SF/PF/AF via amd64_cached_set_addsub_flags with sign_bit=7
# (the same byte rule proven by gadget_amd64_imm_cmp8). Register map (non-prep gadgets, so
# x8-x17 are free except where the called macros clobber): x8=packed operand word (stable),
# x9=full dst reg, x10=rhs byte, x13=lhs byte, x14=CF, x15=result byte, x16=OF; the macros
# clobber x11/x12/x17. ADC/SBB (groups 2/3) keep bridging (rare in compiler code).

# Compute one byte ALU op. Reads: x8 bits0-3 = group (0=ADD,1=OR,4=AND,5=SUB,6=XOR,7=CMP),
# x13 = lhs byte (0-255), x10 = rhs byte (0-255). Produces: x15 = 8-bit result and sets the
# eager flags (addsub flags for ADD/SUB/CMP, logic flags for OR/AND/XOR). Does NOT write the
# result back to the register. Clobbers x11/x12/x14/x15/x16/x17 (x8/x9/x10/x13 preserved).
.macro amd64_byte_compute
    and  x12, x8, 0xf                /* group */
    cmp  x12, 1
    b.eq .Lbc_or_\@
    cmp  x12, 4
    b.eq .Lbc_and_\@
    cmp  x12, 6
    b.eq .Lbc_xor_\@
    cmp  x12, 0
    b.eq .Lbc_add_\@
    /* SUB (5) / CMP (7): 0-255 operands so the 32-bit borrow == the 8-bit borrow */
    subs w15, w13, w10
    cset w14, cc                     /* CF (borrow) */
    and  w15, w15, 0xff              /* 8-bit result */
    eor  w12, w13, w10               /* OF(sub) = (lhs^rhs) & (lhs^res) & 0x80 */
    eor  w17, w13, w15
    and  w12, w12, w17
    tst  w12, 0x80
    cset w16, ne
    amd64_cached_set_addsub_flags 7
    b    .Lbc_done_\@
.Lbc_add_\@:
    add  w15, w13, w10               /* 0-510 */
    ubfx w14, w15, 8, 1              /* CF = carry out of bit 7 */
    and  w15, w15, 0xff
    eor  w12, w13, w10               /* OF(add) = ~(lhs^rhs) & (lhs^res) & 0x80 */
    eor  w17, w13, w15
    bic  w12, w17, w12               /* (lhs^res) & ~(lhs^rhs) */
    tst  w12, 0x80
    cset w16, ne
    amd64_cached_set_addsub_flags 7
    b    .Lbc_done_\@
.Lbc_or_\@:  orr  w15, w13, w10
    b    .Lbc_logic_\@
.Lbc_and_\@: and  w15, w13, w10
    b    .Lbc_logic_\@
.Lbc_xor_\@: eor  w15, w13, w10
.Lbc_logic_\@:
    and  w15, w15, 0xff
    mov  x11, 8
    amd64_cached_set_logic_flags x15, x11
.Lbc_done_\@:
.endm

# Insert the 8-bit result (x15) into the full register value (x9) at the operand's byte
# offset (is_high at x8 bit 8 -> shift 0 or 8), preserving all other bits, then write the
# full value back cache-aware. dst register id at x8 bits 4-7. Clobbers x11/x12/x13/x15/x17.
.macro amd64_byte_writeback
    ubfx x11, x8, 8, 1               /* is_high */
    lsl  x11, x11, 3                 /* byte shift: 0 or 8 */
    mov  x12, 0xff
    lsl  x12, x12, x11               /* mask for the target byte */
    bic  x9, x9, x12                 /* clear target byte */
    lsl  x17, x15, x11               /* result << shift */
    and  x17, x17, x12
    orr  x9, x9, x17                 /* x9 = full reg with the byte replaced */
    ubfx x13, x8, 4, 4               /* dst register id */
    mov  x10, 64                     /* write_low_or_mem needs size in a register */
    amd64_write_low_or_mem x13, x9, x10
.endm

# byte op r/m8, imm8 (0x80 /0,/1,/4,/5,/6,/7), mod==3. Operands: packed(0)/imm(8).
# packed: group(0-3) | dst_id(4-7) | is_high(8).  gret 2.
.gadget amd64_byte_alu_reg_imm
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]
    and  w10, w10, 0xff              /* rhs = imm8 */
    ubfx x11, x8, 4, 4               /* dst id */
    amd64_read_low_or_mem x11, x9    /* x9 = full dst register */
    ubfx x11, x8, 8, 1               /* is_high */
    lsl  x11, x11, 3
    lsr  x13, x9, x11
    and  x13, x13, 0xff              /* lhs byte */
    amd64_byte_compute
    and  x12, x8, 0xf
    cmp  x12, 7                      /* CMP: flags only, no write */
    b.eq 1f
    amd64_byte_writeback
1:  gret 2

# byte op r/m8, r8 / r8, r/m8 (0x00/02/08/0a/20/22/28/2a/30/32/38/3a) + TEST r/m8,r8 (0x84),
# mod==3. gen.c resolves the direction to dst (lhs) and src (rhs). Operands: packed(0).
# packed: op(0-3) | dst_id(4-7) | dst_high(8) | src_id(9-12) | src_high(13) | nowrite(16).
# op uses the group code (0/1/4/5/6/7); TEST is encoded as op=4 (AND) with nowrite set. gret 1.
.gadget amd64_byte_alu_reg_reg
    ldr  x8, [_ip]
    ubfx x11, x8, 9, 4               /* src id */
    amd64_read_low_or_mem x11, x10   /* x10 = full src */
    ubfx x11, x8, 13, 1              /* src_high */
    lsl  x11, x11, 3
    lsr  x10, x10, x11
    and  x10, x10, 0xff              /* rhs byte */
    ubfx x11, x8, 4, 4               /* dst id */
    amd64_read_low_or_mem x11, x9    /* x9 = full dst */
    ubfx x11, x8, 8, 1               /* dst_high */
    lsl  x11, x11, 3
    lsr  x13, x9, x11
    and  x13, x13, 0xff              /* lhs byte */
    amd64_byte_compute
    and  x12, x8, 0xf
    cmp  x12, 7                      /* CMP: no write */
    b.eq 1f
    tbnz x8, 16, 1f                  /* TEST: no write */
    amd64_byte_writeback
1:  gret 1

# TEST r/m8, imm8 (0xf6 /0,/1), mod==3 -- the high-byte/r8-r15 case (low-byte regs are
# already handled natively by gadget_amd64_cached_test_reg_imm). AND, logic flags, no write.
# Operands: packed(0)/imm(8). packed: rm_id(0-3 corrected) | is_high(4). gret 2.
.gadget amd64_byte_test_imm_reg
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]
    and  w10, w10, 0xff
    ubfx x11, x8, 0, 4
    amd64_read_low_or_mem x11, x9
    ubfx x11, x8, 4, 1
    lsl  x11, x11, 3
    lsr  x13, x9, x11
    and  x13, x13, 0xff
    and  w15, w13, w10
    and  w15, w15, 0xff
    mov  x11, 8
    amd64_cached_set_logic_flags x15, x11
    gret_nomem 2

# NOT (0xf6 /2) / NEG (0xf6 /3) r/m8, mod==3. packed: rm_id(0-3) | is_high(4) | is_neg(5).
# NOT: result = ~src, no flags. NEG: result = 0 - src, sub flags (lhs=0, rhs=src). gret 1.
.gadget amd64_byte_grp3
    ldr  x8, [_ip]
    ubfx x11, x8, 0, 4
    amd64_read_low_or_mem x11, x9    /* x9 = full reg */
    ubfx x11, x8, 4, 1
    lsl  x11, x11, 3
    lsr  x13, x9, x11
    and  x13, x13, 0xff              /* src byte */
    tbnz x8, 5, .Lbg_neg
    mvn  w15, w13                    /* NOT: ~src */
    and  w15, w15, 0xff
    b    .Lbg_write
.Lbg_neg:
    neg  w15, w13                    /* NEG: 0 - src */
    and  w15, w15, 0xff
    mov  w10, w13                    /* rhs = src (for AF = 0^src^res bit4) */
    subs wzr, wzr, w13               /* CF: 0<src borrows */
    cset w14, cc                     /* CF = (src != 0) */
    and  w12, w13, w15               /* OF(sub,lhs=0) = (src & res) & 0x80 */
    tst  w12, 0x80
    cset w16, ne
    mov  x13, 0                      /* lhs = 0 for the macro's AF */
    amd64_cached_set_addsub_flags 7
.Lbg_write:
    /* writeback at the byte offset, preserving the rest of the register */
    ubfx x11, x8, 4, 1
    lsl  x11, x11, 3
    mov  x12, 0xff
    lsl  x12, x12, x11
    bic  x9, x9, x12
    lsl  x17, x15, x11
    and  x17, x17, x12
    orr  x9, x9, x17
    ubfx x13, x8, 0, 4
    mov  x10, 64
    amd64_write_low_or_mem x13, x9, x10
    gret 1

# NOT (0xf7 /2) / NEG (0xf7 /3) reg, 32/64-bit, mod==3 -- the wider siblings of
# amd64_byte_grp3 (the byte 0xf6 form). NOT = ~src (no flags); NEG = 0 - src with sub
# flags matching the interp amd64_set_sub_flags(0, src, res): CF=(src!=0), OF=(src&res)
# at the sign bit, ZF/SF/PF/AF via cached_set_addsub_flags (lhs=0, rhs=src). Cache-aware
# (read/write_low_or_mem). 16-bit + memory operands keep bridging. packed: rm(0-3) |
# is_neg(4). The 32-bit result is upper-zeroed (x86 32-bit ops clear bits 32-63).
.macro amd64_gen_negnot name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ubfx x11, x8, 0, 4               /* rm reg id */
    amd64_read_low_or_mem x11, x9    /* x9 = full reg */
.if \vbytes == 8
    mov  x13, x9                     /* src = full 64 */
    tbnz x8, 4, .Lnn_neg_\name
    mvn  x15, x13                    /* NOT: ~src */
    b    .Lnn_write_\name
.Lnn_neg_\name:
    neg  x15, x13                    /* NEG: 0 - src */
    mov  x10, x13                    /* rhs = src (for AF = 0^src^res bit4) */
    subs xzr, xzr, x13               /* CF = (src != 0) */
    cset w14, cc
    and  x12, x13, x15               /* OF(sub,lhs=0) = (src & res) & sign */
    tst  x12, (1 << 63)
    cset w16, ne
    mov  x13, 0                      /* lhs = 0 */
    amd64_cached_set_addsub_flags 63
.else
    mov  w13, w9                     /* src = low 32 */
    tbnz x8, 4, .Lnn_neg_\name
    mvn  w15, w13                    /* NOT (w-op zero-extends x15) */
    b    .Lnn_write_\name
.Lnn_neg_\name:
    neg  w15, w13                    /* NEG (w-op zero-extends x15) */
    mov  w10, w13                    /* rhs = src */
    subs wzr, wzr, w13               /* CF = (src != 0) */
    cset w14, cc
    and  w12, w13, w15               /* OF = (src & res) & sign */
    tst  w12, 0x80000000
    cset w16, ne
    mov  x13, 0                      /* lhs = 0 */
    amd64_cached_set_addsub_flags 31
.endif
.Lnn_write_\name:
    /* write the full result: 64-bit = the value; 32-bit = upper already zeroed */
    ubfx x13, x8, 0, 4
    mov  x10, 64
    amd64_write_low_or_mem x13, x15, x10
    gret_nomem 1
.endm
amd64_gen_negnot negnot32, 4
amd64_gen_negnot negnot64, 8

# =====================================================================================
# amd64 BYTE (8-bit) ALU on MEMORY operands (mod!=3) -- the other half of the cc1 byte
# hot path. TEST byte [mem],imm8 (0xf6 /0) was the #2 byte bridge (testb $imm,mem); the
# op byte [mem],imm8 (0x80 /0,/1,/4,/5,/6) RMW forms bridged via amd64_jit_modrm_imm.
# These reuse the proven TLB machinery (amd64_vmem_addr + vread_prep/vwrite_prep) and the
# 8-bit flag rule (amd64_cached_set_addsub_flags 7 / set_logic_flags), exactly like
# gadget_amd64_imm_cmp8 / gadget_amd64_opstore_arith. A 1-byte access never crosses a
# page. CMP (/7) stays on imm_cmp8; ADC/SBB (/2,/3) bridge.

# TEST byte [mem], imm8 (0xf6 /0,/1), mod!=3: AND for flags, no store, logic flag rule.
# Operands: meta(0)/disp(8)/next_ip(16)/imm(24). gret 4.
.gadget amd64_byte_test_imm_mem
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 1, byte_test_imm_mem
    ldrb w13, [x9]                   /* lhs = [mem] byte */
    ldr  x10, [_ip, 24]             /* imm */
    and  w15, w13, w10               /* AND (rhs already < 256 via imm8) */
    and  w15, w15, 0xff
    mov  x11, 8
    amd64_cached_set_logic_flags x15, x11
    gret 4
    amd64_vread_bullshit 1, byte_test_imm_mem

# op byte [mem], imm8 (0x80 /0,/1,/4,/5,/6 = ADD/OR/AND/SUB/XOR), mod!=3. RMW: vread the
# old byte, run amd64_byte_compute (group from x8 bits0-3 -- reloaded from the group
# operand), vwrite the result. Dual-prep on one address: guest addr stays in x0 across
# both preps, result -> x10 before the write (only x0-x13 survive a prep slow-path bl).
# Operands: meta(0)/disp(8)/next_ip(16)/imm(24)/group(32). gret 5.
.gadget amd64_byte_imm_mem
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep 1, byte_imm_mem_r
    ldrb w13, [x9]                   /* lhs = [mem] byte */
    ldr  x10, [_ip, 24]             /* rhs = imm8 */
    and  w10, w10, 0xff
    ldr  x8, [_ip, 32]              /* x8 = group (for amd64_byte_compute) */
    amd64_byte_compute               /* x15 = result byte + eager flags */
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep 1, byte_imm_mem_w
    strb w10, [x9]
    amd64_vwrite_done 1, byte_imm_mem_w
    gret 5
    amd64_vread_bullshit 1, byte_imm_mem_r
    amd64_vwrite_bullshit 1, byte_imm_mem_w

# =====================================================================================
# SAHF (0x9e) / LAHF (0x9f) -- AH<->flags. Neither was implemented in the amd64 engine
# (interp lacked case 0x9e/0x9f; the JIT had no gadget), so guest sahf/lahf SIGILL'd.
# Flush-style (gen.c flushes the reg cache first, like amd64_gen_rotate_count): operate
# on rax (regs[0]) and the eager flags (CPU_eflags sf/zf/af/pf bits + the CPU_cf byte)
# directly in CPU state. No memory access, no inline operands (gret 0).

# LAHF: AH = SF:ZF:0:AF:0:PF:1:CF (= the low byte of a collapsed EFLAGS). The amd64 ALU
# gadgets keep CPU_eflags' sf/zf/af/pf bits and the CPU_cf byte coherent (eager), so AH
# is (eflags & {sf,zf,af,pf}) | (CF<<0) | (1<<1). The flags themselves are unchanged.
.gadget amd64_lahf
    ldr  w8, [_cpu, CPU_eflags]
    mov  w12, (SF_FLAG | ZF_FLAG | AF_FLAG | PF_FLAG)   /* 0xd4 (not a valid AND imm) */
    and  w8, w8, w12
    ldrb w9, [_cpu, CPU_cf]
    and  w9, w9, 1
    orr  w8, w8, w9                  /* bit0 = CF */
    orr  w8, w8, 2                   /* bit1 = 1 (reserved, always reads as 1) */
    ldr  x10, [_cpu, CPU_amd64_regs] /* rax */
    bfi  x10, x8, 8, 8               /* AH = bits 8-15; rest of rax preserved */
    str  x10, [_cpu, CPU_amd64_regs]
    gret_nomem 0

# SAHF: load SF/ZF/AF/PF/CF from AH; OF (CPU_of + eflags bit 11) and the rest preserved.
# Clear flags_res so the eager bitfields stay authoritative (a prior bridged interp op
# may have left a lazy-flag valid bit set).
.gadget amd64_sahf
    ldr  x10, [_cpu, CPU_amd64_regs] /* rax */
    ubfx w8, w10, 8, 8               /* AH */
    and  w9, w8, 1
    strb w9, [_cpu, CPU_cf]          /* eager CF = AH bit0 */
    ldr  w11, [_cpu, CPU_eflags]
    mov  w12, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG)   /* 0xd5: bits 0,2,4,6,7 */
    bic  w11, w11, w12
    and  w8, w8, w12                 /* AH's bits {0,2,4,6,7} (CF also into eflags bit0) */
    orr  w11, w11, w8
    str  w11, [_cpu, CPU_eflags]
    strb wzr, [_cpu, CPU_flags_res]
    gret_nomem 0

# =====================================================================================
# amd64 16-bit (operand-size 0x66) integer ALU on REGISTER operands (mod==3). Previously
# every 16-bit ALU bridged: the native arith/logic reg gadgets gate on size 32/64 only,
# because their CF/OF come from the host's 32-bit ARM flags (wrong at width 16 -- CF is
# bit 16, OF is bit 15). This family computes the 16-bit flags by hand, exactly like the
# byte family but width 16 and with NO high-byte cases (16-bit regs are always the low 16
# of the register; the upper 48 bits are preserved on write). Memory operands still bridge
# (a 2-byte access can straddle a page, unlike the 1-byte forms). ADC/SBB (groups 2/3)
# still bridge. Register map mirrors the byte gadgets: x8=packed, x9=full dst, x10=rhs,
# x13=lhs, x15=result; the called flag macros clobber x11/x12/x14/x16/x17.

# Compute one 16-bit ALU op: x8 bits0-3=group (0=ADD,1=OR,4=AND,5=SUB,6=XOR,7=CMP),
# x13=lhs (0-65535), x10=rhs (0-65535) -> x15 = 16-bit result + eager flags. Does NOT
# write the result back. Clobbers x11/x12/x14/x15/x16/x17 (x8/x9/x10/x13 preserved).
.macro amd64_w16_compute
    and  x12, x8, 0xf
    cmp  x12, 1
    b.eq .Lwc_or_\@
    cmp  x12, 4
    b.eq .Lwc_and_\@
    cmp  x12, 6
    b.eq .Lwc_xor_\@
    cmp  x12, 0
    b.eq .Lwc_add_\@
    /* SUB (5) / CMP (7): 0-65535 operands so the 32-bit borrow == the 16-bit borrow */
    subs w15, w13, w10
    cset w14, cc                     /* CF (borrow) */
    and  w15, w15, 0xffff
    eor  w12, w13, w10               /* OF(sub) = (lhs^rhs) & (lhs^res) & 0x8000 */
    eor  w17, w13, w15
    and  w12, w12, w17
    tst  w12, 0x8000
    cset w16, ne
    amd64_cached_set_addsub_flags 15
    b    .Lwc_done_\@
.Lwc_add_\@:
    add  w15, w13, w10               /* 0-131070 */
    ubfx w14, w15, 16, 1             /* CF = carry out of bit 15 */
    and  w15, w15, 0xffff
    eor  w12, w13, w10               /* OF(add) = ~(lhs^rhs) & (lhs^res) & 0x8000 */
    eor  w17, w13, w15
    bic  w12, w17, w12
    tst  w12, 0x8000
    cset w16, ne
    amd64_cached_set_addsub_flags 15
    b    .Lwc_done_\@
.Lwc_or_\@:  orr  w15, w13, w10
    b    .Lwc_logic_\@
.Lwc_and_\@: and  w15, w13, w10
    b    .Lwc_logic_\@
.Lwc_xor_\@: eor  w15, w13, w10
.Lwc_logic_\@:
    and  w15, w15, 0xffff
    mov  x11, 16
    amd64_cached_set_logic_flags x15, x11
.Lwc_done_\@:
.endm

# op r/m16, imm16 (0x81 /0,1,4,5,6,7) or imm8-sign-extended (0x83), mod==3. gen.c puts the
# (already sign-extended for 0x83) immediate in operand 8. packed: group(0-3) | dst_id(4-7).
.gadget amd64_w16_alu_reg_imm
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]
    and  w10, w10, 0xffff            /* rhs = imm (low 16) */
    ubfx x11, x8, 4, 4               /* dst id */
    amd64_read_low_or_mem x11, x9    /* x9 = full dst register */
    and  x13, x9, 0xffff             /* lhs = low 16 */
    amd64_w16_compute
    and  x12, x8, 0xf
    cmp  x12, 7                      /* CMP: flags only, no write */
    b.eq 1f
    bfi  x9, x15, 0, 16              /* replace low 16, preserve upper 48 */
    ubfx x13, x8, 4, 4
    mov  x10, 64
    amd64_write_low_or_mem x13, x9, x10
1:  gret 2

# op r/m16,r16 + r16,r/m16 (0x01/03/09/0b/21/23/29/2b/31/33/39/3b) + TEST r/m16,r16 (0x85),
# mod==3. gen.c resolves direction to dst (lhs) and src (rhs). packed: op(0-3) | dst_id(4-7)
# | src_id(8-11) | nowrite(12). TEST encodes op=4 (AND) with nowrite set.
.gadget amd64_w16_alu_reg_reg
    ldr  x8, [_ip]
    ubfx x11, x8, 8, 4               /* src id */
    amd64_read_low_or_mem x11, x10
    and  x10, x10, 0xffff            /* rhs = src low 16 */
    ubfx x11, x8, 4, 4               /* dst id */
    amd64_read_low_or_mem x11, x9
    and  x13, x9, 0xffff             /* lhs = dst low 16 */
    amd64_w16_compute
    and  x12, x8, 0xf
    cmp  x12, 7                      /* CMP: no write */
    b.eq 1f
    tbnz x8, 12, 1f                  /* TEST: no write (unused -- gen.c routes only arith) */
    bfi  x9, x15, 0, 16
    ubfx x13, x8, 4, 4
    mov  x10, 64
    amd64_write_low_or_mem x13, x9, x10
1:  gret 1

# ---- SSE FP long-tail: the ops a compiled double/float hot loop actually
# emits, previously all routed through the amd64_jit_0f_vec_rm interpreter
# bridge (a matmul benchmark spent its whole life there — one bridge round
# trip per arithmetic instruction). Same conventions as the vector move
# gadgets above: mem forms use [gadget][meta][disp][next_ip] with the xmm
# register id in meta bits 8-11 and fault restart via next_ip; reg forms
# use [gadget][rm | reg<<4]. NEON d/s/q scratch regs are caller-saved,
# loaded fresh, and dead after gret.

# Packed 128-bit arithmetic, reg-reg: dst = dst OP src, lane-wise.
# x86 MIN/MAX (SSE minsd/maxsd/minss/maxss/minp*/maxp*) are not IEEE minNum
# and not arm64's fmin/fmax: MIN is `dst < src ? dst : src` and MAX
# `dst > src ? dst : src`, so when either operand is a NaN, or the two compare
# equal (+0 and -0), the result is the SOURCE, bit for bit -- a signalling NaN
# source comes back unquieted. fmin/fmax quiet NaNs and order -0 below +0, and
# 29 of 64 special-value pairs differed from the interpreter (2026-10-04).
# fcmp sets mi/gt only for an ordered strict comparison, which is exactly the
# rule. Scalar: \d = \a OP \b. fcmpe, the signalling compare: MIN/MAX raise
# Invalid for a NaN operand, quiet or signalling, and fcmp would raise it only
# for a signalling one. (fcmgt, below, signals the same way.)
.macro x86min d, a, b
    fcmpe \a, \b
    fcsel \d, \a, \b, mi
.endm
.macro x86max d, a, b
    fcmpe \a, \b
    fcsel \d, \a, \b, gt
.endm

# Packed: per lane, the same rule through a compare mask (fcmgt is false for
# an unordered lane, which then takes the source).
.macro amd64_x86_minmax_v kind, arr
    .ifc \kind,min
        fcmgt v2.\arr, v1.\arr, v0.\arr
    .else
        fcmgt v2.\arr, v0.\arr, v1.\arr
    .endif
    bsl v2.16b, v0.16b, v1.16b
    mov v0.16b, v2.16b
.endm

# Scalar square root (F2 0F 51 sqrtsd, F3 0F 51 sqrtss): dst's low lane =
# sqrt(src's low lane), the rest of dst preserved. fsqrt is IEEE correctly
# rounded, as SSE's sqrt is, so results match the interpreter bit for bit
# (checked by tests/manual/x86/amd64_sqrt_scalar.c). The path it replaces
# was the interpreter: sqrtsd had no translation, so a hot loop with one in
# it left the JIT, failed a compile at it and was interpreted every
# iteration (2026-10-04: an n-body double loop ran 52x slower on the amd64
# guest than on arm64, all of it amd64_step_to_interrupt).
# The one place fsqrt and SSE differ is the invalid case, a negative non-zero
# input: SSE returns its "indefinite" QNaN, sign bit SET (fff8000000000000 /
# ffc00000), arm64 its default NaN with the sign clear. amd64_sqrt_fix
# substitutes the x86 value; fcmp against 0.0 sets N only for an ordered
# less-than, so -0 (sqrt is -0) and NaN inputs (quieted and propagated, the
# same on both) go to fsqrt untouched. \ind is the indefinite's top 16 bits.
# fsqrt runs in every case, the invalid one included: it is what raises the
# host's Invalid Operation flag, which the guest's MXCSR.IE is made from
# (sqrt(-1.0) has to report FE_INVALID -- fp_env checks it). Only the result's
# value is then replaced.
.macro amd64_sqrt_fix r, ldrr, ind, ind_shift
    fsqrt \r\()0, \r\()1
    fcmp \r\()1, #0.0
    b.pl 2f
    movz \ldrr\()12, \ind, lsl \ind_shift
    fmov \r\()0, \ldrr\()12
2:
.endm
# movhpd/movhps xmm, m64 (0F 16, mod!=3): HIGH lane = m64, low preserved.
# movhpd/movhps m64, xmm (0F 17): store the HIGH lane.
# movlpd/movlps xmm, m64 (0F 12, mod!=3): LOW lane = m64, high preserved
# (unlike movsd-load, which zeroes). 0F 13 stores the low lane.
# ---- Fused cmp/test + jcc ------------------------------------------------
#
# One gadget replacing the [sub32/and32 op][jmp_<cond>] pair that gen.c
# emits for a 32-bit cmp/test immediately followed by a jcc (gen.c's
# gen_try_fuse_jcc rewrites the op gadget in place; the branch then tests
# LIVE host flags instead of re-deriving the condition from the lazy
# CPU_res/CPU_cf/CPU_of state that do_jump reads).
#
# Contract (matches the unfused pair exactly):
#  - The full lazy-flag state is still deposited via the same do_op guts
#    (op1/op2+AF_OPS, eager CF/OF, res+ZF/SF/PF_RES): one x86 cmp can feed
#    MULTIPLE jcc (cmp; je; jl), and the second jcc lands in the
#    fall-through block reading CPU state. Anything after do_op here must
#    not clobber NZCV (cset/strb/str/ldr/orr don't; movs/uxts at size 32
#    are plain mov).
#  - Stream layout mirrors the unfused forms: reg form [gadget][to][else],
#    imm/mem forms [gadget][imm-or-orig_ip][to][else]; taken target first,
#    exactly like jmp_<cond>, so JN_REL's swapped-target negation and the
#    frontend's jump_ip chaining/patching work unchanged.
#  - sub family host-cond mapping is the AArch64 unsigned/signed compare
#    correspondence (x86 CF = borrow = host C clear).
#  - and (test) family: x86 test sets CF=OF=0, so the branch re-tests the
#    result with tst (Z/N live, C=V=0). Only conditions expressible under
#    C=V=0 are stamped; jb/jae/jo/jno/jp after test stay unfused (gen.c
#    finds a NULL array slot and declines).
#  - p (parity) has no host flag: never stamped, never fused.

.macro fused_jcc_tail bcond, off
    b\bcond 1f
    ldr _ip, [_ip, \off+8]
    chain_ip
1:
    ldr _ip, [_ip, \off]
    chain_ip
.endm

.macro fused_flagop_reg name, armop, cond, bcond, reg, hostreg, retest
    .gadget fused_\name\()32_\cond\()_reg_\reg
        do_op \armop, 32, \hostreg
        .ifnb \retest
            tst _tmp, _tmp
        .endif
        fused_jcc_tail \bcond, 0
.endm

.macro fused_flagop_family name, armop, cond, bcond, retest
    .gadget fused_\name\()32_\cond\()_imm
        ldr w8, [_ip]
        do_op \armop, 32, w8
        .ifnb \retest
            tst _tmp, _tmp
        .endif
        fused_jcc_tail \bcond, 8
    fused_flagop_reg \name, \armop, \cond, \bcond, a, eax, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, c, ecx, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, d, edx, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, b, ebx, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, sp, esp, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, bp, ebp, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, si, esi, \retest
    fused_flagop_reg \name, \armop, \cond, \bcond, di, edi, \retest
    .gadget fused_\name\()32_\cond\()_mem
        read_prep 32, fused_\name\()32_\cond\()_mem
        ldr w8, [_xaddr]
        do_op \armop, 32, w8
        .ifnb \retest
            tst _tmp, _tmp
        .endif
        fused_jcc_tail \bcond, 8
        read_bullshit 32, fused_\name\()32_\cond\()_mem
.endm

fused_flagop_family cmp, sub, o, vs
fused_flagop_family cmp, sub, c, cc
fused_flagop_family cmp, sub, z, eq
fused_flagop_family cmp, sub, cz, ls
fused_flagop_family cmp, sub, s, mi
fused_flagop_family cmp, sub, sxo, lt
fused_flagop_family cmp, sub, sxoz, le

fused_flagop_family test, and, z, eq, retest
fused_flagop_family test, and, cz, eq, retest
fused_flagop_family test, and, s, mi, retest
fused_flagop_family test, and, sxo, mi, retest
fused_flagop_family test, and, sxoz, le, retest

# cond-major [cond_count][arg_count] arrays, same arg layout as the op
# gadget tables; missing entries (parity, and-family jb/jae/jo, addr)
# resolve to 0 and gen.c declines the fusion.
# (COND_LIST lives in control.S, a different translation unit -- an
# unexpanded name here would silently produce an 11-entry all-zero array
# that gen.c indexes out of bounds, so define it locally, same order.)
#define COND_LIST o,c,z,cz,s,p,sxo,sxoz
_gadget_array_start fused_cmp32
    .irp cond, COND_LIST
        gadgets fused_cmp32_\cond, GADGET_LIST
    .endr
    .popsection
_gadget_array_start fused_test32
    .irp cond, COND_LIST
        gadgets fused_test32_\cond, GADGET_LIST
    .endr
    .popsection

# ---- 32-bit cmp/test reg,reg + jcc in ONE gadget ----------------------------
#
#     [load32_reg_<dst>][fused_cmp32_<cond>_reg_<src>][to][else]   2 dispatches
#     [fused_cmp32rr_<cond>_<dst>_<src>][to][else]                 1
#
# gen_try_fuse_jcc rewrites the pair when the cmp/test was register against
# register (it knows the load is that instruction's own: gen.c records where
# the CMP/TEST began). The body is the fused_flagop_reg one with the
# destination moved into _tmp first, as load32_reg did, so the lazy flags and
# the branch are identical. Stamped only for the conditions that occur after
# a register compare in practice: cmp with c/z/cz/s/sxo/sxoz (unsigned and
# signed loops), test with z (test r,r + je/jne). 7-Zip: cmp reg,reg is 2.6%
# of i386 instructions, 1.6% of them cmp+jae alone (2026-10-04). A missing
# combination is a 0 slot, and gen.c keeps the two-gadget form.
.macro fused_flagop_rr name, armop, cond, bcond, retest, dst_name, dst, src_name, src
    .gadget fused_\name\()32rr_\cond\()_\dst_name\()_\src_name
        mov _tmp, \dst
        do_op \armop, 32, \src
        .ifnb \retest
            tst _tmp, _tmp
        .endif
        fused_jcc_tail \bcond, 0
.endm
.macro fused_flagop_rr_family name, armop, cond, bcond, retest
    .macro ffrr_row dst_name, dst
        .macro ffrr_col src_name, src
            fused_flagop_rr \name, \armop, \cond, \bcond, \retest, \dst_name, \dst, \src_name, \src
        .endm
        .each_reg ffrr_col
        .purgem ffrr_col
    .endm
    .each_reg ffrr_row
    .purgem ffrr_row
.endm
fused_flagop_rr_family cmp, sub, c, cc
fused_flagop_rr_family cmp, sub, z, eq
fused_flagop_rr_family cmp, sub, cz, ls
fused_flagop_rr_family cmp, sub, s, mi
fused_flagop_rr_family cmp, sub, sxo, lt
fused_flagop_rr_family cmp, sub, sxoz, le
fused_flagop_rr_family test, and, z, eq, retest
.purgem fused_flagop_rr_family
.purgem fused_flagop_rr

# [cond][dst * 8 + src], COND_LIST order (o,c,z,cz,s,p,sxo,sxoz), REG_LIST order
# for both registers; an unstamped combination is 0.
.macro ffrr_quad name, cond, dst, src
    .ifndef NAME(gadget_fused_\name\()32rr_\cond\()_\dst\()_\src)
        .set NAME(gadget_fused_\name\()32rr_\cond\()_\dst\()_\src), 0
    .endif
    .quad NAME(gadget_fused_\name\()32rr_\cond\()_\dst\()_\src)
.endm
.macro ffrr_table name
    .global.name fused_\name\()32rr_gadgets
.endm
.pushsection_rodata
.irp name, cmp,test
    ffrr_table \name
    .irp cond, COND_LIST
        .irp dst, REG_LIST
            .irp src, REG_LIST
                ffrr_quad \name, \cond, \dst, \src
            .endr
        .endr
    .endr
.endr
.popsection
.purgem ffrr_quad
.purgem ffrr_table

# ---- 8-bit cmp/test + jcc -------------------------------------------------
#
# The same fusion for byte compares (gzip's match loop is 4% `cmpb reg,mem`
# alone). The 8-bit do_op leaves no usable host flags -- do_add works on
# sign-extended values to find OF -- so after it deposits the lazy state the
# gadget re-derives NZCV for the branch: for cmp, a native compare of the two
# bytes shifted into the top of a word (a = result + b; (a<<24) - (b<<24) sets
# N Z C V exactly as the x86 8-bit subtract does), for test, tst of the
# shifted result (C = V = 0, as x86 test leaves them). The source is intact
# after do_op (do_add writes only its destination).
#
# Register sources: al/cl/dl/bl only. At size 8, reg_sp..reg_di name the
# high bytes ah/ch/dh/bh (do_hi_op); those slots stay 0 and gen.c declines.
.macro fused_flagop8_retest kind, arg
    .ifc \kind,cmp
        add w9, _tmp, \arg
        lsl w9, w9, 24
        cmp w9, \arg, lsl 24
    .else
        lsl w9, _tmp, 24
        tst w9, w9
    .endif
.endm

.macro fused_flagop8_reg name, armop, cond, bcond, reg, hostreg
    .gadget fused_\name\()8_\cond\()_reg_\reg
        do_op \armop, 8, \hostreg
        fused_flagop8_retest \name, \hostreg
        fused_jcc_tail \bcond, 0
.endm

.macro fused_flagop8_family name, armop, cond, bcond
    .gadget fused_\name\()8_\cond\()_imm
        ldrb w8, [_ip]
        do_op \armop, 8, w8
        fused_flagop8_retest \name, w8
        fused_jcc_tail \bcond, 8
    fused_flagop8_reg \name, \armop, \cond, \bcond, a, eax
    fused_flagop8_reg \name, \armop, \cond, \bcond, c, ecx
    fused_flagop8_reg \name, \armop, \cond, \bcond, d, edx
    fused_flagop8_reg \name, \armop, \cond, \bcond, b, ebx
    .gadget fused_\name\()8_\cond\()_mem
        read_prep 8, fused_\name\()8_\cond\()_mem
        ldrb w8, [_xaddr]
        do_op \armop, 8, w8
        fused_flagop8_retest \name, w8
        fused_jcc_tail \bcond, 8
        read_bullshit 8, fused_\name\()8_\cond\()_mem
.endm

fused_flagop8_family cmp, sub, o, vs
fused_flagop8_family cmp, sub, c, cc
fused_flagop8_family cmp, sub, z, eq
fused_flagop8_family cmp, sub, cz, ls
fused_flagop8_family cmp, sub, s, mi
fused_flagop8_family cmp, sub, sxo, lt
fused_flagop8_family cmp, sub, sxoz, le

fused_flagop8_family test, and, z, eq
fused_flagop8_family test, and, cz, eq
fused_flagop8_family test, and, s, mi
fused_flagop8_family test, and, sxo, mi
fused_flagop8_family test, and, sxoz, le

_gadget_array_start fused_cmp8
    .irp cond, COND_LIST
        gadgets fused_cmp8_\cond, GADGET_LIST
    .endr
    .popsection
_gadget_array_start fused_test8
    .irp cond, COND_LIST
        gadgets fused_test8_\cond, GADGET_LIST
    .endr
    .popsection

# ---- amd64 fused cmp + jcc -----------------------------------------------
#
# Twins of amd64_cached_arith_reg_imm (op==7) / amd64_cached_arith_reg_reg
# (opcode 0x38-0x3b) that branch instead of falling through to the next
# dispatch: gen.c's amd64 jcc emitter rewrites the cmp gadget in place
# (jit/gen.c gen_amd64_try_fuse_jcc) when the jcc immediately follows.
# The full EAGER flag state is still deposited via the same
# amd64_cached_set_addsub_flags (later blocks re-read eflags), which
# clobbers NZCV -- so the tail tests the still-live cf (w14), of (w16)
# and result (x15, upper bits clean in the 32-bit path) instead of host
# flags. Stream: [gadget][packed]([imm])[taken][else]; the gadget loads the
# chosen word into _ip and chains (amd64_chain_ip) exactly like
# amd64_jcc_<cond>, so a fused tail chains (or exits) on the same terms as
# an unfused one. Parity has no cheap live-register form and is never fused
# (NULL table slot in gen.c).

.macro amd64_fused_cc_tail cond, sbit, toff
    .ifc \cond,o
        cbnz w16, 8101f
    .endif
    .ifc \cond,c
        cbnz w14, 8101f
    .endif
    .ifc \cond,z
        cbz x15, 8101f
    .endif
    .ifc \cond,cz
        cbnz w14, 8101f
        cbz x15, 8101f
    .endif
    .ifc \cond,s
        tbnz x15, \sbit, 8101f
    .endif
    .ifc \cond,sxo
        ubfx x12, x15, \sbit, 1
        cmp w12, w16
        b.ne 8101f
    .endif
    .ifc \cond,sxoz
        cbz x15, 8101f
        ubfx x12, x15, \sbit, 1
        cmp w12, w16
        b.ne 8101f
    .endif
    ldr _ip, [_ip, \toff+8]
    b 8102f
8101:
    ldr _ip, [_ip, \toff]
8102:
    amd64_chain_ip
.endm

.macro amd64_fused_cmp_ri cond
    .gadget amd64_fused_cmp_ri_\cond
        ldr x8, [_ip]
        ldr x10, [_ip, 8]
        ubfx x11, x8, 12, 4
        ubfx x12, x8, 16, 7
        amd64_cached_read x11, x13
        cmp x12, 64
        b.eq 8103f
        mov w13, w13
        mov w10, w10
        subs w15, w13, w10
        cset w14, cc
        cset w16, vs
        mov w15, w15
        amd64_cached_set_addsub_flags 31
        amd64_fused_cc_tail \cond, 31, 16
8103:
        subs x15, x13, x10
        cset w14, cc
        cset w16, vs
        amd64_cached_set_addsub_flags 63
        amd64_fused_cc_tail \cond, 63, 16
.endm

.macro amd64_fused_cmp_rr cond
    .gadget amd64_fused_cmp_rr_\cond
        ldr x8, [_ip]
        and x9, x8, 0xff
        ubfx x10, x8, 8, 4
        ubfx x11, x8, 12, 4
        ubfx x12, x8, 16, 7
        mov x0, x12
        tst x9, 2
        b.ne 8104f
        amd64_cached_read x11, x13
        amd64_cached_read x10, x10
        b 8105f
8104:
        amd64_cached_read x10, x13
        amd64_cached_read x11, x10
8105:
        cmp x0, 64
        b.eq 8106f
        mov w13, w13
        mov w10, w10
        subs w15, w13, w10
        cset w14, cc
        cset w16, vs
        mov w15, w15
        amd64_cached_set_addsub_flags 31
        amd64_fused_cc_tail \cond, 31, 8
8106:
        subs x15, x13, x10
        cset w14, cc
        cset w16, vs
        amd64_cached_set_addsub_flags 63
        amd64_fused_cc_tail \cond, 63, 8
.endm

.irp cond, o,c,z,cz,s,sxo,sxoz
    amd64_fused_cmp_ri \cond
    amd64_fused_cmp_rr \cond
.endr

# ===========================================================================
# Byte family, bit scan, and memory-source multiply -- the last interpreter
# bridges in compiler code (cc1: `shr al,imm`, `cmp [mem],r8`, `and r8,[mem]`,
# `bsr`, `imul reg,[mem]`).
#
# Byte-register operands live inside the 64-bit slots of cpu->amd64_regs: the
# low byte of regs[r] for AL/CL/DL/BL, SPL..DIL (REX present) and R8B..R15B, and
# BYTE 1 of regs[r-4] for AH/CH/DH/BH (no REX, rm/reg 4-7). gen.c resolves the
# slot and passes a "high" bit; the gadget forms the byte pointer with one add.
# Everything here is flush style: the register cache is flushed (and
# invalidated) before these run, so cpu->amd64_regs is authoritative and every
# write goes there. Nothing below touches x20-x27.
# ===========================================================================

# SHL/SHR/SAR r/m8 by 1 (0xd0), CL (0xd2) or imm8 (0xc0), mod==3.
# Operand: packed(0) = slot(0-3) | group(4-7: 4 shl / 5 shr / 7 sar) | count(8-15)
#   | is_high(16) | use_cl(17). The count is masked by 31 for every operand size,
# as the hardware does; a zero count leaves the flags alone. CF is the last bit
# shifted out (0 once the count exceeds the width), OF is defined for count 1
# only (SHL: bit7(res)^CF, SHR: sign of the source, SAR: 0), ZF/SF/PF come from
# the 8-bit result via amd64_cached_set_shift_flags 7. gret 1.
.gadget amd64_shift8
    ldr  x8, [_ip]
    and  x11, x8, 0xf                /* slot */
    ubfx x9, x8, 4, 4                /* group */
    ubfx x10, x8, 8, 8               /* count: imm8, or the literal 1 */
    add  x13, _cpu, CPU_amd64_regs
    tbz  x8, 17, 1f
    ldrb w10, [x13, 8]               /* CL = low byte of regs[rcx] */
1:  add  x11, x13, x11, lsl 3        /* &regs[slot] */
    tbz  x8, 16, 2f
    add  x11, x11, 1                 /* AH/CH/DH/BH: byte 1 of the slot */
2:  and  x10, x10, 31
    cbz  x10, 9f
    ldrb w13, [x11]                  /* operand byte, zero-extended */
    cmp  x9, 4
    b.eq 3f
    cmp  x9, 5
    b.eq 4f
    sxtb w13, w13                    /* SAR: shift the sign-extended value */
    asr  w15, w13, w10
    sub  w12, w10, 1
    lsr  w14, w13, w12               /* CF = bit (count-1) of the source */
    b    5f
3:  lsl  w15, w13, w10               /* SHL */
    mov  w12, 8
    sub  w12, w12, w10
    lsr  w14, w13, w12               /* CF = bit (8-count) of the source; 0 past 8 */
    b    5f
4:  lsr  w15, w13, w10               /* SHR */
    sub  w12, w10, 1
    lsr  w14, w13, w12               /* CF = bit (count-1) of the source */
5:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 6f
    cmp  x9, 4
    b.eq 7f
    cmp  x9, 5
    b.eq 8f
    b    6f                          /* SAR: OF = 0 */
7:  lsr  w16, w15, 7                 /* SHL: OF = bit7(res) ^ CF */
    and  w16, w16, 1
    eor  w16, w16, w14
    b    6f
8:  lsr  w16, w13, 7                 /* SHR: OF = sign of the source */
6:  and  w15, w15, 0xff
    strb w15, [x11]
    amd64_cached_set_shift_flags 7
9:  gret_nomem 1

# <alu> r8, r/m8 (0x02/0a/22/2a/32/3a), mod!=3: register destination, memory
# source. Memory is read-only here, so no write prep and nothing to undo.
# Operands: [meta][disp][next_ip][packed], packed = group(0-3) | slot(4-7) |
# is_high(8). CMP (group 7) sets flags and skips the write. gret 4.
.gadget amd64_byte_alu_regmem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 1, byte_alu_regmem
    ldrb w10, [x9]                   /* rhs = [mem] */
    ldr  x8, [_ip, 24]               /* packed (vread_prep clobbered x8) */
    ubfx x11, x8, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    add  x9, x14, x11, lsl 3         /* x9 = &regs[slot]; byte_compute keeps x9 */
    tbz  x8, 8, 1f
    add  x9, x9, 1
1:  ldrb w13, [x9]                   /* lhs = destination byte */
    amd64_byte_compute
    and  x12, x8, 0xf
    cmp  x12, 7
    b.eq 2f
    strb w15, [x9]
2:  gret 4
    amd64_vread_bullshit 1, byte_alu_regmem

# CMP r/m8, r8 (0x38) and TEST r/m8, r8 (0x84), mod!=3: the memory operand is
# the lhs and nothing is written, so this is the read path -- a CMP against a
# read-only page must not fault as a write. packed = group(0-3: 7 cmp / 4 test)
# | slot(4-7) | is_high(8). gret 4.
.gadget amd64_byte_cmp_memreg
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 1, byte_cmp_memreg
    ldrb w13, [x9]                   /* lhs = [mem] */
    ldr  x8, [_ip, 24]
    ubfx x11, x8, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    add  x9, x14, x11, lsl 3
    tbz  x8, 8, 1f
    add  x9, x9, 1
1:  ldrb w10, [x9]                   /* rhs = register byte */
    amd64_byte_compute               /* flags only; the result is dropped */
    gret 4
    amd64_vread_bullshit 1, byte_cmp_memreg

# <alu> r/m8, r8 (0x00/08/20/28/30), mod!=3: memory destination, read-modify-
# write in the dual-prep frame of amd64_gen_imm_arith (guest address in x0
# across both preps, result in x10 across the write prep). gen.c keeps LOCKed
# byte RMW on the helper, which does a host atomic. packed = group(0-3) |
# slot(4-7) | is_high(8). gret 4.
.gadget amd64_byte_alu_memreg
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    mov  x0, x9                      /* guest addr survives both preps */
    amd64_vread_prep 1, byte_alu_memreg_r
    ldrb w13, [x9]                   /* lhs = [mem] */
    ldr  x8, [_ip, 24]
    ubfx x11, x8, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    add  x9, x14, x11, lsl 3
    tbz  x8, 8, 1f
    add  x9, x9, 1
1:  ldrb w10, [x9]                   /* rhs = register byte */
    amd64_byte_compute
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0
    amd64_vwrite_prep 1, byte_alu_memreg_w
    strb w10, [x9]
    amd64_vwrite_done 1, byte_alu_memreg_w
    gret 4
    amd64_vread_bullshit 1, byte_alu_memreg_r
    amd64_vwrite_bullshit 1, byte_alu_memreg_w

# BSF (0F BC) / BSR (0F BD) r, r/m, 16/32/64, and with a REP prefix TZCNT / LZCNT.
# Body inputs: x10 = source (zero-extended to 64), x12 = dst slot, x8 bit 16
# = reverse (BSR/LZCNT), bit 17 = 64-bit, bit 18 = count zeroes (TZCNT/LZCNT),
# bit 19 = 16-bit (the result goes into the low word only).
# BSF/BSR: a zero source sets ZF and leaves the destination alone, as the
# interpreter does; otherwise ZF is cleared and the destination gets the bit
# index. TZCNT/LZCNT: CF = (source == 0), the result is the operand size for a
# zero source or the count otherwise, ZF = (result == 0), destination always
# written. Nothing else is touched (architecturally undefined). ZF/CF go into
# eflags (and the CF byte); the lazy ZF bit is cleared.
.macro amd64_bitscan_body
    ldrb w11, [_cpu, CPU_flags_res]
    bic  w11, w11, ZF_RES
    strb w11, [_cpu, CPU_flags_res]
    ldr  w17, [_cpu, CPU_eflags]
    tbnz x8, 18, .Lbs_cz_\@
    cbnz x10, .Lbs_nonzero_\@
    orr  w17, w17, ZF_FLAG
    str  w17, [_cpu, CPU_eflags]
    b    .Lbs_done_\@
.Lbs_nonzero_\@:
    bic  w17, w17, ZF_FLAG
    str  w17, [_cpu, CPU_eflags]
    tbnz x8, 16, .Lbs_bsr_\@
    rbit x15, x10                    /* BSF: index of the lowest set bit */
    clz  x15, x15
    b    .Lbs_store_\@
.Lbs_bsr_\@:
    clz  x15, x10                    /* BSR: 63 - clz (31 - clz32 once zero-extended) */
    mov  x16, 63
    sub  x15, x16, x15
.Lbs_store_\@:
    add  x14, _cpu, CPU_amd64_regs
    tbz  x8, 19, .Lbs_store_wide_\@
    ldr  x16, [x14, x12, lsl 3]
    bfi  x16, x15, 0, 16
    mov  x15, x16
.Lbs_store_wide_\@:
    str  x15, [x14, x12, lsl 3]
    b    .Lbs_done_\@
.Lbs_cz_\@:
    mov  x16, 32
    tbz  x8, 19, .Lbs_cz_not16_\@
    mov  x16, 16
.Lbs_cz_not16_\@:
    tbz  x8, 17, .Lbs_cz_sized_\@
    mov  x16, 64
.Lbs_cz_sized_\@:
    cbz  x10, .Lbs_cz_zero_\@
    tbnz x8, 16, .Lbs_lz_\@
    rbit x15, x10                    /* TZCNT */
    clz  x15, x15
    b    .Lbs_cz_res_\@
.Lbs_lz_\@:
    clz  x15, x10                    /* LZCNT: leading zeros within the operand */
    sub  x15, x15, 64
    add  x15, x15, x16
    b    .Lbs_cz_res_\@
.Lbs_cz_zero_\@:
    mov  x15, x16                    /* zero source: the operand size */
.Lbs_cz_res_\@:
    cmp  x10, 0
    cset w14, eq                     /* CF = source == 0 */
    strb w14, [_cpu, CPU_cf]
    bic  w17, w17, 1                 /* 0x41 is not a logical immediate: two steps */
    bic  w17, w17, ZF_FLAG
    orr  w17, w17, w14
    cmp  x15, 0
    cset w14, eq                     /* ZF = result == 0 */
    orr  w17, w17, w14, lsl 6
    str  w17, [_cpu, CPU_eflags]
    b    .Lbs_store_\@
.Lbs_done_\@:
.endm

# Register source. packed(0) = src(0-3) | dst(4-7) | is_bsr(16) | is64(17) | cz(18) |
# is16(19). gret 1.
.gadget amd64_bitscan_reg
    ldr  x8, [_ip]
    and  x11, x8, 0xf
    ubfx x12, x8, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x11, lsl 3]
    tbnz x8, 17, 5f
    mov  w10, w10                    /* 32-bit source */
    tbz  x8, 19, 5f
    and  x10, x10, 0xffff            /* 16-bit source */
5:  amd64_bitscan_body
    gret_nomem 1

# Memory source. Operands: [meta][disp][next_ip][packed], packed = dst(4-7) |
# is_bsr(16) | cz(18); the width is the gadget's (bit 17 set here). gret 4.
.macro amd64_gen_bitscan_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w10, [x9]
.elseif \vbytes == 4
    ldr  w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  x8, [_ip, 24]
.if \vbytes == 8
    orr  x8, x8, (1 << 17)
.elseif \vbytes == 2
    orr  x8, x8, (1 << 19)
.endif
    ubfx x12, x8, 4, 4
    amd64_bitscan_body
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_bitscan_mem bitscan_mem16, 2
amd64_gen_bitscan_mem bitscan_mem32, 4
amd64_gen_bitscan_mem bitscan_mem64, 8

# POPCNT r, r/m (F3 0F B8), 16/32/64. Body inputs: x10 = the source, zero-
# extended from its size; x12 = the destination slot; x8 bits 8-9 = the size
# (1 = 16, 2 = 32, 3 = 64). CF, OF, SF, AF and PF clear, ZF = (source == 0);
# the lazy bits are cleared. A 16-bit destination keeps bits 16-63, a 32-bit
# one is zero-extended. No scalar popcount on aarch64: v0 is free scratch here
# (dead after gret, no C call in between), as in the i386 popcnt.
.macro amd64_popcnt_body
    fmov d0, x10
    cnt  v0.8b, v0.8b
    addv b0, v0.8b
    fmov w15, s0
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    cmp  x10, 0
    cset w9, eq
    ldrb w11, [_cpu, CPU_eflags]
    bic  w11, w11, PF_FLAG           /* not one logical immediate: bit by bit */
    bic  w11, w11, AF_FLAG
    bic  w11, w11, ZF_FLAG
    bic  w11, w11, SF_FLAG
    orr  w11, w11, w9, lsl 6
    strb w11, [_cpu, CPU_eflags]
    ldrb w11, [_cpu, CPU_flags_res]
    bic  w11, w11, (PF_RES | ZF_RES | SF_RES | AF_OPS)
    strb w11, [_cpu, CPU_flags_res]
    add  x14, _cpu, CPU_amd64_regs
    ubfx x13, x8, 8, 2
    cmp  x13, 1
    b.ne 1f
    ldr  x16, [x14, x12, lsl 3]
    bfi  x16, x15, 0, 16
    mov  x15, x16
1:  str  x15, [x14, x12, lsl 3]
.endm

# Register source. packed(0) = src(0-3) | dst(4-7) | size(8-9). gret 1.
.gadget amd64_popcnt_reg
    ldr  x8, [_ip]
    and  x11, x8, 0xf
    ubfx x12, x8, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x11, lsl 3]
    ubfx x13, x8, 8, 2
    cmp  x13, 2
    b.hi 2f
    b.eq 1f
    and  x10, x10, 0xffff
    b    2f
1:  mov  w10, w10
2:  amd64_popcnt_body
    gret_nomem 1

# Memory source. Operands: [meta][disp][next_ip][packed = dst(4-7) | size(8-9)].
# gret 4.
.macro amd64_gen_popcnt_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w10, [x9]
.elseif \vbytes == 4
    ldr  w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  x8, [_ip, 24]
    ubfx x12, x8, 4, 4
    amd64_popcnt_body
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_popcnt_mem popcnt_mem16, 2
amd64_gen_popcnt_mem popcnt_mem32, 4
amd64_gen_popcnt_mem popcnt_mem64, 8

# IMUL r, r/m (0F AF) and IMUL r, r/m, imm (69 id / 6B ib) with a memory
# source, 16/32/64. The multiply and the CF=OF=overflow rule are amd64_imul_body's;
# the difference is flush style -- the destination is written to
# cpu->amd64_regs, not the register cache, so any destination register works.
# Operands: [meta][disp][next_ip][packed = dst(8-11)] (+ [imm], sign-extended
# by gen.c, for the imm forms). gret 4 (reg form) / 5 (imm form).
.macro amd64_gen_imul_mem name, vbytes, use_imm
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w13, [x9]
.elseif \vbytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    ldr  x8, [_ip, 24]
    ubfx x9, x8, 8, 4                /* dst slot */
    add  x14, _cpu, CPU_amd64_regs
.if \use_imm
    ldr  x10, [_ip, 32]              /* the immediate */
.else
    ldr  x10, [x14, x9, lsl 3]       /* dst is the other factor */
.endif
.if \vbytes == 2
    sxth x13, w13
    sxth x10, w10
    mul  x17, x13, x10
    sxth x15, w17
    cmp  x15, x17
    cset w16, ne                     /* overflow: the product does not fit 16 signed */
    ldr  x15, [x14, x9, lsl 3]
    bfi  x15, x17, 0, 16             /* only the low word changes */
.elseif \vbytes == 4
    sxtw x13, w13
    sxtw x10, w10
    mul  x14, x13, x10
    sxtw x15, w14
    cmp  x15, x14
    cset w16, ne                     /* overflow: the product does not fit 32 signed */
    mov  w15, w14                    /* zero-extend into the 64-bit slot */
.else
    mul  x15, x13, x10
    smulh x14, x13, x10
    asr  x17, x15, 63
    cmp  x14, x17
    cset w16, ne
.endif
    add  x14, _cpu, CPU_amd64_regs
    str  x15, [x14, x9, lsl 3]
    strb w16, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr  w17, [_cpu, CPU_eflags]
    mov  w14, (1 | (1 << 11))
    bic  w17, w17, w14
    cbz  w16, 1f
    orr  w17, w17, w14
1:  str  w17, [_cpu, CPU_eflags]
.if \use_imm
    gret 5
.else
    gret 4
.endif
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_imul_mem imul_mem16, 2, 0
amd64_gen_imul_mem imul_mem32, 4, 0
amd64_gen_imul_mem imul_mem64, 8, 0
amd64_gen_imul_mem imul_imm_mem16, 2, 1
amd64_gen_imul_mem imul_imm_mem32, 4, 1
amd64_gen_imul_mem imul_imm_mem64, 8, 1

# ===========================================================================
# Round 2: the bit-test family, any-register IMUL, CMP [mem], reg.
# Flush style throughout (register cache flushed and invalidated before).
# ===========================================================================

# Set CF (and nothing else) from w14 (0/1): the CPU_cf byte the jump macro
# reads, and bit 0 of eflags. BT/BTS/BTR/BTC define only CF; the interpreter
# collapses the lazy flags first and leaves the rest as they were.
.macro amd64_set_cf_only
    strb w14, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w14
    str  w17, [_cpu, CPU_eflags]
.endm

# Apply the bit op: x13 = value, x11 = bit (0..63), x8 bits 4-5 = op
# (0 bt, 1 bts, 2 btr, 3 btc). Out: w14 = CF, x15 = new value (== x13 for bt).
.macro amd64_bt_apply
    lsr  x14, x13, x11
    and  w14, w14, 1
    mov  x16, 1
    lsl  x16, x16, x11
    ubfx x12, x8, 4, 2
    mov  x15, x13
    cmp  x12, 1
    b.ne 1f
    orr  x15, x13, x16               /* bts */
    b    4f
1:  cmp  x12, 2
    b.ne 2f
    bic  x15, x13, x16               /* btr */
    b    4f
2:  cmp  x12, 3
    b.ne 4f
    eor  x15, x13, x16               /* btc */
4:
.endm

# BT/BTS/BTR/BTC r/m, r|imm8, register operand.
# packed(0) = rm(0-3) | op(4-5) | is64(6) | idx_is_imm(7) | idx_reg(8-11) | imm(16-23) |
# is16(24). The bit index is taken modulo the operand size, for both index
# forms; at 16 bits only a bit below 16 changes, so the whole register is
# stored as it is. gret 1.
.gadget amd64_bt_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    add  x10, _cpu, CPU_amd64_regs
    ldr  x13, [x10, x9, lsl 3]       /* value */
    tbnz x8, 7, 1f
    ubfx x11, x8, 8, 4
    ldr  x11, [x10, x11, lsl 3]      /* index register */
    b    2f
1:  ubfx x11, x8, 16, 8              /* imm8 index */
2:  tbnz x8, 6, 3f
    tbnz x8, 24, 7f
    and  x11, x11, 31
    mov  w13, w13
    b    4f
7:  and  x11, x11, 15
    b    4f
3:  and  x11, x11, 63
4:  amd64_bt_apply
    ubfx x12, x8, 4, 2
    cbz  x12, 5f                     /* bt: no write */
    tbnz x8, 6, 6f
    tbnz x8, 24, 6f
    mov  w15, w15                    /* 32-bit result zero-extends */
6:  str  x15, [x10, x9, lsl 3]
5:  amd64_set_cf_only
    gret_nomem 1

# Memory operand. Operands: [meta][disp][next_ip][packed], packed = op(4-5) |
# idx_is_imm(7) | idx_reg(8-11) | imm(16-23); the width is the gadget's.
# Address rule: the register index is sign-extended to the operand size and its
# element part (index >> log2 size) strides memory by the operand width; the
# imm8 form addresses only the operand itself (bit = imm mod size, no stride --
# hardware, checked on camd; the interpreter had this wrong too). The bit is
# index mod size.
# Computes the adjusted guest address in x9 and the bit in x11 before any prep.
.macro amd64_bt_mem_index vbytes
    ldr  x8, [_ip, 24]
    tbnz x8, 7, 1f
    ubfx x11, x8, 8, 4
    add  x10, _cpu, CPU_amd64_regs
    ldr  x11, [x10, x11, lsl 3]
.if \vbytes == 2
    sxth x11, w11                    /* signed 16-bit index */
    asr  x12, x11, 4
    add  x9, x9, x12, lsl 1
    and  x11, x11, 15
.elseif \vbytes == 4
    sxtw x11, w11                    /* signed 32-bit index */
    asr  x12, x11, 5
    add  x9, x9, x12, lsl 2
    and  x11, x11, 31
.else
    asr  x12, x11, 6
    add  x9, x9, x12, lsl 3
    and  x11, x11, 63
.endif
    b    2f
1:  ubfx x11, x8, 16, 8              /* imm8: bit = imm mod size, NO memory stride */
.if \vbytes == 2
    and  x11, x11, 15
.elseif \vbytes == 4
    and  x11, x11, 31
.else
    and  x11, x11, 63
.endif
2:
.endm

# BT [mem], idx: read only. gret 4.
.macro amd64_gen_bt_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_bt_mem_index \vbytes
    mov  x0, x11                     /* bit survives the prep (x0 is not touched by it) */
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w13, [x9]
.elseif \vbytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    lsr  x14, x13, x0
    and  w14, w14, 1
    amd64_set_cf_only
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_bt_mem bt_mem16, 2
amd64_gen_bt_mem bt_mem32, 4
amd64_gen_bt_mem bt_mem64, 8

# BTS/BTR/BTC [mem], idx: dual-prep RMW. Only x0 is proven to survive a prep
# (the imm_arith frame), and the prep slow path uses x19 itself, so the bit
# rides in the top byte of x0 next to the (48-bit) guest address, and CF in
# the top byte of x10 next to the result across the write prep. gret 4.
# packed bit 0 = LOCK: an exclusive loop on the host word, or, misaligned,
# x86_lock_rmw (OR / AND NOT / XOR with the bit).
.macro amd64_gen_btx_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_bt_mem_index \vbytes
    tbnz x8, 0, 60f
    orr  x0, x9, x11, lsl 56         /* x0 = adjusted guest addr | bit << 56 */
    amd64_vread_prep \vbytes, \name\()_r
.if \vbytes == 2
    ldrh w13, [x9]
.elseif \vbytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    ldr  x8, [_ip, 24]
    lsr  x11, x0, 56                 /* bit */
    amd64_bt_apply
    amd64_set_cf_only                /* flags before the write, as imm_arith does */
.if \vbytes == 4
    mov  w10, w15                    /* result -> x10 (survives the write prep) */
.else
    mov  x10, x15
.endif
    and  x9, x0, 0xffffffffffffff    /* guest addr */
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 2
    strh w10, [x9]
.elseif \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    gret 4
60: /* LOCK */
    tst  x9, (\vbytes - 1)
    b.ne 70f
    orr  x0, x9, x11, lsl 56
    amd64_vwrite_prep \vbytes, \name\()_l
    ldr  x8, [_ip, 24]
    lsr  x11, x0, 56
61:
.if \vbytes == 2
    ldaxrh w13, [x9]
.elseif \vbytes == 4
    ldaxr w13, [x9]
.else
    ldaxr x13, [x9]
.endif
    amd64_bt_apply
.if \vbytes == 2
    stlxrh w12, w15, [x9]
.elseif \vbytes == 4
    stlxr w12, w15, [x9]
.else
    stlxr w12, x15, [x9]
.endif
    cbnz w12, 61b
    amd64_set_cf_only
    gret 4
70: /* misaligned LOCK: x86_lock_rmw(cpu, tlb, addr, size, op, mask, 0, &old) */
    mov  x16, 1
    lsl  x5, x16, x11
    ubfx x12, x8, 4, 2
    mov  x4, 1                       /* bts: OR */
    cmp  x12, 3
    mov  x16, 6
    csel x4, x16, x4, eq             /* btc: XOR */
    cmp  x12, 2
    mov  x16, 4
    csel x4, x16, x4, eq             /* btr: AND NOT */
    mvn  x16, x5
    csel x5, x16, x5, eq
    sub  sp, sp, 16
    mov  x7, sp
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, \vbytes
    mov  x6, 0
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x13, [sp]
    add  sp, sp, 16
    cbnz w19, 79f
    lsr  x14, x13, x11
    and  w14, w14, 1
    amd64_set_cf_only
    gret 4
79: mov  x0, x19
    b    jit_exit
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
    amd64_vwrite_bullshit \vbytes, \name\()_l
.endm
amd64_gen_btx_mem btx_mem16, 2
amd64_gen_btx_mem btx_mem32, 4
amd64_gen_btx_mem btx_mem64, 8

# IMUL for any register pair: the same multiply and CF=OF rule as
# amd64_imul_body, reading and writing cpu->amd64_regs (flush style) so
# r8-r15 work. In: x13 = src, x10 = other factor, x9 = dst slot, x12 = size.
# At 16 bits only the low word of the destination changes.
.macro amd64_imul_any_core
    cmp  x12, 16
    b.ne 8000f
    sxth x13, w13
    sxth x10, w10
    mul  x17, x13, x10
    sxth x15, w17
    cmp  x15, x17
    cset w16, ne
    add  x14, _cpu, CPU_amd64_regs
    ldr  x15, [x14, x9, lsl 3]
    bfi  x15, x17, 0, 16
    b    8002f
8000:
    cmp  x12, 64
    b.eq 8001f
    sxtw x13, w13
    sxtw x10, w10
    mul  x14, x13, x10
    sxtw x15, w14
    cmp  x15, x14
    cset w16, ne
    mov  w15, w14
    b    8002f
8001:
    mul  x15, x13, x10
    smulh x14, x13, x10
    asr  x17, x15, 63
    cmp  x14, x17
    cset w16, ne
8002:
    add  x14, _cpu, CPU_amd64_regs
    str  x15, [x14, x9, lsl 3]
    strb w16, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr  w17, [_cpu, CPU_eflags]
    mov  w14, (1 | (1 << 11))
    bic  w17, w17, w14
    cbz  w16, 8003f
    orr  w17, w17, w14
8003:
    str  w17, [_cpu, CPU_eflags]
.endm

# imul reg, rm (0F AF), reg form, any registers. packed(0) = dst(8-11) | src(12-15) |
# size(16-22). gret 1.
.gadget amd64_imul_reg_any
    ldr  x8, [_ip]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x11, lsl 3]
    ldr  x10, [x14, x9, lsl 3]
    amd64_imul_any_core
    gret_nomem 1

# imul reg, rm, imm (69/6B), reg form, any registers. packed(0) as above, imm(8). gret 2.
.gadget amd64_imul_imm_any
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x11, lsl 3]
    amd64_imul_any_core
    gret_nomem 2

# CMP [mem], reg (0x39), 32/64: flags only, so the read path (a compare
# against a read-only page must not fault as a write). lhs = memory, rhs =
# register, the same eager addsub flags as regmem_cmp with the operands in
# the other order. Operands: [meta][disp][next_ip][reg]. gret 4.
.macro amd64_gen_cmp_memreg name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    ldr  x12, [_ip, 24]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x12, lsl 3]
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
amd64_gen_cmp_memreg cmp_memreg32, 4, 31
amd64_gen_cmp_memreg cmp_memreg64, 8, 63

# ===========================================================================
# Round 3a: one-operand MUL/IMUL/DIV/IDIV, TEST [mem], imm, CMOVcc r, [mem].
# ===========================================================================

# MUL/IMUL/DIV/IDIV r/m (F7 /4-/7), register operand, 32/64. Flush style.
# packed(0) = rm(0-3) | group(4-6) | is64(8). Fast paths cover the shapes
# compilers emit: 32-bit divides (edx:eax always fits 64 bits), a 64-bit DIV
# with rdx == 0, a 64-bit IDIV whose rdx is the sign of rax (the cqo idiom).
# Everything else -- a real 128-bit dividend, a zero divisor, the MIN/-1
# case -- is the slow path at label 9 (amd64_muldiv_body), which raises #DE
# (INT_DIV) through jit_exit like a page fault. MUL/IMUL set CF=OF=overflow
# and nothing else; DIV/IDIV leave the flags alone. gret 1.
.macro amd64_muldiv_flags
    strb w16, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr  w17, [_cpu, CPU_eflags]
    mov  w14, (1 | (1 << 11))
    bic  w17, w17, w14
    cbz  w16, 8001f
    orr  w17, w17, w14
8001:
    str  w17, [_cpu, CPU_eflags]
.endm

# The MUL/IMUL/DIV/IDIV work: x8 packed (group 4-6 | is64 8), x11 = the
# register file, x12 = the source. Everything, #DE and 128-bit dividends
# included (they used to be a C twin's); a 64-bit DIV or
# IDIV with a dividend past 64 bits is amd64_udiv128 on the magnitudes now.
.macro amd64_muldiv_body n
    ldr  x13, [x11]                  /* rax */
    ldr  x14, [x11, 16]              /* rdx */
    cmp  x10, 4
    b.eq 4f
    cmp  x10, 5
    b.eq 5f
    tbnz x8, 8, 1f
    /* ---- 32-bit divides: dividend = edx:eax as one 64-bit value ---- */
    mov  w12, w12
    cbz  w12, 9f                     /* #DE: let C raise it */
    mov  w13, w13
    lsl  x15, x14, 32
    orr  x15, x15, x13               /* dividend */
    cmp  x10, 6
    b.ne 2f
    udiv x16, x15, x12               /* DIV: quotient must fit 32 bits */
    lsr  x17, x16, 32
    cbnz x17, 9f
    msub x17, x16, x12, x15          /* remainder */
    b    3f
2:  sxtw x12, w12                    /* IDIV: signed dividend / signed divisor */
    sdiv x16, x15, x12
    sxtw x17, w16
    cmp  x17, x16
    b.ne 9f                          /* quotient out of int32 range: #DE */
    msub x17, x16, x12, x15
3:  mov  w16, w16
    mov  w17, w17
    str  x16, [x11]
    str  x17, [x11, 16]
    gret \n
1:  /* ---- 64-bit divides ---- */
    cbz  x12, 9f
    cmp  x10, 6
    b.ne 6f
    cbnz x14, 9f                     /* DIV with rdx != 0: 128-bit dividend -> C */
    udiv x16, x13, x12
    msub x17, x16, x12, x13
    b    7f
6:  asr  x17, x13, 63
    cmp  x17, x14
    b.ne 9f                          /* IDIV with a real 128-bit dividend -> C */
    cmn  x12, 1
    b.ne 60f
    mov  x17, 1
    lsl  x17, x17, 63
    cmp  x13, x17
    b.eq 9f                          /* MIN / -1: #DE */
60: sdiv x16, x13, x12
    msub x17, x16, x12, x13
7:  str  x16, [x11]
    str  x17, [x11, 16]
    gret \n
4:  /* ---- MUL: rdx:rax = rax * src, CF=OF = high part != 0 ---- */
    tbnz x8, 8, 40f
    umull x15, w13, w12
    lsr  x16, x15, 32
    mov  w15, w15
    str  x15, [x11]
    str  x16, [x11, 16]
    cmp  x16, 0
    cset w16, ne
    amd64_muldiv_flags
    gret \n
40: mul  x15, x13, x12
    umulh x16, x13, x12
    str  x15, [x11]
    str  x16, [x11, 16]
    cmp  x16, 0
    cset w16, ne
    amd64_muldiv_flags
    gret \n
5:  /* ---- IMUL one operand: signed, CF=OF = high part is not the sign of the low ---- */
    tbnz x8, 8, 50f
    smull x15, w13, w12              /* signed 64-bit product of eax * src */
    sxtw x17, w15
    cmp  x17, x15
    cset w16, ne                     /* overflow: the low dword does not sign-extend to it */
    lsr  x17, x15, 32                /* edx = high dword, zero-extended */
    mov  w15, w15                    /* eax = low dword */
    str  x15, [x11]
    str  x17, [x11, 16]
    amd64_muldiv_flags
    gret \n
50: mul  x15, x13, x12
    smulh x17, x13, x12
    str  x15, [x11]
    str  x17, [x11, 16]
    asr  x15, x15, 63
    cmp  x15, x17
    cset w16, ne
    amd64_muldiv_flags
    gret \n
9:  /* ---- #DE, and 64-bit dividends that do not fit 64 bits ---- */
    tbz  x8, 8, 98f                  /* a 32-bit divide that reached here: #DE */
    cbz  x12, 98f
    cmp  x10, 6
    b.ne 95f
    cmp  x14, x12                    /* DIV: rdx >= divisor, the quotient */
    b.hs 98f                         /* would not fit 64 bits */
    bl   amd64_udiv128
    b    7b
95: /* IDIV: on the magnitudes, then the signs */
    lsr  x4, x14, 63                 /* the dividend's sign */
    lsr  x5, x12, 63                 /* the divisor's */
    cbz  x4, 96f
    negs x13, x13
    ngc  x14, x14
96: cbz  x5, 97f
    neg  x12, x12
97: cmp  x14, x12
    b.hs 98f
    stp  x4, x5, [sp, -16]!
    bl   amd64_udiv128
    ldp  x4, x5, [sp], 16
    eor  x6, x4, x5                  /* the quotient's sign */
    mov  x7, 1
    lsl  x7, x7, 63
    cbz  x6, 93f
    cmp  x16, x7                     /* negative: down to -2^63 */
    b.hi 98f
    neg  x16, x16
    b    94f
93: cmp  x16, x7                     /* positive: up to 2^63 - 1 */
    b.hs 98f
94: cbz  x4, 7b                      /* the remainder takes the dividend's sign */
    neg  x17, x17
    b    7b
98: mov  x0, INT_DIV                 /* #DE at the instruction (rip was flushed) */
    b    jit_exit
.endm

# x14:x13 / x12, unsigned, with x14 < x12 (so the quotient fits): x16 the
# quotient, x17 the remainder. Restoring division, a bit at a time; a carry
# out of x14 means the 65-bit partial remainder is past the divisor.
# Clobbers x5, x6, x13, x14.
amd64_udiv128:
    mov  x16, 0
    mov  x5, 64
1:  lsr  x6, x14, 63
    extr x14, x14, x13, 63
    lsl  x13, x13, 1
    lsl  x16, x16, 1
    cbnz x6, 2f
    cmp  x14, x12
    b.lo 3f
2:  sub  x14, x14, x12
    orr  x16, x16, 1
3:  subs x5, x5, 1
    b.ne 1b
    mov  x17, x14
    ret

.gadget amd64_grp3_muldiv
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 3               /* group: 4 mul, 5 imul, 6 div, 7 idiv */
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]       /* src */
    amd64_muldiv_body 1

# The memory forms (F7 /4-/7, mod != 3), 32/64. [meta][disp][next_ip][packed
# = group(4-6) | is64(8)], gret 4.
.macro amd64_gen_muldiv_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 4
    ldr  w12, [x9]
.else
    ldr  x12, [x9]
.endif
    ldr  x8, [_ip, 24]
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_amd64_regs
    amd64_muldiv_body 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_muldiv_mem muldiv_mem32, 4
amd64_gen_muldiv_mem muldiv_mem64, 8

# MUL/IMUL/DIV/IDIV at 8 bits (F6 /4-/7: AX = AL * src, AL/AH = AX / src)
# and 16 (66 F7 /4-/7: DX:AX). The rest of RAX and RDX is kept; a byte form
# leaves RDX alone. x8 packed (group 4-6 | 16-bit 9), x11 the register file,
# x12 the source (masked to the width). #DE through jit_exit (rip flushed).
.macro amd64_muldiv_small_body n
    ldr  x13, [x11]                  /* rax */
    ldr  x14, [x11, 16]              /* rdx */
    tbnz x8, 9, 20f
    /* ---- 8 bits ---- */
    cmp  x10, 5
    b.hi 12f
    b.eq 11f
    and  x4, x13, 0xff               /* MUL: AX = AL * src */
    mul  x15, x4, x12
    lsr  x6, x15, 8
    cmp  x6, 0
    cset w16, ne
    b    13f
11: sxtb x4, w13                     /* IMUL */
    sxtb x5, w12
    mul  x15, x4, x5
    sxtb x6, w15
    cmp  x6, x15
    cset w16, ne
13: bfi  x13, x15, 0, 16
    str  x13, [x11]
    amd64_muldiv_flags
    gret \n
12: cbz  x12, 98f
    cmp  x10, 7
    b.eq 14f
    and  x15, x13, 0xffff            /* DIV: AX / src */
    udiv x16, x15, x12
    cmp  x16, 0xff
    b.hi 98f
    msub x17, x16, x12, x15
    b    15f
14: sxth x15, w13                    /* IDIV */
    sxtb x5, w12
    sdiv x16, x15, x5
    sxtb x6, w16
    cmp  x6, x16
    b.ne 98f                         /* the quotient does not fit int8 */
    msub x17, x16, x5, x15
15: bfi  x13, x16, 0, 8              /* AL = quotient, AH = remainder */
    bfi  x13, x17, 8, 8
    str  x13, [x11]
    gret \n
20: /* ---- 16 bits ---- */
    cmp  x10, 5
    b.hi 22f
    b.eq 21f
    and  x4, x13, 0xffff             /* MUL: DX:AX = AX * src */
    mul  x15, x4, x12
    lsr  x6, x15, 16
    cmp  x6, 0
    cset w16, ne
    b    23f
21: sxth x4, w13                     /* IMUL */
    sxth x5, w12
    mul  x15, x4, x5
    sxth x6, w15
    cmp  x6, x15
    cset w16, ne
23: bfi  x13, x15, 0, 16
    lsr  x6, x15, 16
    bfi  x14, x6, 0, 16
    str  x13, [x11]
    str  x14, [x11, 16]
    amd64_muldiv_flags
    gret \n
22: cbz  x12, 98f
    and  x15, x13, 0xffff
    bfi  x15, x14, 16, 16            /* DX:AX */
    cmp  x10, 7
    b.eq 24f
    udiv x16, x15, x12               /* DIV */
    lsr  x6, x16, 16
    cbnz x6, 98f                     /* the quotient does not fit 16 bits */
    msub x17, x16, x12, x15
    b    25f
24: sxtw x15, w15                    /* IDIV */
    sxth x5, w12
    sdiv x16, x15, x5
    sxth x6, w16
    cmp  x6, x16
    b.ne 98f                         /* the quotient does not fit int16 */
    msub x17, x16, x5, x15
25: bfi  x13, x16, 0, 16             /* AX = quotient, DX = remainder */
    bfi  x14, x17, 0, 16
    str  x13, [x11]
    str  x14, [x11, 16]
    gret \n
98: mov  x0, INT_DIV
    b    jit_exit
.endm

# Register source: packed(0) = rm (0-3) | group (4-6) | 16-bit (9) | AH..BH (10). gret 1.
.gadget amd64_grp3_muldiv_small
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]
    tbz  x8, 10, 1f
    lsr  x12, x12, 8
1:  tbnz x8, 9, 2f
    and  x12, x12, 0xff
    b    3f
2:  and  x12, x12, 0xffff
3:  amd64_muldiv_small_body 1

# Memory source: [meta][disp][next_ip][packed = group(4-6) | 16-bit (9)]. gret 4.
.macro amd64_gen_muldiv_mem_small name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 1
    ldrb w12, [x9]
.else
    ldrh w12, [x9]
.endif
    ldr  x8, [_ip, 24]
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_amd64_regs
    amd64_muldiv_small_body 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_muldiv_mem_small muldiv_mem8, 1
amd64_gen_muldiv_mem_small muldiv_mem16, 2

# TEST [mem], imm (F6 /0 byte, F7 /0 16/32/64): flags only, read path. The
# immediate is already sized/extended by gen.c. Operands:
# [meta][disp][next_ip][imm]. gret 4.
.macro amd64_gen_test_mem_imm name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 1
    ldrb w13, [x9]
.elseif \vbytes == 2
    ldrh w13, [x9]
.elseif \vbytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    ldr  x10, [_ip, 24]
    and  x15, x13, x10
    mov  x11, (\vbytes * 8)
    amd64_cached_set_logic_flags x15, x11
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_test_mem_imm test_mem_imm8, 1
amd64_gen_test_mem_imm test_mem_imm16, 2
amd64_gen_test_mem_imm test_mem_imm32, 4
amd64_gen_test_mem_imm test_mem_imm64, 8

# CMOVcc r, [mem] (0F 40+cc, mod!=3), 16/32/64: the register form's condition
# evaluation with the source read from memory. The load happens whether or
# not the move is taken (as on hardware, so a bad address faults either way).
# Operands: [meta][disp][next_ip][dst]. gret 4.
.macro amd64_gen_cmov_mem name, cond, pol, vbytes
    .gadget amd64_cmov\pol\()_\name\()_mem\vbytes
        ldr  x8, [_ip]
        ldr  x9, [_ip, 8]
        amd64_vmem_addr
        amd64_vread_prep \vbytes, cmov\pol\()_\name\()_mem\vbytes
    .if \vbytes == 2
        ldrh w9, [x9]
    .elseif \vbytes == 4
        ldr  w9, [x9]
    .else
        ldr  x9, [x9]
    .endif
        mov  x0, x9                  /* source value (x0 is free after the prep) */
        amd64_do_jump \cond, 1f
        .ifc \pol,n
            mov  x16, 1
        .else
            mov  x16, 0
        .endif
        b    2f
    1:
        .ifc \pol,n
            mov  x16, 0
        .else
            mov  x16, 1
        .endif
    2:  ldr  x12, [_ip, 24]          /* dst slot */
        add  x14, _cpu, CPU_amd64_regs
        ldr  x10, [x14, x12, lsl 3]  /* current dst */
        cmp  x16, 0
        csel x15, x0, x10, ne        /* taken ? src : dst */
    .if \vbytes == 2
        bfi  x10, x15, 0, 16         /* 16-bit: the upper 48 kept */
        mov  x15, x10
    .elseif \vbytes == 4
        mov  w15, w15                /* 32-bit: zero-extend either way */
    .endif
        str  x15, [x14, x12, lsl 3]
        gret 4
        amd64_vread_bullshit \vbytes, cmov\pol\()_\name\()_mem\vbytes
.endm
.irp cond, o,c,z,cz,s,p,sxo,sxoz
    amd64_gen_cmov_mem \cond, \cond, , 2
    amd64_gen_cmov_mem \cond, \cond, n, 2
    amd64_gen_cmov_mem \cond, \cond, , 4
    amd64_gen_cmov_mem \cond, \cond, n, 4
    amd64_gen_cmov_mem \cond, \cond, , 8
    amd64_gen_cmov_mem \cond, \cond, n, 8
.endr

# ===========================================================================
# Round 3b: the SSE2 integer family with register AND memory sources, the
# shuffles (table-driven), pextrw/pinsrw, comis/ucomis, movhlps/movlhps.
#
# Conventions (as the vector gadgets above): reg forms take one operand word,
# src xmm id in bits 0-3 and dst in 4-7, touch only cpu->xmm[] and leave the
# GPR cache alone (gret 1). Mem forms take [meta][disp][next_ip] with the dst
# xmm id in meta bits 8-11 and read 16 bytes through amd64_vread_prep 16
# (gret 3); gen.c flushes the reg cache and rip before them. NEON v0-v3 are
# scratch and dead after gret.
# ===========================================================================

# (The SSE2 integer ops themselves are amd64_vi_*, above.)

# Shuffles, table driven: gen.c turns the imm8 into a 16-byte tbl index vector
# (two operand words) at compile time. tbl2 indexes a {dst, src} pair (0-31,
# for shufps/shufpd: low lanes from dst, high lanes from src); tbl1 indexes
# the source alone (pshufd/pshuflw/pshufhw). Reg: [packed][idx_lo][idx_hi],
# gret 3. Mem: [meta][disp][next_ip][idx_lo][idx_hi], gret 5.
.gadget amd64_v_tbl2_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    ldr  q2, [_ip, 8]
    tbl  v0.16b, {v0.16b, v1.16b}, v2.16b
    str  q0, [x10]
    gret_nomem 3
.gadget amd64_v_tbl2_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, tbl2_mem
    ldp  x12, x13, [x9]
    fmov d1, x12
    mov  v1.d[1], x13
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    ldr  q2, [_ip, 24]
    tbl  v0.16b, {v0.16b, v1.16b}, v2.16b
    str  q0, [x14]
    gret 5
    amd64_vread_bullshit 16, tbl2_mem
.gadget amd64_v_tbl1_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q1, [x9]
    ldr  q2, [_ip, 8]
    tbl  v0.16b, {v1.16b}, v2.16b
    str  q0, [x10]
    gret_nomem 3
.gadget amd64_v_tbl1_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, tbl1_mem
    ldp  x12, x13, [x9]
    fmov d1, x12
    mov  v1.d[1], x13
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q2, [_ip, 24]
    tbl  v0.16b, {v1.16b}, v2.16b
    str  q0, [x14]
    gret 5
    amd64_vread_bullshit 16, tbl1_mem

# pextrw r32, xmm, imm8 (66 0F C5): a halfword out of the xmm image, zero-
# extended into the GPR. Flush style (writes a GPR).
# packed = src xmm(0-3) | dst gpr(4-7) | lane(8-10). gret 1.
.gadget amd64_v_pextrw
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 3
    add  x12, _cpu, CPU_xmm
    add  x12, x12, x9, lsl 4
    ldrh w13, [x12, x11, lsl 1]
    add  x14, _cpu, CPU_amd64_regs
    str  x13, [x14, x10, lsl 3]
    gret_nomem 1
# pinsrw xmm, r32, imm8 (66 0F C4, mod==3): the low halfword of the GPR into
# lane imm&7. packed = src gpr(0-3) | dst xmm(4-7) | lane(8-10). gret 1.
.gadget amd64_v_pinsrw_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 3
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x9, lsl 3]
    add  x12, _cpu, CPU_xmm
    add  x12, x12, x10, lsl 4
    strh w13, [x12, x11, lsl 1]
    gret_nomem 1
# pinsrw xmm, m16, imm8: [meta][disp][next_ip][lane]. gret 4.
.gadget amd64_v_pinsrw_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 2, pinsrw_mem
    ldrh w13, [x9]
    ldr  x11, [_ip, 24]
    add  x12, _cpu, CPU_xmm
    add  x12, x12, x10, lsl 4
    strh w13, [x12, x11, lsl 1]
    gret 4
    amd64_vread_bullshit 2, pinsrw_mem

# comiss/ucomiss (0F 2F/2E) and comisd/ucomisd (66 ...): ZF/PF/CF from an
# ordered compare -- unordered sets all three, less sets CF, equal sets ZF --
# and OF/SF/AF cleared. Written straight into eflags (and the CF/OF bytes),
# lazy bits cleared. \fcmp is "fcmp s0, s1" or "fcmp d0, d1".
.macro amd64_v_comis_flags
    /* NZCV after fcmp: unordered -> C=1,V=1; lt -> N=1; eq -> Z=1; gt -> C=1 */
    mov  w15, 0
    b.vc 1f
    mov  w15, (1 | (1 << 2) | (1 << 6))     /* unordered: CF|PF|ZF */
    b    3f
1:  b.pl 2f
    mov  w15, 1                              /* less: CF */
    b    3f
2:  b.ne 3f
    mov  w15, (1 << 6)                       /* equal: ZF */
3:  ldr  w17, [_cpu, CPU_eflags]
    mov  w16, (1 | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11))
    bic  w17, w17, w16
    orr  w17, w17, w15
    str  w17, [_cpu, CPU_eflags]
    and  w16, w15, 1
    strb w16, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w16, [_cpu, CPU_flags_res]
    bic  w16, w16, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w16, [_cpu, CPU_flags_res]
.endm

# (U)COMISS/SD: lane 0, DAZ/DE as the rest, then the compare into EFLAGS:
# fcmpe (COMIS: IE for any NaN) or fcmp (UCOMIS: for an SNaN).
.macro amd64_xf_comis name, t, a, cmp
    xf_frame_r \name
    xf_consts \t
    xf_lanes \t, 0
    xf_pre2 \a, 0
    \cmp \t\()4, \t\()5
    amd64_v_comis_flags
    gret_nomem 1
.ifc \t,s
    xf_frame_m \name, 4
.else
    xf_frame_m \name, 8
.endif
    xf_consts \t
    xf_lanes \t, 0
    xf_pre2 \a, 0
    \cmp \t\()4, \t\()5
    amd64_v_comis_flags
    gret 4
.ifc \t,s
    amd64_vread_bullshit 4, xf_\name\()_m
.else
    amd64_vread_bullshit 8, xf_\name\()_m
.endif
.endm
amd64_xf_comis comiss, s, 4s, fcmpe
amd64_xf_comis ucomiss, s, 4s, fcmp
amd64_xf_comis comisd, d, 2d, fcmpe
amd64_xf_comis ucomisd, d, 2d, fcmp

# (U)COMISS/SD and the jcc after it as one gadget (gen.c gen_amd64_try_fuse_jcc
# and gen_try_fuse_jcc, ops 9 and 10): the compare and its EFLAGS exactly as
# above, then the branch on the flag word still in w15 (CF bit 0, PF bit 2, ZF
# bit 6; OF and SF are 0, so o, s and sxo are never taken and sxoz is ZF).
# Streams: amd64 register form [g][word][taken][else]; amd64 memory form
# [g][meta][disp][next_ip][imm][taken][else]; i386 (a memory source is a load
# into xmm15 first) [g][word][taken][else]. Taken/else as jmp_<cond> and
# amd64_jcc_<cond>, so the targets chain and are patched the same way.
.macro xf_comis_branch cond, off, chain
    .ifc \cond,c
        tbnz w15, 0, 8121f
    .endif
    .ifc \cond,z
        tbnz w15, 6, 8121f
    .endif
    .ifc \cond,sxoz
        tbnz w15, 6, 8121f
    .endif
    .ifc \cond,cz
        tbnz w15, 0, 8121f
        tbnz w15, 6, 8121f
    .endif
    .ifc \cond,p
        tbnz w15, 2, 8121f
    .endif
    ldr  _ip, [_ip, \off + 8]
    \chain
8121:
    ldr  _ip, [_ip, \off]
    \chain
.endm
.macro xf_comis_jcc name, t, a, cmp, cond
    xf_frame_r \name\()_jr_\cond
    xf_consts \t
    xf_lanes \t, 0
    xf_pre2 \a, 0
    \cmp \t\()4, \t\()5
    amd64_v_comis_flags
    xf_comis_branch \cond, 8, amd64_chain_ip
    xf_frame_r \name\()_ji_\cond
    xf_consts \t
    xf_lanes \t, 0
    xf_pre2 \a, 0
    \cmp \t\()4, \t\()5
    amd64_v_comis_flags
    xf_comis_branch \cond, 8, chain_ip
.ifc \t,s
    xf_frame_m \name\()_jm_\cond, 4
.else
    xf_frame_m \name\()_jm_\cond, 8
.endif
    xf_consts \t
    xf_lanes \t, 0
    xf_pre2 \a, 0
    \cmp \t\()4, \t\()5
    amd64_v_comis_flags
    xf_comis_branch \cond, 32, amd64_chain_ip
.ifc \t,s
    amd64_vread_bullshit 4, xf_\name\()_jm_\cond\()_m
.else
    amd64_vread_bullshit 8, xf_\name\()_jm_\cond\()_m
.endif
.endm
.irp cond, o, c, z, cz, s, p, sxo, sxoz
    xf_comis_jcc comiss, s, 4s, fcmpe, \cond
    xf_comis_jcc ucomiss, s, 4s, fcmp, \cond
    xf_comis_jcc comisd, d, 2d, fcmpe, \cond
    xf_comis_jcc ucomisd, d, 2d, fcmp, \cond
.endr

# movhlps (0F 12, mod==3): dst.low = src.high. movlhps (0F 16, mod==3):
# dst.high = src.low. packed = src(0-3) | dst(4-7). gret 1.
.gadget amd64_v_movhlps_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  x12, [x9, 8]
    str  x12, [x10]
    gret_nomem 1
.gadget amd64_v_movlhps_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  x12, [x9]
    str  x12, [x10, 8]
    gret_nomem 1

# ===========================================================================
# Round 4: the 16-bit family (imm-to-mem arith/logic, CMP mem<->r16, shifts),
# TZCNT/LZCNT as a mode of the bit-scan gadgets, fences need no gadget.
#
# 16-bit flag rule (as imm_cmp16): compute on zero-extended halves in a
# 32-bit register; CF is bit 16 of the raw result (borrow/carry out of bit
# 15), OF is ((lhs ^ rhs) & (lhs ^ res)) bit 15 for a subtract and
# (~(lhs ^ rhs) & (lhs ^ res)) bit 15 for an add; the stored result is the
# low 16 bits, and ZF/SF(15)/PF/AF come from amd64_cached_set_addsub_flags 15.
# ===========================================================================

# w13 = lhs (0..0xffff), w10 = rhs (0..0xffff), x9 = group (0 add, 5 sub).
# Out: w15 = 16-bit result, w14 = CF, w16 = OF; x13/x10 preserved for the
# flag macro's AF.
.macro amd64_w16_addsub
    cmp  x9, 0
    b.eq 1f
    sub  w15, w13, w10
    lsr  w14, w15, 16
    and  w14, w14, 1
    eor  w16, w13, w10
    eor  w17, w13, w15
    and  w16, w16, w17
    b    2f
1:  add  w15, w13, w10
    lsr  w14, w15, 16
    and  w14, w14, 1
    eor  w16, w13, w10
    eor  w17, w13, w15
    bic  w16, w17, w16
2:  lsr  w16, w16, 15
    and  w16, w16, 1
    and  w15, w15, 0xffff
.endm

# op word [mem], imm (66 81 /0,/5 imm16; 66 83 /0,/5 imm8 sign-extended),
# mod!=3, no LOCK. Dual-prep RMW. Operands: meta/disp/next_ip/imm/group, gret 5.
.gadget amd64_imm_arith16
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    mov  x0, x9
    amd64_vread_prep 2, imm_arith16_r
    ldrh w13, [x9]
    ldr  x10, [_ip, 24]
    and  w10, w10, 0xffff
    ldr  x9, [_ip, 32]
    amd64_w16_addsub
    amd64_cached_set_addsub_flags 15
    mov  x10, x15
    mov  x9, x0
    amd64_vwrite_prep 2, imm_arith16_w
    strh w10, [x9]
    amd64_vwrite_done 2, imm_arith16_w
    gret 5
    amd64_vread_bullshit 2, imm_arith16_r
    amd64_vwrite_bullshit 2, imm_arith16_w

# or/and/xor word [mem], imm (66 81/83 /1,/4,/6). gret 5.
.gadget amd64_imm_logic16
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    mov  x0, x9
    amd64_vread_prep 2, imm_logic16_r
    ldrh w13, [x9]
    ldr  x10, [_ip, 24]
    and  w10, w10, 0xffff
    ldr  x9, [_ip, 32]
    cmp  x9, 4
    b.eq 1f
    cmp  x9, 6
    b.eq 2f
    orr  w15, w13, w10
    b    3f
1:  and  w15, w13, w10
    b    3f
2:  eor  w15, w13, w10
3:  and  w15, w15, 0xffff
    mov  x11, 16
    amd64_cached_set_logic_flags x15, x11
    mov  x10, x15
    mov  x9, x0
    amd64_vwrite_prep 2, imm_logic16_w
    strh w10, [x9]
    amd64_vwrite_done 2, imm_logic16_w
    gret 5
    amd64_vread_bullshit 2, imm_logic16_r
    amd64_vwrite_bullshit 2, imm_logic16_w

# CMP word [mem], r16 (66 39): lhs = memory, rhs = register. [meta][disp][next_ip][reg], gret 4.
.gadget amd64_cmp_memreg16
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 2, cmp_memreg16
    ldrh w13, [x9]
    ldr  x12, [_ip, 24]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x12, lsl 3]
    and  w10, w10, 0xffff
    mov  x9, 5
    amd64_w16_addsub
    amd64_cached_set_addsub_flags 15
    gret 4
    amd64_vread_bullshit 2, cmp_memreg16

# CMP r16, word [mem] (66 3b): lhs = register, rhs = memory. [meta][disp][next_ip], reg in
# meta bits 8-11, gret 3.
.gadget amd64_regmem_cmp16
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 2, regmem_cmp16
    ldrh w10, [x9]
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x12, lsl 3]
    and  w13, w13, 0xffff
    mov  x9, 5
    amd64_w16_addsub
    amd64_cached_set_addsub_flags 15
    gret 3
    amd64_vread_bullshit 2, regmem_cmp16

# SHL/SHR/SAR r/m16 by 1 (66 d1), CL (66 d3) or imm8 (66 c1), mod==3. Same shape as
# shift8 with a 16-bit width: count masked by 31, CF the last bit out (0 past
# the width), OF for count 1 only, result written into the low 16 bits.
# packed = rm(0-3) | group(4-7) | count(8-15) | use_cl(17). gret 1.
.gadget amd64_shift16
    ldr  x8, [_ip]
    and  x11, x8, 0xf
    ubfx x9, x8, 4, 4
    ubfx x10, x8, 8, 8
    add  x13, _cpu, CPU_amd64_regs
    tbz  x8, 17, 1f
    ldrb w10, [x13, 8]               /* CL */
1:  add  x11, x13, x11, lsl 3        /* &regs[rm] */
    and  x10, x10, 31
    cbz  x10, 9f
    ldrh w13, [x11]                  /* operand, zero-extended */
    cmp  x9, 4
    b.eq 3f
    cmp  x9, 5
    b.eq 4f
    sxth w13, w13                    /* SAR on the sign-extended value */
    asr  w15, w13, w10
    sub  w12, w10, 1
    lsr  w14, w13, w12
    b    5f
3:  lsl  w15, w13, w10               /* SHL */
    mov  w12, 16
    sub  w12, w12, w10
    lsr  w14, w13, w12               /* CF = bit (16-count); 0 past 16 */
    b    5f
4:  lsr  w15, w13, w10               /* SHR */
    sub  w12, w10, 1
    lsr  w14, w13, w12
5:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 6f
    cmp  x9, 4
    b.eq 7f
    cmp  x9, 5
    b.eq 8f
    b    6f
7:  lsr  w16, w15, 15                /* SHL: OF = bit15(res) ^ CF */
    and  w16, w16, 1
    eor  w16, w16, w14
    b    6f
8:  lsr  w16, w13, 15                /* SHR: OF = sign of the source */
6:  and  w15, w15, 0xffff
    strh w15, [x11]                  /* low 16 of the slot; upper 48 preserved */
    amd64_cached_set_shift_flags 15
9:  gret_nomem 1
