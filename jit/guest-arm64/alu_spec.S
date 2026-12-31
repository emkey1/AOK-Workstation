// AArch64 guest integer gadgets fed precomputed cpu_state offsets, the
// scalar side of simd_spec.S: gen.c resolves each register (SP included) to
// its byte offset in cpu_state, so the gadget is the operation and nothing
// else. Switched by the "ospec" bit of /proc/ish/arm64_jit_fuse.
//
// Each operand is its own stream word, fetched with ldp/ldr: packing them
// into one word and unpacking with ubfx put the shifts on the critical path
// and measured 29% slower per instruction on an A10X (26% on an M4) than
// the plain loads, which the core issues in parallel.
//
// Code streams: immediate forms [d_off][n_off][imm]; register forms
// [d_off][n_off][m_off] (+[shift] for the _lsl ones); CMP/CMN drop d_off.
// A 32-bit form stores the whole 64-bit slot: the W-register op zeroes the
// upper half.

#ifndef A64_GADGET_HOST    // (frag.h, "A second host")
#include "gadgets.h"
#endif
#include "frag.h"

.text

.macro ospec_alu_imm name, op, r, flags=0
    f_gadget \name, f_alu_imm, \op, \r, \flags, _, _
.endm
ospec_alu_imm ospec_addi64, add, x
ospec_alu_imm ospec_addi32, add, w
ospec_alu_imm ospec_subi64, sub, x
ospec_alu_imm ospec_subi32, sub, w
ospec_alu_imm ospec_addsi64, adds, x, 1
ospec_alu_imm ospec_addsi32, adds, w, 1
ospec_alu_imm ospec_subsi64, subs, x, 1
ospec_alu_imm ospec_subsi32, subs, w, 1
// Logical (immediate): the decoded bitmask is the third word.
ospec_alu_imm ospec_andi64, and, x
ospec_alu_imm ospec_andi32, and, w
ospec_alu_imm ospec_orri64, orr, x
ospec_alu_imm ospec_orri32, orr, w
ospec_alu_imm ospec_eori64, eor, x
ospec_alu_imm ospec_eori32, eor, w
ospec_alu_imm ospec_andsi64, ands, x, 1
ospec_alu_imm ospec_andsi32, ands, w, 1

// CMP/CMN (immediate): flags only. [n_off][imm]
f_gadget ospec_cmpi64, f_cmp_imm, subs, x, _, _, _
f_gadget ospec_cmpi32, f_cmp_imm, subs, w, _, _, _
f_gadget ospec_cmni64, f_cmp_imm, adds, x, _, _, _
f_gadget ospec_cmni32, f_cmp_imm, adds, w, _, _, _

.macro ospec_alu_reg name, op, r, flags=0
    f_gadget \name, f_alu_reg, \op, \r, \flags, _, _
.endm
ospec_alu_reg ospec_addr64, add, x
ospec_alu_reg ospec_addr32, add, w
ospec_alu_reg ospec_subr64, sub, x
ospec_alu_reg ospec_subr32, sub, w
ospec_alu_reg ospec_andr64, and, x
ospec_alu_reg ospec_andr32, and, w
ospec_alu_reg ospec_orrr64, orr, x
ospec_alu_reg ospec_orrr32, orr, w
ospec_alu_reg ospec_eorr64, eor, x
ospec_alu_reg ospec_eorr32, eor, w
ospec_alu_reg ospec_addsr64, adds, x, 1
ospec_alu_reg ospec_addsr32, adds, w, 1
ospec_alu_reg ospec_subsr64, subs, x, 1
ospec_alu_reg ospec_subsr32, subs, w, 1
ospec_alu_reg ospec_andsr64, ands, x, 1
ospec_alu_reg ospec_andsr32, ands, w, 1

// ADD/SUB with Rm shifted left by a constant (address arithmetic).
// [d_off][n_off][m_off][shift]
.macro ospec_alu_reg_lsl name, op, r
    f_gadget \name, f_alu_reg_lsl, \op, \r, _, _, _
.endm
ospec_alu_reg_lsl ospec_addr_lsl64, add, x
ospec_alu_reg_lsl ospec_addr_lsl32, add, w
ospec_alu_reg_lsl ospec_subr_lsl64, sub, x
ospec_alu_reg_lsl ospec_subr_lsl32, sub, w

// CMP/CMN (register): [n_off][m_off]
f_gadget ospec_cmpr64, f_cmp_reg, subs, x, _, _, _
f_gadget ospec_cmpr32, f_cmp_reg, subs, w, _, _, _
f_gadget ospec_cmnr64, f_cmp_reg, adds, x, _, _, _
f_gadget ospec_cmnr32, f_cmp_reg, adds, w, _, _, _

// UBFM/SBFM with real registers: LSL/LSR/ASR by a constant, UBFX/SBFX,
// UBFIZ, the extends. [d_off][n_off][L][S], the generic gadget's two shift
// counts (dpextra.S) as their own words. The generic ubfm was 3% of the
// gadgets Python runs and 10% of 7-Zip's, and decoded five fields and took
// four branches to do two shifts.
f_gadget ospec_ubfm64, f_bfm, lsrv, x, _, _, _
f_gadget ospec_ubfm32, f_bfm, lsrv, w, _, _, _
f_gadget ospec_sbfm64, f_bfm, asrv, x, _, _, _
f_gadget ospec_sbfm32, f_bfm, asrv, w, _, _, _

// Add/subtract with carry and the multiplies, with real registers: what
// bignum arithmetic is made of (RSA and the key exchanges of ssh and TLS: 37%
// of the gadgets an `openssl genrsa` ran), and what the generic adcsbc and
// dp3src gadgets decoded six fields and took a branch tree to do.
.irp op, adc, adcs, sbc, sbcs
.ifc \op, adc
f_gadget ospec_\op\()64, f_adc, \op, x, 0, 0, _
f_gadget ospec_\op\()32, f_adc, \op, w, 0, 0, _
f_gadget ospec_\op\()64_nf, f_adc, \op, x, 0, 1, _
f_gadget ospec_\op\()32_nf, f_adc, \op, w, 0, 1, _
.endif
.ifc \op, sbc
f_gadget ospec_\op\()64, f_adc, \op, x, 0, 0, _
f_gadget ospec_\op\()32, f_adc, \op, w, 0, 0, _
f_gadget ospec_\op\()64_nf, f_adc, \op, x, 0, 1, _
f_gadget ospec_\op\()32_nf, f_adc, \op, w, 0, 1, _
.endif
.ifc \op, adcs
f_gadget ospec_\op\()64, f_adc, \op, x, 1, 0, _
f_gadget ospec_\op\()32, f_adc, \op, w, 1, 0, _
f_gadget ospec_\op\()64_nf, f_adc, \op, x, 1, 1, _
f_gadget ospec_\op\()32_nf, f_adc, \op, w, 1, 1, _
.endif
.ifc \op, sbcs
f_gadget ospec_\op\()64, f_adc, \op, x, 1, 0, _
f_gadget ospec_\op\()32, f_adc, \op, w, 1, 0, _
f_gadget ospec_\op\()64_nf, f_adc, \op, x, 1, 1, _
f_gadget ospec_\op\()32_nf, f_adc, \op, w, 1, 1, _
.endif
.endr
f_gadget ospec_mul64, f_alu_reg, mul, x, 0, _, _
f_gadget ospec_mul32, f_alu_reg, mul, w, 0, _, _
f_gadget ospec_umulh, f_alu_reg, umulh, x, 0, _, _
f_gadget ospec_smulh, f_alu_reg, smulh, x, 0, _, _
f_gadget ospec_madd64, f_madd, madd, x, _, _, _
f_gadget ospec_madd32, f_madd, madd, w, _, _, _
f_gadget ospec_msub64, f_madd, msub, x, _, _, _
f_gadget ospec_msub32, f_madd, msub, w, _, _, _
f_gadget ospec_umull, f_mull, umull, _, _, _, _
f_gadget ospec_smull, f_mull, smull, _, _, _, _

// The 2-source group (divides, shifts by a register) and the 1-source one,
// slot-fed, and the conditional selects and compares, one gadget a condition:
// dpextra.S's generic dp2src, dp1src and [cond_*][csel or ccmp] decoded all of
// this at run time, and had no bodies to stitch. (_nf: see f_adc.)
f_gadget ospec_udiv64, f_alu_reg, udiv, x, 0, _, _
f_gadget ospec_udiv32, f_alu_reg, udiv, w, 0, _, _
f_gadget ospec_sdiv64, f_alu_reg, sdiv, x, 0, _, _
f_gadget ospec_sdiv32, f_alu_reg, sdiv, w, 0, _, _
f_gadget ospec_lslv64, f_alu_reg, lslv, x, 0, _, _
f_gadget ospec_lslv32, f_alu_reg, lslv, w, 0, _, _
f_gadget ospec_lsrv64, f_alu_reg, lsrv, x, 0, _, _
f_gadget ospec_lsrv32, f_alu_reg, lsrv, w, 0, _, _
f_gadget ospec_asrv64, f_alu_reg, asrv, x, 0, _, _
f_gadget ospec_asrv32, f_alu_reg, asrv, w, 0, _, _
f_gadget ospec_rorv64, f_alu_reg, rorv, x, 0, _, _
f_gadget ospec_rorv32, f_alu_reg, rorv, w, 0, _, _
f_gadget ospec_rbit64, f_alu1, rbit, x, _, _, _
f_gadget ospec_rbit32, f_alu1, rbit, w, _, _, _
f_gadget ospec_rev16_64, f_alu1, rev16, x, _, _, _
f_gadget ospec_rev16_32, f_alu1, rev16, w, _, _, _
f_gadget ospec_rev64, f_alu1, rev, x, _, _, _
f_gadget ospec_rev32, f_alu1, rev, w, _, _, _
f_gadget ospec_clz64, f_alu1, clz, x, _, _, _
f_gadget ospec_clz32, f_alu1, clz, w, _, _, _
f_gadget ospec_cls64, f_alu1, cls, x, _, _, _
f_gadget ospec_cls32, f_alu1, cls, w, _, _, _
f_gadget ospec_rev32_64, f_alu1, rev32, x, _, _, _
f_gadget ospec_csel_eq64, f_csel, csel, x, eq, 0, _
f_gadget ospec_csel_eq64_nf, f_csel, csel, x, eq, 1, _
f_gadget ospec_csel_eq32, f_csel, csel, w, eq, 0, _
f_gadget ospec_csel_eq32_nf, f_csel, csel, w, eq, 1, _
f_gadget ospec_csinc_eq64, f_csel, csinc, x, eq, 0, _
f_gadget ospec_csinc_eq64_nf, f_csel, csinc, x, eq, 1, _
f_gadget ospec_csinc_eq32, f_csel, csinc, w, eq, 0, _
f_gadget ospec_csinc_eq32_nf, f_csel, csinc, w, eq, 1, _
f_gadget ospec_csinv_eq64, f_csel, csinv, x, eq, 0, _
f_gadget ospec_csinv_eq64_nf, f_csel, csinv, x, eq, 1, _
f_gadget ospec_csinv_eq32, f_csel, csinv, w, eq, 0, _
f_gadget ospec_csinv_eq32_nf, f_csel, csinv, w, eq, 1, _
f_gadget ospec_csneg_eq64, f_csel, csneg, x, eq, 0, _
f_gadget ospec_csneg_eq64_nf, f_csel, csneg, x, eq, 1, _
f_gadget ospec_csneg_eq32, f_csel, csneg, w, eq, 0, _
f_gadget ospec_csneg_eq32_nf, f_csel, csneg, w, eq, 1, _
f_gadget ospec_ccmpr_eq64, f_ccmp, x, eq, 0, 0, _
f_gadget ospec_ccmpr_eq64_nf, f_ccmp, x, eq, 0, 1, _
f_gadget ospec_ccmpr_eq32, f_ccmp, w, eq, 0, 0, _
f_gadget ospec_ccmpr_eq32_nf, f_ccmp, w, eq, 0, 1, _
f_gadget ospec_ccmpi_eq64, f_ccmp, x, eq, 1, 0, _
f_gadget ospec_ccmpi_eq64_nf, f_ccmp, x, eq, 1, 1, _
f_gadget ospec_ccmpi_eq32, f_ccmp, w, eq, 1, 0, _
f_gadget ospec_ccmpi_eq32_nf, f_ccmp, w, eq, 1, 1, _
f_gadget ospec_csel_ne64, f_csel, csel, x, ne, 0, _
f_gadget ospec_csel_ne64_nf, f_csel, csel, x, ne, 1, _
f_gadget ospec_csel_ne32, f_csel, csel, w, ne, 0, _
f_gadget ospec_csel_ne32_nf, f_csel, csel, w, ne, 1, _
f_gadget ospec_csinc_ne64, f_csel, csinc, x, ne, 0, _
f_gadget ospec_csinc_ne64_nf, f_csel, csinc, x, ne, 1, _
f_gadget ospec_csinc_ne32, f_csel, csinc, w, ne, 0, _
f_gadget ospec_csinc_ne32_nf, f_csel, csinc, w, ne, 1, _
f_gadget ospec_csinv_ne64, f_csel, csinv, x, ne, 0, _
f_gadget ospec_csinv_ne64_nf, f_csel, csinv, x, ne, 1, _
f_gadget ospec_csinv_ne32, f_csel, csinv, w, ne, 0, _
f_gadget ospec_csinv_ne32_nf, f_csel, csinv, w, ne, 1, _
f_gadget ospec_csneg_ne64, f_csel, csneg, x, ne, 0, _
f_gadget ospec_csneg_ne64_nf, f_csel, csneg, x, ne, 1, _
f_gadget ospec_csneg_ne32, f_csel, csneg, w, ne, 0, _
f_gadget ospec_csneg_ne32_nf, f_csel, csneg, w, ne, 1, _
f_gadget ospec_ccmpr_ne64, f_ccmp, x, ne, 0, 0, _
f_gadget ospec_ccmpr_ne64_nf, f_ccmp, x, ne, 0, 1, _
f_gadget ospec_ccmpr_ne32, f_ccmp, w, ne, 0, 0, _
f_gadget ospec_ccmpr_ne32_nf, f_ccmp, w, ne, 0, 1, _
f_gadget ospec_ccmpi_ne64, f_ccmp, x, ne, 1, 0, _
f_gadget ospec_ccmpi_ne64_nf, f_ccmp, x, ne, 1, 1, _
f_gadget ospec_ccmpi_ne32, f_ccmp, w, ne, 1, 0, _
f_gadget ospec_ccmpi_ne32_nf, f_ccmp, w, ne, 1, 1, _
f_gadget ospec_csel_cs64, f_csel, csel, x, cs, 0, _
f_gadget ospec_csel_cs64_nf, f_csel, csel, x, cs, 1, _
f_gadget ospec_csel_cs32, f_csel, csel, w, cs, 0, _
f_gadget ospec_csel_cs32_nf, f_csel, csel, w, cs, 1, _
f_gadget ospec_csinc_cs64, f_csel, csinc, x, cs, 0, _
f_gadget ospec_csinc_cs64_nf, f_csel, csinc, x, cs, 1, _
f_gadget ospec_csinc_cs32, f_csel, csinc, w, cs, 0, _
f_gadget ospec_csinc_cs32_nf, f_csel, csinc, w, cs, 1, _
f_gadget ospec_csinv_cs64, f_csel, csinv, x, cs, 0, _
f_gadget ospec_csinv_cs64_nf, f_csel, csinv, x, cs, 1, _
f_gadget ospec_csinv_cs32, f_csel, csinv, w, cs, 0, _
f_gadget ospec_csinv_cs32_nf, f_csel, csinv, w, cs, 1, _
f_gadget ospec_csneg_cs64, f_csel, csneg, x, cs, 0, _
f_gadget ospec_csneg_cs64_nf, f_csel, csneg, x, cs, 1, _
f_gadget ospec_csneg_cs32, f_csel, csneg, w, cs, 0, _
f_gadget ospec_csneg_cs32_nf, f_csel, csneg, w, cs, 1, _
f_gadget ospec_ccmpr_cs64, f_ccmp, x, cs, 0, 0, _
f_gadget ospec_ccmpr_cs64_nf, f_ccmp, x, cs, 0, 1, _
f_gadget ospec_ccmpr_cs32, f_ccmp, w, cs, 0, 0, _
f_gadget ospec_ccmpr_cs32_nf, f_ccmp, w, cs, 0, 1, _
f_gadget ospec_ccmpi_cs64, f_ccmp, x, cs, 1, 0, _
f_gadget ospec_ccmpi_cs64_nf, f_ccmp, x, cs, 1, 1, _
f_gadget ospec_ccmpi_cs32, f_ccmp, w, cs, 1, 0, _
f_gadget ospec_ccmpi_cs32_nf, f_ccmp, w, cs, 1, 1, _
f_gadget ospec_csel_cc64, f_csel, csel, x, cc, 0, _
f_gadget ospec_csel_cc64_nf, f_csel, csel, x, cc, 1, _
f_gadget ospec_csel_cc32, f_csel, csel, w, cc, 0, _
f_gadget ospec_csel_cc32_nf, f_csel, csel, w, cc, 1, _
f_gadget ospec_csinc_cc64, f_csel, csinc, x, cc, 0, _
f_gadget ospec_csinc_cc64_nf, f_csel, csinc, x, cc, 1, _
f_gadget ospec_csinc_cc32, f_csel, csinc, w, cc, 0, _
f_gadget ospec_csinc_cc32_nf, f_csel, csinc, w, cc, 1, _
f_gadget ospec_csinv_cc64, f_csel, csinv, x, cc, 0, _
f_gadget ospec_csinv_cc64_nf, f_csel, csinv, x, cc, 1, _
f_gadget ospec_csinv_cc32, f_csel, csinv, w, cc, 0, _
f_gadget ospec_csinv_cc32_nf, f_csel, csinv, w, cc, 1, _
f_gadget ospec_csneg_cc64, f_csel, csneg, x, cc, 0, _
f_gadget ospec_csneg_cc64_nf, f_csel, csneg, x, cc, 1, _
f_gadget ospec_csneg_cc32, f_csel, csneg, w, cc, 0, _
f_gadget ospec_csneg_cc32_nf, f_csel, csneg, w, cc, 1, _
f_gadget ospec_ccmpr_cc64, f_ccmp, x, cc, 0, 0, _
f_gadget ospec_ccmpr_cc64_nf, f_ccmp, x, cc, 0, 1, _
f_gadget ospec_ccmpr_cc32, f_ccmp, w, cc, 0, 0, _
f_gadget ospec_ccmpr_cc32_nf, f_ccmp, w, cc, 0, 1, _
f_gadget ospec_ccmpi_cc64, f_ccmp, x, cc, 1, 0, _
f_gadget ospec_ccmpi_cc64_nf, f_ccmp, x, cc, 1, 1, _
f_gadget ospec_ccmpi_cc32, f_ccmp, w, cc, 1, 0, _
f_gadget ospec_ccmpi_cc32_nf, f_ccmp, w, cc, 1, 1, _
f_gadget ospec_csel_mi64, f_csel, csel, x, mi, 0, _
f_gadget ospec_csel_mi64_nf, f_csel, csel, x, mi, 1, _
f_gadget ospec_csel_mi32, f_csel, csel, w, mi, 0, _
f_gadget ospec_csel_mi32_nf, f_csel, csel, w, mi, 1, _
f_gadget ospec_csinc_mi64, f_csel, csinc, x, mi, 0, _
f_gadget ospec_csinc_mi64_nf, f_csel, csinc, x, mi, 1, _
f_gadget ospec_csinc_mi32, f_csel, csinc, w, mi, 0, _
f_gadget ospec_csinc_mi32_nf, f_csel, csinc, w, mi, 1, _
f_gadget ospec_csinv_mi64, f_csel, csinv, x, mi, 0, _
f_gadget ospec_csinv_mi64_nf, f_csel, csinv, x, mi, 1, _
f_gadget ospec_csinv_mi32, f_csel, csinv, w, mi, 0, _
f_gadget ospec_csinv_mi32_nf, f_csel, csinv, w, mi, 1, _
f_gadget ospec_csneg_mi64, f_csel, csneg, x, mi, 0, _
f_gadget ospec_csneg_mi64_nf, f_csel, csneg, x, mi, 1, _
f_gadget ospec_csneg_mi32, f_csel, csneg, w, mi, 0, _
f_gadget ospec_csneg_mi32_nf, f_csel, csneg, w, mi, 1, _
f_gadget ospec_ccmpr_mi64, f_ccmp, x, mi, 0, 0, _
f_gadget ospec_ccmpr_mi64_nf, f_ccmp, x, mi, 0, 1, _
f_gadget ospec_ccmpr_mi32, f_ccmp, w, mi, 0, 0, _
f_gadget ospec_ccmpr_mi32_nf, f_ccmp, w, mi, 0, 1, _
f_gadget ospec_ccmpi_mi64, f_ccmp, x, mi, 1, 0, _
f_gadget ospec_ccmpi_mi64_nf, f_ccmp, x, mi, 1, 1, _
f_gadget ospec_ccmpi_mi32, f_ccmp, w, mi, 1, 0, _
f_gadget ospec_ccmpi_mi32_nf, f_ccmp, w, mi, 1, 1, _
f_gadget ospec_csel_pl64, f_csel, csel, x, pl, 0, _
f_gadget ospec_csel_pl64_nf, f_csel, csel, x, pl, 1, _
f_gadget ospec_csel_pl32, f_csel, csel, w, pl, 0, _
f_gadget ospec_csel_pl32_nf, f_csel, csel, w, pl, 1, _
f_gadget ospec_csinc_pl64, f_csel, csinc, x, pl, 0, _
f_gadget ospec_csinc_pl64_nf, f_csel, csinc, x, pl, 1, _
f_gadget ospec_csinc_pl32, f_csel, csinc, w, pl, 0, _
f_gadget ospec_csinc_pl32_nf, f_csel, csinc, w, pl, 1, _
f_gadget ospec_csinv_pl64, f_csel, csinv, x, pl, 0, _
f_gadget ospec_csinv_pl64_nf, f_csel, csinv, x, pl, 1, _
f_gadget ospec_csinv_pl32, f_csel, csinv, w, pl, 0, _
f_gadget ospec_csinv_pl32_nf, f_csel, csinv, w, pl, 1, _
f_gadget ospec_csneg_pl64, f_csel, csneg, x, pl, 0, _
f_gadget ospec_csneg_pl64_nf, f_csel, csneg, x, pl, 1, _
f_gadget ospec_csneg_pl32, f_csel, csneg, w, pl, 0, _
f_gadget ospec_csneg_pl32_nf, f_csel, csneg, w, pl, 1, _
f_gadget ospec_ccmpr_pl64, f_ccmp, x, pl, 0, 0, _
f_gadget ospec_ccmpr_pl64_nf, f_ccmp, x, pl, 0, 1, _
f_gadget ospec_ccmpr_pl32, f_ccmp, w, pl, 0, 0, _
f_gadget ospec_ccmpr_pl32_nf, f_ccmp, w, pl, 0, 1, _
f_gadget ospec_ccmpi_pl64, f_ccmp, x, pl, 1, 0, _
f_gadget ospec_ccmpi_pl64_nf, f_ccmp, x, pl, 1, 1, _
f_gadget ospec_ccmpi_pl32, f_ccmp, w, pl, 1, 0, _
f_gadget ospec_ccmpi_pl32_nf, f_ccmp, w, pl, 1, 1, _
f_gadget ospec_csel_vs64, f_csel, csel, x, vs, 0, _
f_gadget ospec_csel_vs64_nf, f_csel, csel, x, vs, 1, _
f_gadget ospec_csel_vs32, f_csel, csel, w, vs, 0, _
f_gadget ospec_csel_vs32_nf, f_csel, csel, w, vs, 1, _
f_gadget ospec_csinc_vs64, f_csel, csinc, x, vs, 0, _
f_gadget ospec_csinc_vs64_nf, f_csel, csinc, x, vs, 1, _
f_gadget ospec_csinc_vs32, f_csel, csinc, w, vs, 0, _
f_gadget ospec_csinc_vs32_nf, f_csel, csinc, w, vs, 1, _
f_gadget ospec_csinv_vs64, f_csel, csinv, x, vs, 0, _
f_gadget ospec_csinv_vs64_nf, f_csel, csinv, x, vs, 1, _
f_gadget ospec_csinv_vs32, f_csel, csinv, w, vs, 0, _
f_gadget ospec_csinv_vs32_nf, f_csel, csinv, w, vs, 1, _
f_gadget ospec_csneg_vs64, f_csel, csneg, x, vs, 0, _
f_gadget ospec_csneg_vs64_nf, f_csel, csneg, x, vs, 1, _
f_gadget ospec_csneg_vs32, f_csel, csneg, w, vs, 0, _
f_gadget ospec_csneg_vs32_nf, f_csel, csneg, w, vs, 1, _
f_gadget ospec_ccmpr_vs64, f_ccmp, x, vs, 0, 0, _
f_gadget ospec_ccmpr_vs64_nf, f_ccmp, x, vs, 0, 1, _
f_gadget ospec_ccmpr_vs32, f_ccmp, w, vs, 0, 0, _
f_gadget ospec_ccmpr_vs32_nf, f_ccmp, w, vs, 0, 1, _
f_gadget ospec_ccmpi_vs64, f_ccmp, x, vs, 1, 0, _
f_gadget ospec_ccmpi_vs64_nf, f_ccmp, x, vs, 1, 1, _
f_gadget ospec_ccmpi_vs32, f_ccmp, w, vs, 1, 0, _
f_gadget ospec_ccmpi_vs32_nf, f_ccmp, w, vs, 1, 1, _
f_gadget ospec_csel_vc64, f_csel, csel, x, vc, 0, _
f_gadget ospec_csel_vc64_nf, f_csel, csel, x, vc, 1, _
f_gadget ospec_csel_vc32, f_csel, csel, w, vc, 0, _
f_gadget ospec_csel_vc32_nf, f_csel, csel, w, vc, 1, _
f_gadget ospec_csinc_vc64, f_csel, csinc, x, vc, 0, _
f_gadget ospec_csinc_vc64_nf, f_csel, csinc, x, vc, 1, _
f_gadget ospec_csinc_vc32, f_csel, csinc, w, vc, 0, _
f_gadget ospec_csinc_vc32_nf, f_csel, csinc, w, vc, 1, _
f_gadget ospec_csinv_vc64, f_csel, csinv, x, vc, 0, _
f_gadget ospec_csinv_vc64_nf, f_csel, csinv, x, vc, 1, _
f_gadget ospec_csinv_vc32, f_csel, csinv, w, vc, 0, _
f_gadget ospec_csinv_vc32_nf, f_csel, csinv, w, vc, 1, _
f_gadget ospec_csneg_vc64, f_csel, csneg, x, vc, 0, _
f_gadget ospec_csneg_vc64_nf, f_csel, csneg, x, vc, 1, _
f_gadget ospec_csneg_vc32, f_csel, csneg, w, vc, 0, _
f_gadget ospec_csneg_vc32_nf, f_csel, csneg, w, vc, 1, _
f_gadget ospec_ccmpr_vc64, f_ccmp, x, vc, 0, 0, _
f_gadget ospec_ccmpr_vc64_nf, f_ccmp, x, vc, 0, 1, _
f_gadget ospec_ccmpr_vc32, f_ccmp, w, vc, 0, 0, _
f_gadget ospec_ccmpr_vc32_nf, f_ccmp, w, vc, 0, 1, _
f_gadget ospec_ccmpi_vc64, f_ccmp, x, vc, 1, 0, _
f_gadget ospec_ccmpi_vc64_nf, f_ccmp, x, vc, 1, 1, _
f_gadget ospec_ccmpi_vc32, f_ccmp, w, vc, 1, 0, _
f_gadget ospec_ccmpi_vc32_nf, f_ccmp, w, vc, 1, 1, _
f_gadget ospec_csel_hi64, f_csel, csel, x, hi, 0, _
f_gadget ospec_csel_hi64_nf, f_csel, csel, x, hi, 1, _
f_gadget ospec_csel_hi32, f_csel, csel, w, hi, 0, _
f_gadget ospec_csel_hi32_nf, f_csel, csel, w, hi, 1, _
f_gadget ospec_csinc_hi64, f_csel, csinc, x, hi, 0, _
f_gadget ospec_csinc_hi64_nf, f_csel, csinc, x, hi, 1, _
f_gadget ospec_csinc_hi32, f_csel, csinc, w, hi, 0, _
f_gadget ospec_csinc_hi32_nf, f_csel, csinc, w, hi, 1, _
f_gadget ospec_csinv_hi64, f_csel, csinv, x, hi, 0, _
f_gadget ospec_csinv_hi64_nf, f_csel, csinv, x, hi, 1, _
f_gadget ospec_csinv_hi32, f_csel, csinv, w, hi, 0, _
f_gadget ospec_csinv_hi32_nf, f_csel, csinv, w, hi, 1, _
f_gadget ospec_csneg_hi64, f_csel, csneg, x, hi, 0, _
f_gadget ospec_csneg_hi64_nf, f_csel, csneg, x, hi, 1, _
f_gadget ospec_csneg_hi32, f_csel, csneg, w, hi, 0, _
f_gadget ospec_csneg_hi32_nf, f_csel, csneg, w, hi, 1, _
f_gadget ospec_ccmpr_hi64, f_ccmp, x, hi, 0, 0, _
f_gadget ospec_ccmpr_hi64_nf, f_ccmp, x, hi, 0, 1, _
f_gadget ospec_ccmpr_hi32, f_ccmp, w, hi, 0, 0, _
f_gadget ospec_ccmpr_hi32_nf, f_ccmp, w, hi, 0, 1, _
f_gadget ospec_ccmpi_hi64, f_ccmp, x, hi, 1, 0, _
f_gadget ospec_ccmpi_hi64_nf, f_ccmp, x, hi, 1, 1, _
f_gadget ospec_ccmpi_hi32, f_ccmp, w, hi, 1, 0, _
f_gadget ospec_ccmpi_hi32_nf, f_ccmp, w, hi, 1, 1, _
f_gadget ospec_csel_ls64, f_csel, csel, x, ls, 0, _
f_gadget ospec_csel_ls64_nf, f_csel, csel, x, ls, 1, _
f_gadget ospec_csel_ls32, f_csel, csel, w, ls, 0, _
f_gadget ospec_csel_ls32_nf, f_csel, csel, w, ls, 1, _
f_gadget ospec_csinc_ls64, f_csel, csinc, x, ls, 0, _
f_gadget ospec_csinc_ls64_nf, f_csel, csinc, x, ls, 1, _
f_gadget ospec_csinc_ls32, f_csel, csinc, w, ls, 0, _
f_gadget ospec_csinc_ls32_nf, f_csel, csinc, w, ls, 1, _
f_gadget ospec_csinv_ls64, f_csel, csinv, x, ls, 0, _
f_gadget ospec_csinv_ls64_nf, f_csel, csinv, x, ls, 1, _
f_gadget ospec_csinv_ls32, f_csel, csinv, w, ls, 0, _
f_gadget ospec_csinv_ls32_nf, f_csel, csinv, w, ls, 1, _
f_gadget ospec_csneg_ls64, f_csel, csneg, x, ls, 0, _
f_gadget ospec_csneg_ls64_nf, f_csel, csneg, x, ls, 1, _
f_gadget ospec_csneg_ls32, f_csel, csneg, w, ls, 0, _
f_gadget ospec_csneg_ls32_nf, f_csel, csneg, w, ls, 1, _
f_gadget ospec_ccmpr_ls64, f_ccmp, x, ls, 0, 0, _
f_gadget ospec_ccmpr_ls64_nf, f_ccmp, x, ls, 0, 1, _
f_gadget ospec_ccmpr_ls32, f_ccmp, w, ls, 0, 0, _
f_gadget ospec_ccmpr_ls32_nf, f_ccmp, w, ls, 0, 1, _
f_gadget ospec_ccmpi_ls64, f_ccmp, x, ls, 1, 0, _
f_gadget ospec_ccmpi_ls64_nf, f_ccmp, x, ls, 1, 1, _
f_gadget ospec_ccmpi_ls32, f_ccmp, w, ls, 1, 0, _
f_gadget ospec_ccmpi_ls32_nf, f_ccmp, w, ls, 1, 1, _
f_gadget ospec_csel_ge64, f_csel, csel, x, ge, 0, _
f_gadget ospec_csel_ge64_nf, f_csel, csel, x, ge, 1, _
f_gadget ospec_csel_ge32, f_csel, csel, w, ge, 0, _
f_gadget ospec_csel_ge32_nf, f_csel, csel, w, ge, 1, _
f_gadget ospec_csinc_ge64, f_csel, csinc, x, ge, 0, _
f_gadget ospec_csinc_ge64_nf, f_csel, csinc, x, ge, 1, _
f_gadget ospec_csinc_ge32, f_csel, csinc, w, ge, 0, _
f_gadget ospec_csinc_ge32_nf, f_csel, csinc, w, ge, 1, _
f_gadget ospec_csinv_ge64, f_csel, csinv, x, ge, 0, _
f_gadget ospec_csinv_ge64_nf, f_csel, csinv, x, ge, 1, _
f_gadget ospec_csinv_ge32, f_csel, csinv, w, ge, 0, _
f_gadget ospec_csinv_ge32_nf, f_csel, csinv, w, ge, 1, _
f_gadget ospec_csneg_ge64, f_csel, csneg, x, ge, 0, _
f_gadget ospec_csneg_ge64_nf, f_csel, csneg, x, ge, 1, _
f_gadget ospec_csneg_ge32, f_csel, csneg, w, ge, 0, _
f_gadget ospec_csneg_ge32_nf, f_csel, csneg, w, ge, 1, _
f_gadget ospec_ccmpr_ge64, f_ccmp, x, ge, 0, 0, _
f_gadget ospec_ccmpr_ge64_nf, f_ccmp, x, ge, 0, 1, _
f_gadget ospec_ccmpr_ge32, f_ccmp, w, ge, 0, 0, _
f_gadget ospec_ccmpr_ge32_nf, f_ccmp, w, ge, 0, 1, _
f_gadget ospec_ccmpi_ge64, f_ccmp, x, ge, 1, 0, _
f_gadget ospec_ccmpi_ge64_nf, f_ccmp, x, ge, 1, 1, _
f_gadget ospec_ccmpi_ge32, f_ccmp, w, ge, 1, 0, _
f_gadget ospec_ccmpi_ge32_nf, f_ccmp, w, ge, 1, 1, _
f_gadget ospec_csel_lt64, f_csel, csel, x, lt, 0, _
f_gadget ospec_csel_lt64_nf, f_csel, csel, x, lt, 1, _
f_gadget ospec_csel_lt32, f_csel, csel, w, lt, 0, _
f_gadget ospec_csel_lt32_nf, f_csel, csel, w, lt, 1, _
f_gadget ospec_csinc_lt64, f_csel, csinc, x, lt, 0, _
f_gadget ospec_csinc_lt64_nf, f_csel, csinc, x, lt, 1, _
f_gadget ospec_csinc_lt32, f_csel, csinc, w, lt, 0, _
f_gadget ospec_csinc_lt32_nf, f_csel, csinc, w, lt, 1, _
f_gadget ospec_csinv_lt64, f_csel, csinv, x, lt, 0, _
f_gadget ospec_csinv_lt64_nf, f_csel, csinv, x, lt, 1, _
f_gadget ospec_csinv_lt32, f_csel, csinv, w, lt, 0, _
f_gadget ospec_csinv_lt32_nf, f_csel, csinv, w, lt, 1, _
f_gadget ospec_csneg_lt64, f_csel, csneg, x, lt, 0, _
f_gadget ospec_csneg_lt64_nf, f_csel, csneg, x, lt, 1, _
f_gadget ospec_csneg_lt32, f_csel, csneg, w, lt, 0, _
f_gadget ospec_csneg_lt32_nf, f_csel, csneg, w, lt, 1, _
f_gadget ospec_ccmpr_lt64, f_ccmp, x, lt, 0, 0, _
f_gadget ospec_ccmpr_lt64_nf, f_ccmp, x, lt, 0, 1, _
f_gadget ospec_ccmpr_lt32, f_ccmp, w, lt, 0, 0, _
f_gadget ospec_ccmpr_lt32_nf, f_ccmp, w, lt, 0, 1, _
f_gadget ospec_ccmpi_lt64, f_ccmp, x, lt, 1, 0, _
f_gadget ospec_ccmpi_lt64_nf, f_ccmp, x, lt, 1, 1, _
f_gadget ospec_ccmpi_lt32, f_ccmp, w, lt, 1, 0, _
f_gadget ospec_ccmpi_lt32_nf, f_ccmp, w, lt, 1, 1, _
f_gadget ospec_csel_gt64, f_csel, csel, x, gt, 0, _
f_gadget ospec_csel_gt64_nf, f_csel, csel, x, gt, 1, _
f_gadget ospec_csel_gt32, f_csel, csel, w, gt, 0, _
f_gadget ospec_csel_gt32_nf, f_csel, csel, w, gt, 1, _
f_gadget ospec_csinc_gt64, f_csel, csinc, x, gt, 0, _
f_gadget ospec_csinc_gt64_nf, f_csel, csinc, x, gt, 1, _
f_gadget ospec_csinc_gt32, f_csel, csinc, w, gt, 0, _
f_gadget ospec_csinc_gt32_nf, f_csel, csinc, w, gt, 1, _
f_gadget ospec_csinv_gt64, f_csel, csinv, x, gt, 0, _
f_gadget ospec_csinv_gt64_nf, f_csel, csinv, x, gt, 1, _
f_gadget ospec_csinv_gt32, f_csel, csinv, w, gt, 0, _
f_gadget ospec_csinv_gt32_nf, f_csel, csinv, w, gt, 1, _
f_gadget ospec_csneg_gt64, f_csel, csneg, x, gt, 0, _
f_gadget ospec_csneg_gt64_nf, f_csel, csneg, x, gt, 1, _
f_gadget ospec_csneg_gt32, f_csel, csneg, w, gt, 0, _
f_gadget ospec_csneg_gt32_nf, f_csel, csneg, w, gt, 1, _
f_gadget ospec_ccmpr_gt64, f_ccmp, x, gt, 0, 0, _
f_gadget ospec_ccmpr_gt64_nf, f_ccmp, x, gt, 0, 1, _
f_gadget ospec_ccmpr_gt32, f_ccmp, w, gt, 0, 0, _
f_gadget ospec_ccmpr_gt32_nf, f_ccmp, w, gt, 0, 1, _
f_gadget ospec_ccmpi_gt64, f_ccmp, x, gt, 1, 0, _
f_gadget ospec_ccmpi_gt64_nf, f_ccmp, x, gt, 1, 1, _
f_gadget ospec_ccmpi_gt32, f_ccmp, w, gt, 1, 0, _
f_gadget ospec_ccmpi_gt32_nf, f_ccmp, w, gt, 1, 1, _
f_gadget ospec_csel_le64, f_csel, csel, x, le, 0, _
f_gadget ospec_csel_le64_nf, f_csel, csel, x, le, 1, _
f_gadget ospec_csel_le32, f_csel, csel, w, le, 0, _
f_gadget ospec_csel_le32_nf, f_csel, csel, w, le, 1, _
f_gadget ospec_csinc_le64, f_csel, csinc, x, le, 0, _
f_gadget ospec_csinc_le64_nf, f_csel, csinc, x, le, 1, _
f_gadget ospec_csinc_le32, f_csel, csinc, w, le, 0, _
f_gadget ospec_csinc_le32_nf, f_csel, csinc, w, le, 1, _
f_gadget ospec_csinv_le64, f_csel, csinv, x, le, 0, _
f_gadget ospec_csinv_le64_nf, f_csel, csinv, x, le, 1, _
f_gadget ospec_csinv_le32, f_csel, csinv, w, le, 0, _
f_gadget ospec_csinv_le32_nf, f_csel, csinv, w, le, 1, _
f_gadget ospec_csneg_le64, f_csel, csneg, x, le, 0, _
f_gadget ospec_csneg_le64_nf, f_csel, csneg, x, le, 1, _
f_gadget ospec_csneg_le32, f_csel, csneg, w, le, 0, _
f_gadget ospec_csneg_le32_nf, f_csel, csneg, w, le, 1, _
f_gadget ospec_ccmpr_le64, f_ccmp, x, le, 0, 0, _
f_gadget ospec_ccmpr_le64_nf, f_ccmp, x, le, 0, 1, _
f_gadget ospec_ccmpr_le32, f_ccmp, w, le, 0, 0, _
f_gadget ospec_ccmpr_le32_nf, f_ccmp, w, le, 0, 1, _
f_gadget ospec_ccmpi_le64, f_ccmp, x, le, 1, 0, _
f_gadget ospec_ccmpi_le64_nf, f_ccmp, x, le, 1, 1, _
f_gadget ospec_ccmpi_le32, f_ccmp, w, le, 1, 0, _
f_gadget ospec_ccmpi_le32_nf, f_ccmp, w, le, 1, 1, _

// Rotates, shifted and inverted logic, extended adds, the carry on its own:
// what hashing and checksums are made of (sha, blake2, md5: the generic extr
// gadget alone was 18% of what coreutils' digests ran), and what the generic
// logical_reg, addsub_reg, addsub_ext and extr gadgets decoded at run time.
f_gadget ospec_ror64, f_alu_imm, rorv, x, 0, _, _
f_gadget ospec_ror32, f_alu_imm, rorv, w, 0, _, _
f_gadget ospec_mvn64, f_mvn, x, _, _, _, _
f_gadget ospec_mvn32, f_mvn, w, _, _, _, _
f_gadget ospec_bicr64, f_alu_reg, bic, x, 0, _, _
f_gadget ospec_bicr32, f_alu_reg, bic, w, 0, _, _
f_gadget ospec_ornr64, f_alu_reg, orn, x, 0, _, _
f_gadget ospec_ornr32, f_alu_reg, orn, w, 0, _, _
f_gadget ospec_eonr64, f_alu_reg, eon, x, 0, _, _
f_gadget ospec_eonr32, f_alu_reg, eon, w, 0, _, _
f_gadget ospec_and_lsl64, f_alu_reg_sh, and, x, lslv, _, _
f_gadget ospec_and_lsl32, f_alu_reg_sh, and, w, lslv, _, _
f_gadget ospec_and_lsr64, f_alu_reg_sh, and, x, lsrv, _, _
f_gadget ospec_and_lsr32, f_alu_reg_sh, and, w, lsrv, _, _
f_gadget ospec_and_asr64, f_alu_reg_sh, and, x, asrv, _, _
f_gadget ospec_and_asr32, f_alu_reg_sh, and, w, asrv, _, _
f_gadget ospec_and_ror64, f_alu_reg_sh, and, x, rorv, _, _
f_gadget ospec_and_ror32, f_alu_reg_sh, and, w, rorv, _, _
f_gadget ospec_orr_lsl64, f_alu_reg_sh, orr, x, lslv, _, _
f_gadget ospec_orr_lsl32, f_alu_reg_sh, orr, w, lslv, _, _
f_gadget ospec_orr_lsr64, f_alu_reg_sh, orr, x, lsrv, _, _
f_gadget ospec_orr_lsr32, f_alu_reg_sh, orr, w, lsrv, _, _
f_gadget ospec_orr_asr64, f_alu_reg_sh, orr, x, asrv, _, _
f_gadget ospec_orr_asr32, f_alu_reg_sh, orr, w, asrv, _, _
f_gadget ospec_orr_ror64, f_alu_reg_sh, orr, x, rorv, _, _
f_gadget ospec_orr_ror32, f_alu_reg_sh, orr, w, rorv, _, _
f_gadget ospec_eor_lsl64, f_alu_reg_sh, eor, x, lslv, _, _
f_gadget ospec_eor_lsl32, f_alu_reg_sh, eor, w, lslv, _, _
f_gadget ospec_eor_lsr64, f_alu_reg_sh, eor, x, lsrv, _, _
f_gadget ospec_eor_lsr32, f_alu_reg_sh, eor, w, lsrv, _, _
f_gadget ospec_eor_asr64, f_alu_reg_sh, eor, x, asrv, _, _
f_gadget ospec_eor_asr32, f_alu_reg_sh, eor, w, asrv, _, _
f_gadget ospec_eor_ror64, f_alu_reg_sh, eor, x, rorv, _, _
f_gadget ospec_eor_ror32, f_alu_reg_sh, eor, w, rorv, _, _
f_gadget ospec_bic_lsl64, f_alu_reg_sh, bic, x, lslv, _, _
f_gadget ospec_bic_lsl32, f_alu_reg_sh, bic, w, lslv, _, _
f_gadget ospec_bic_lsr64, f_alu_reg_sh, bic, x, lsrv, _, _
f_gadget ospec_bic_lsr32, f_alu_reg_sh, bic, w, lsrv, _, _
f_gadget ospec_bic_asr64, f_alu_reg_sh, bic, x, asrv, _, _
f_gadget ospec_bic_asr32, f_alu_reg_sh, bic, w, asrv, _, _
f_gadget ospec_bic_ror64, f_alu_reg_sh, bic, x, rorv, _, _
f_gadget ospec_bic_ror32, f_alu_reg_sh, bic, w, rorv, _, _
f_gadget ospec_orn_lsl64, f_alu_reg_sh, orn, x, lslv, _, _
f_gadget ospec_orn_lsl32, f_alu_reg_sh, orn, w, lslv, _, _
f_gadget ospec_orn_lsr64, f_alu_reg_sh, orn, x, lsrv, _, _
f_gadget ospec_orn_lsr32, f_alu_reg_sh, orn, w, lsrv, _, _
f_gadget ospec_orn_asr64, f_alu_reg_sh, orn, x, asrv, _, _
f_gadget ospec_orn_asr32, f_alu_reg_sh, orn, w, asrv, _, _
f_gadget ospec_orn_ror64, f_alu_reg_sh, orn, x, rorv, _, _
f_gadget ospec_orn_ror32, f_alu_reg_sh, orn, w, rorv, _, _
f_gadget ospec_eon_lsl64, f_alu_reg_sh, eon, x, lslv, _, _
f_gadget ospec_eon_lsl32, f_alu_reg_sh, eon, w, lslv, _, _
f_gadget ospec_eon_lsr64, f_alu_reg_sh, eon, x, lsrv, _, _
f_gadget ospec_eon_lsr32, f_alu_reg_sh, eon, w, lsrv, _, _
f_gadget ospec_eon_asr64, f_alu_reg_sh, eon, x, asrv, _, _
f_gadget ospec_eon_asr32, f_alu_reg_sh, eon, w, asrv, _, _
f_gadget ospec_eon_ror64, f_alu_reg_sh, eon, x, rorv, _, _
f_gadget ospec_eon_ror32, f_alu_reg_sh, eon, w, rorv, _, _
f_gadget ospec_addr_lsr64, f_alu_reg_sh, add, x, lsrv, _, _
f_gadget ospec_addr_lsr32, f_alu_reg_sh, add, w, lsrv, _, _
f_gadget ospec_addr_asr64, f_alu_reg_sh, add, x, asrv, _, _
f_gadget ospec_addr_asr32, f_alu_reg_sh, add, w, asrv, _, _
f_gadget ospec_add_uxtw64, f_alu_ext, add, x, uxtw, _, _
f_gadget ospec_add_sxtw64, f_alu_ext, add, x, sxtw, _, _
f_gadget ospec_add_uxtb64, f_alu_ext, add, x, uxtb, _, _
f_gadget ospec_add_uxth64, f_alu_ext, add, x, uxth, _, _
f_gadget ospec_add_sxtb64, f_alu_ext, add, x, sxtb, _, _
f_gadget ospec_add_sxth64, f_alu_ext, add, x, sxth, _, _
f_gadget ospec_add_uxtb32, f_alu_ext, add, w, uxtb, _, _
f_gadget ospec_add_uxth32, f_alu_ext, add, w, uxth, _, _
f_gadget ospec_add_sxtb32, f_alu_ext, add, w, sxtb, _, _
f_gadget ospec_add_sxth32, f_alu_ext, add, w, sxth, _, _
f_gadget ospec_subr_lsr64, f_alu_reg_sh, sub, x, lsrv, _, _
f_gadget ospec_subr_lsr32, f_alu_reg_sh, sub, w, lsrv, _, _
f_gadget ospec_subr_asr64, f_alu_reg_sh, sub, x, asrv, _, _
f_gadget ospec_subr_asr32, f_alu_reg_sh, sub, w, asrv, _, _
f_gadget ospec_sub_uxtw64, f_alu_ext, sub, x, uxtw, _, _
f_gadget ospec_sub_sxtw64, f_alu_ext, sub, x, sxtw, _, _
f_gadget ospec_sub_uxtb64, f_alu_ext, sub, x, uxtb, _, _
f_gadget ospec_sub_uxth64, f_alu_ext, sub, x, uxth, _, _
f_gadget ospec_sub_sxtb64, f_alu_ext, sub, x, sxtb, _, _
f_gadget ospec_sub_sxth64, f_alu_ext, sub, x, sxth, _, _
f_gadget ospec_sub_uxtb32, f_alu_ext, sub, w, uxtb, _, _
f_gadget ospec_sub_uxth32, f_alu_ext, sub, w, uxth, _, _
f_gadget ospec_sub_sxtb32, f_alu_ext, sub, w, sxtb, _, _
f_gadget ospec_sub_sxth32, f_alu_ext, sub, w, sxth, _, _
f_gadget ospec_adcz64, f_adc_z, adc, x, 0, 0, _
f_gadget ospec_adcz64_nf, f_adc_z, adc, x, 0, 1, _
f_gadget ospec_adcz32, f_adc_z, adc, w, 0, 0, _
f_gadget ospec_adcz32_nf, f_adc_z, adc, w, 0, 1, _
f_gadget ospec_adcsz64, f_adc_z, adcs, x, 1, 0, _
f_gadget ospec_adcsz64_nf, f_adc_z, adcs, x, 1, 1, _
f_gadget ospec_adcsz32, f_adc_z, adcs, w, 1, 0, _
f_gadget ospec_adcsz32_nf, f_adc_z, adcs, w, 1, 1, _
f_gadget ospec_sbcz64, f_adc_z, sbc, x, 0, 0, _
f_gadget ospec_sbcz64_nf, f_adc_z, sbc, x, 0, 1, _
f_gadget ospec_sbcz32, f_adc_z, sbc, w, 0, 0, _
f_gadget ospec_sbcz32_nf, f_adc_z, sbc, w, 0, 1, _
f_gadget ospec_sbcsz64, f_adc_z, sbcs, x, 1, 0, _
f_gadget ospec_sbcsz64_nf, f_adc_z, sbcs, x, 1, 1, _
f_gadget ospec_sbcsz32, f_adc_z, sbcs, w, 1, 0, _
f_gadget ospec_sbcsz32_nf, f_adc_z, sbcs, w, 1, 1, _
