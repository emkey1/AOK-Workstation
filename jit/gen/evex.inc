// Part of jit/gen.c, which #includes it here: EVEX (AVX-512), for both x86
// guests. Not compiled on its own: kept in gen.c's translation unit, which
// every part of the translator shares: gen() and the gadget macros inline into
// each emission.

// Whether an EVEX opcode has an imm8 after its operand (the decoder reads it
// before the lookup): the 0F3A map, and the 0F map's shift groups, CMPPS/PD
// and the shuffles.
static inline bool evex_has_imm8(unsigned map, unsigned op) {
    return map == 3 || (map == 1 && ((op >= 0x70 && op <= 0x73) || op == 0xc2 || (op >= 0xc4 && op <= 0xc6)));
}

#if defined(__aarch64__)
// ---- EVEX (AVX-512): jit/gadgets-aarch64/evex.inc's frames ----
//
// An entry gives the opcode's operand roles (kind), the VEX.W it requires,
// the element size masking works at (esz, log2 bytes), the embedded
// broadcast's element (bcast, log2 bytes; 0: none, EVEX.b with memory is
// #UD), the memory operand's tuple for disp8*N, whether a memory operand
// must be aligned to the vector length, and whether masking is #UD.
enum evex_kind {
    EVK_L3,     // dst = reg, s1 = vvvv, s2 = r/m
    EVK_L2,     // dst = reg, s2 = r/m (as s1 too); vvvv must be 1111b
    EVK_LOAD,   // dst = reg, s2 = r/m: a move; vvvv 1111b
    EVK_STORE,  // r/m = reg: a move to memory (masked: only the elements the mask enables) or a register
    EVK_TOMASK, // k[reg] = s1 OP s2, element by element (the compares, VPTESTM/NM); zeroing only
    EVK_SHI,    // dst = vvvv, s2 = r/m: the imm8 shifts and rotates (a group in ModRM.reg)
    EVK_BCAST,  // dst = reg, s2 = r/m, vvvv 1111b: a broadcast (the frame's flags pick the quarter)
    EVK_BCASTG, // dst = reg, s2 = the r/m GPR (staged), vvvv 1111b: VPBROADCASTB/W/D/Q from a GPR
    EVK_SCAL,   // a scalar op: as EVK_L3 at VL 128, element 0 masked (the rest s1's), memory 1 << esz bytes
    EVK_TOMASKS,// a scalar compare into an opmask: as EVK_TOMASK at VL 128, memory 1 << esz bytes
    EVK_FULL,   // as EVK_L3, on evex_full's whole-vector frame (the lane-crossing ops)
    EVK_FULL1,  // as EVK_FULL with vvvv 1111b: dst = reg, the source s2 = r/m
    EVK_FULL8,  // as EVK_FULL, word bit 39 (VINSERT*32x8/64x4)
    EVK_EXTRACT,  // r/m (an xmm, or a masked store) = a 128-bit lane of reg: VEXTRACT*32x4/64x2
    EVK_EXTRACT8, // ... a 256-bit half: VEXTRACT*32x8/64x4
    EVK_V2M,    // k[reg] = each element's sign of the r/m register (VPMOVB2M ...): vvvv 1111b, no mask
    EVK_M2V,    // dst = reg, from the r/m k register (VPMOVM2B ...): vvvv 1111b, no mask
    EVK_EXT,    // dst = reg, s2 = r/m of VL >> ld bytes: VPMOVSX/ZX; vvvv 1111b
    EVK_NARROW, // r/m (a register, or memory of VL >> ld bytes) = reg narrowed: VPMOV(S/US)*; vvvv 1111b
    EVK_COMPRESS, // r/m (a register, or memory) = reg's enabled elements packed: VPCOMPRESS*
    EVK_EXPAND, // dst = reg, the r/m's low elements spread to the enabled ones: VPEXPAND*
    EVK_GATHER, // reg = the VSIB elements the mask enables (opcode bit 0: qword indices; W: qword data)
    EVK_SCATTER,// the VSIB elements the mask enables = reg's
    EVK_CVTW,   // a widening conversion: dst = reg, s2 = r/m of VL / 2 (evex_cvtw); vvvv 1111b
    EVK_CVTN,   // a narrowing one: dst = reg of VL / 2 (VL 128: 64 bits), s2 = r/m (evex_cvtn); vvvv 1111b
    EVK_CVTNR,  // VCVTPS2PH: as EVK_CVTN with the source reg, the destination r/m (memory: VL / 2 bytes)
    EVK_CVTSI,  // VCVT(U)SI2SS/SD: as EVK_SCAL, s2 a GPR (staged) or memory of ld bytes
    EVK_CVT2GPR,// VCVT(T)SS/SD2(U)SI: the GPR reg = s2's low element (evex_cvt2gpr; gen_evex_cvt2gpr_word)
    EVK_FLAGS,  // (V)(U)COMISS/SD: EFLAGS = s1 (reg) against s2's low element (r/m: ld bytes); vvvv 1111b
    EVK_INS,    // dst = reg = s1 (vvvv) with an element from a GPR (staged) or memory of ld bytes: VPINSR*, VMOVD/Q in
    EVK_EXTR,   // r/m (a GPR, or memory of ld bytes) = an element of reg (evex_extr; gen_evex_extr_word)
    EVK_SSTORE, // VMOVSS/SD 11: memory = reg's element 0 (masked); register: rm = s1 (vvvv) <- reg's, as EVK_SCAL
};
// evex_entry.flags bits 4-7
#define EVF_MEMONLY 0x10
#define EVF_REGONLY 0x20
#define EVF_MIN256 0x40
#define EVF_MIN512 0x80
#define EVF_LEGACY 0x100
#define EVF_NOVVVV 0x200        // vvvv must be 1111b (a one-source op into an opmask: VFPCLASS)
#define EVF_L128 0x400          // EVEX.128 only: L'L must be 0 (the element moves)
#define EVF_ZEROS1 0x800        // EVK_INS into zeros, not s1 (VMOVD/VMOVQ in): vvvv 1111b; word bit 46
#define EVF_MEMNOVVVV 0x1000    // the memory form's vvvv must be 1111b (VMOVSS/SD's load)
#define EVF_EXTR_SWAP 0x2000    // EVK_EXTR with the GPR in ModRM.reg and the source r/m (VPEXTRW 0F C5)        // SSE and VEX.128 only (AESIMC, AESKEYGENASSIST): EVEX, VEX.256 #UD
enum evex_tuple { EVT_FV, EVT_FVM, EVT_FIX, EVT_DIV, EVT_DUP };  // DUP: VMOVDDUP's, 8 bytes at VL 128  // FIX: disp8 * the fixed size (ld); DIV: VL bytes >> ld
struct evex_entry {
    uint8_t map, pp, op;
    uint8_t kind, wreq, esz, bcast, tuple, align, nomask;
    void (*gadget)(void);
    uint8_t grp;                // ModRM.reg + 1 for a group (the imm8 shifts), else 0
    uint16_t flags;             // the frame's word bits 33-36 (s2's quarter 0, q & 1; merge s1; dst in), EVF_*
    uint8_t ld;                 // a memory operand of this many bytes whatever VL (0: VL's)
    uint8_t fp;                 // a float op: 1 with {er} (EVEX.b, register: RC in L'L), 2 {sae} only
};
#define EVEX_INT(X) \
    X(1, 0xfc, 0, 0, 0, paddb) X(1, 0xfd, 0, 1, 0, paddw) X(1, 0xfe, 1, 2, 2, paddd) X(1, 0xd4, 2, 3, 3, paddq) \
    X(1, 0xf8, 0, 0, 0, psubb) X(1, 0xf9, 0, 1, 0, psubw) X(1, 0xfa, 1, 2, 2, psubd) X(1, 0xfb, 2, 3, 3, psubq) \
    X(1, 0xec, 0, 0, 0, paddsb) X(1, 0xed, 0, 1, 0, paddsw) X(1, 0xdc, 0, 0, 0, paddusb) X(1, 0xdd, 0, 1, 0, paddusw) \
    X(1, 0xe8, 0, 0, 0, psubsb) X(1, 0xe9, 0, 1, 0, psubsw) X(1, 0xd8, 0, 0, 0, psubusb) X(1, 0xd9, 0, 1, 0, psubusw) \
    X(1, 0xdb, 1, 2, 2, pand) X(1, 0xdb, 2, 3, 3, pand) X(1, 0xdf, 1, 2, 2, pandn) X(1, 0xdf, 2, 3, 3, pandn) \
    X(1, 0xeb, 1, 2, 2, por) X(1, 0xeb, 2, 3, 3, por) X(1, 0xef, 1, 2, 2, pxor) X(1, 0xef, 2, 3, 3, pxor) \
    X(1, 0xda, 0, 0, 0, pminub) X(1, 0xde, 0, 0, 0, pmaxub) X(1, 0xea, 0, 1, 0, pminsw) X(1, 0xee, 0, 1, 0, pmaxsw) \
    X(1, 0xe0, 0, 0, 0, pavgb) X(1, 0xe3, 0, 1, 0, pavgw) X(1, 0xd5, 0, 1, 0, pmullw) X(1, 0xe5, 0, 1, 0, pmulhw) \
    X(1, 0xe4, 0, 1, 0, pmulhuw) X(1, 0xf4, 2, 3, 3, pmuludq) X(1, 0xf5, 0, 2, 0, pmaddwd) \
    X(1, 0x60, 0, 0, 0, punpcklbw) X(1, 0x61, 0, 1, 0, punpcklwd) X(1, 0x62, 1, 2, 2, punpckldq) \
    X(1, 0x6c, 2, 3, 3, punpcklqdq) X(1, 0x68, 0, 0, 0, punpckhbw) X(1, 0x69, 0, 1, 0, punpckhwd) \
    X(1, 0x6a, 1, 2, 2, punpckhdq) X(1, 0x6d, 2, 3, 3, punpckhqdq) X(1, 0x63, 0, 0, 0, packsswb) \
    X(1, 0x67, 0, 0, 0, packuswb) X(1, 0x6b, 1, 1, 2, packssdw) \
    X(2, 0x00, 0, 0, 0, pshufb) X(2, 0x04, 0, 1, 0, pmaddubsw) X(2, 0x0b, 0, 1, 0, pmulhrsw) \
    X(2, 0x28, 2, 3, 3, pmuldq) X(2, 0x2b, 1, 1, 2, packusdw) X(2, 0x38, 0, 0, 0, pminsb) \
    X(2, 0x39, 1, 2, 2, pminsd) X(2, 0x3a, 0, 1, 0, pminuw) X(2, 0x3b, 1, 2, 2, pminud) X(2, 0x3c, 0, 0, 0, pmaxsb) \
    X(2, 0x3d, 1, 2, 2, pmaxsd) X(2, 0x3e, 0, 1, 0, pmaxuw) X(2, 0x3f, 1, 2, 2, pmaxud) X(2, 0x40, 1, 2, 2, pmulld)
#define EVEX_INT_UN(X) X(2, 0x1c, 0, 0, 0, pabsb) X(2, 0x1d, 0, 1, 0, pabsw) X(2, 0x1e, 1, 2, 2, pabsd)
#define EVEX_DECL(map, op, w, esz, bc, n) extern void gadget_evex_vi_##n(void);
EVEX_INT(EVEX_DECL) EVEX_INT_UN(EVEX_DECL)
extern void gadget_evex_mov(void), gadget_evex_vi_psadbw(void);
extern void gadget_evex_compress0(void), gadget_evex_compress1(void), gadget_evex_compress2(void), gadget_evex_compress3(void), gadget_evex_expand0(void), gadget_evex_expand1(void), gadget_evex_expand2(void), gadget_evex_expand3(void), gadget_evex_pmov0xbd(void), gadget_evex_pmov0xbq(void), gadget_evex_pmov0xbw(void), gadget_evex_pmov0xdq(void), gadget_evex_pmov0xwd(void), gadget_evex_pmov0xwq(void), gadget_evex_pmov1xbd(void), gadget_evex_pmov1xbq(void), gadget_evex_pmov1xbw(void), gadget_evex_pmov1xdq(void), gadget_evex_pmov1xwd(void), gadget_evex_pmov1xwq(void), gadget_evex_pmov_sqxtn_db(void), gadget_evex_pmov_sqxtn_dw(void), gadget_evex_pmov_sqxtn_qb(void), gadget_evex_pmov_sqxtn_qd(void), gadget_evex_pmov_sqxtn_qw(void), gadget_evex_pmov_sqxtn_wb(void), gadget_evex_pmov_uqxtn_db(void), gadget_evex_pmov_uqxtn_dw(void), gadget_evex_pmov_uqxtn_qb(void), gadget_evex_pmov_uqxtn_qd(void), gadget_evex_pmov_uqxtn_qw(void), gadget_evex_pmov_uqxtn_wb(void), gadget_evex_pmov_xtn_db(void), gadget_evex_pmov_xtn_dw(void), gadget_evex_pmov_xtn_qb(void), gadget_evex_pmov_xtn_qd(void), gadget_evex_pmov_xtn_qw(void), gadget_evex_pmov_xtn_wb(void);
extern void gadget_evex_fma_maddsub132ps(void), gadget_evex_fma_maddsub132pd(void), gadget_evex_fma_msubadd132ps(void), gadget_evex_fma_msubadd132pd(void), gadget_evex_fma_madd132ps(void), gadget_evex_fma_madd132pd(void), gadget_evex_fma_madd132ss(void), gadget_evex_fma_madd132sd(void), gadget_evex_fma_msub132ps(void), gadget_evex_fma_msub132pd(void), gadget_evex_fma_msub132ss(void), gadget_evex_fma_msub132sd(void), gadget_evex_fma_nmadd132ps(void), gadget_evex_fma_nmadd132pd(void), gadget_evex_fma_nmadd132ss(void), gadget_evex_fma_nmadd132sd(void), gadget_evex_fma_nmsub132ps(void), gadget_evex_fma_nmsub132pd(void), gadget_evex_fma_nmsub132ss(void), gadget_evex_fma_nmsub132sd(void), gadget_evex_fma_maddsub213ps(void), gadget_evex_fma_maddsub213pd(void), gadget_evex_fma_msubadd213ps(void), gadget_evex_fma_msubadd213pd(void), gadget_evex_fma_madd213ps(void), gadget_evex_fma_madd213pd(void), gadget_evex_fma_madd213ss(void), gadget_evex_fma_madd213sd(void), gadget_evex_fma_msub213ps(void), gadget_evex_fma_msub213pd(void), gadget_evex_fma_msub213ss(void), gadget_evex_fma_msub213sd(void), gadget_evex_fma_nmadd213ps(void), gadget_evex_fma_nmadd213pd(void), gadget_evex_fma_nmadd213ss(void), gadget_evex_fma_nmadd213sd(void), gadget_evex_fma_nmsub213ps(void), gadget_evex_fma_nmsub213pd(void), gadget_evex_fma_nmsub213ss(void), gadget_evex_fma_nmsub213sd(void), gadget_evex_fma_maddsub231ps(void), gadget_evex_fma_maddsub231pd(void), gadget_evex_fma_msubadd231ps(void), gadget_evex_fma_msubadd231pd(void), gadget_evex_fma_madd231ps(void), gadget_evex_fma_madd231pd(void), gadget_evex_fma_madd231ss(void), gadget_evex_fma_madd231sd(void), gadget_evex_fma_msub231ps(void), gadget_evex_fma_msub231pd(void), gadget_evex_fma_msub231ss(void), gadget_evex_fma_msub231sd(void), gadget_evex_fma_nmadd231ps(void), gadget_evex_fma_nmadd231pd(void), gadget_evex_fma_nmadd231ss(void), gadget_evex_fma_nmadd231sd(void), gadget_evex_fma_nmsub231ps(void), gadget_evex_fma_nmsub231pd(void), gadget_evex_fma_nmsub231ss(void), gadget_evex_fma_nmsub231sd(void);
extern void gadget_evex_rcp14ps(void), gadget_evex_rcp14pd(void), gadget_evex_rcp14ss(void), gadget_evex_rcp14sd(void);
extern void gadget_evex_rsqrt14ps(void), gadget_evex_rsqrt14pd(void), gadget_evex_rsqrt14ss(void), gadget_evex_rsqrt14sd(void);
extern void gadget_evex_getexpps(void), gadget_evex_getexppd(void), gadget_evex_getexpss(void), gadget_evex_getexpsd(void);
extern void gadget_evex_getmantps(void), gadget_evex_getmantpd(void), gadget_evex_getmantss(void), gadget_evex_getmantsd(void);
extern void gadget_evex_rndscaleps(void), gadget_evex_rndscalepd(void), gadget_evex_rndscaless(void), gadget_evex_rndscalesd(void);
extern void gadget_evex_reduceps(void), gadget_evex_reducepd(void), gadget_evex_reducess(void), gadget_evex_reducesd(void);
extern void gadget_evex_scalefps(void), gadget_evex_scalefpd(void), gadget_evex_scalefss(void), gadget_evex_scalefsd(void);
extern void gadget_evex_rangeps(void), gadget_evex_rangepd(void), gadget_evex_rangess(void), gadget_evex_rangesd(void);
extern void gadget_evex_fpclassps(void), gadget_evex_fpclasspd(void), gadget_evex_fpclassss(void), gadget_evex_fpclasssd(void);
extern void gadget_evex_fixupimmps(void), gadget_evex_fixupimmpd(void), gadget_evex_fixupimmss(void), gadget_evex_fixupimmsd(void);
extern void gadget_evex_cvtdq2ps(void), gadget_evex_cvtudq2ps(void), gadget_evex_cvtqq2pd(void), gadget_evex_cvtuqq2pd(void), gadget_evex_cvtps2dq(void), gadget_evex_cvttps2dq(void), gadget_evex_cvtps2udq(void), gadget_evex_cvttps2udq(void), gadget_evex_cvtpd2qq(void), gadget_evex_cvttpd2qq(void), gadget_evex_cvtpd2uqq(void), gadget_evex_cvttpd2uqq(void);
extern void gadget_evex_cvtps2pd(void), gadget_evex_cvtdq2pd(void), gadget_evex_cvtudq2pd(void), gadget_evex_cvtps2qq(void), gadget_evex_cvttps2qq(void), gadget_evex_cvtps2uqq(void), gadget_evex_cvttps2uqq(void), gadget_evex_cvtpd2ps(void), gadget_evex_cvtqq2ps(void), gadget_evex_cvtuqq2ps(void), gadget_evex_cvtpd2dq(void), gadget_evex_cvttpd2dq(void), gadget_evex_cvtpd2udq(void), gadget_evex_cvttpd2udq(void);
extern void gadget_evex_cvtss2si32_0(void), gadget_evex_cvtss2si64_0(void), gadget_evex_cvtss2si32_1(void), gadget_evex_cvtss2si64_1(void), gadget_evex_cvttss2si32_0(void), gadget_evex_cvttss2si64_0(void), gadget_evex_cvttss2si32_1(void), gadget_evex_cvttss2si64_1(void), gadget_evex_cvtsi2ss32(void), gadget_evex_cvtsi2ss64(void), gadget_evex_cvtusi2ss32(void), gadget_evex_cvtusi2ss64(void), gadget_evex_cvtsd2si32_0(void), gadget_evex_cvtsd2si64_0(void), gadget_evex_cvtsd2si32_1(void), gadget_evex_cvtsd2si64_1(void), gadget_evex_cvttsd2si32_0(void), gadget_evex_cvttsd2si64_0(void), gadget_evex_cvttsd2si32_1(void), gadget_evex_cvttsd2si64_1(void), gadget_evex_cvtsi2sd32(void), gadget_evex_cvtsi2sd64(void), gadget_evex_cvtusi2sd32(void), gadget_evex_cvtusi2sd64(void), gadget_evex_cvtss2sd(void), gadget_evex_cvtsd2ss(void);
extern void gadget_evex_cvtph2ps(void), gadget_evex_cvtps2ph(void);
extern void gadget_evex_movsldup(void), gadget_evex_movshdup(void), gadget_evex_movddup(void), gadget_evex_bcastmb2q(void), gadget_evex_bcastmw2d(void), gadget_evex_comiss(void), gadget_evex_ucomiss(void), gadget_evex_comisd(void), gadget_evex_ucomisd(void);
extern void gadget_evex_insb(void), gadget_evex_insw(void), gadget_evex_insd(void), gadget_evex_insq(void), gadget_evex_extrb(void), gadget_evex_extrw(void), gadget_evex_extrd(void), gadget_evex_extrq(void), gadget_evex_insertps(void), gadget_evex_movlo(void), gadget_evex_movhi(void), gadget_evex_hi2lo(void), gadget_evex_movss(void), gadget_evex_movsd(void), gadget_evex_movq0(void);
extern void gadget_evex_dbpsadbw(void), gadget_evex_cvtneps2bf16(void), gadget_evex_cvtne2ps2bf16(void), gadget_evex_dpbf16ps(void);
extern void gadget_evex_aesenc(void), gadget_evex_aesenclast(void), gadget_evex_aesdec(void), gadget_evex_aesdeclast(void), gadget_evex_aesimc(void), gadget_evex_aeskeygenassist(void), gadget_evex_pclmulqdq(void);
extern void gadget_evex_pmultishiftqb(void), gadget_evex_pshldw(void), gadget_evex_pshldd(void), gadget_evex_pshldq(void), gadget_evex_pshrdw(void), gadget_evex_pshrdd(void), gadget_evex_pshrdq(void), gadget_evex_pshldvw(void), gadget_evex_pshldvd(void), gadget_evex_pshldvq(void), gadget_evex_pshrdvw(void), gadget_evex_pshrdvd(void), gadget_evex_pshrdvq(void), gadget_evex_pdpbusd(void), gadget_evex_pdpbusds(void), gadget_evex_pdpwssd(void), gadget_evex_pdpwssds(void), gadget_evex_pmadd52luq(void), gadget_evex_pmadd52huq(void), gadget_evex_popcntb(void), gadget_evex_popcntw(void), gadget_evex_pshufbitqmb(void), gadget_evex_gf2p8mulb(void), gadget_evex_gf2p8affineqb(void), gadget_evex_gf2p8affineinvqb(void);
extern void gadget_evex_pconflictd(void), gadget_evex_pconflictq(void), gadget_evex_plzcntd(void), gadget_evex_plzcntq(void), gadget_evex_pmovb2m(void), gadget_evex_pmovd2m(void), gadget_evex_pmovm2b(void), gadget_evex_pmovm2d(void), gadget_evex_pmovm2q(void), gadget_evex_pmovm2w(void), gadget_evex_pmovq2m(void), gadget_evex_pmovw2m(void), gadget_evex_popcntd(void), gadget_evex_popcntq(void);
extern void gadget_evex_alignd(void), gadget_evex_alignq(void), gadget_evex_extract(void), gadget_evex_insert(void), gadget_evex_palignr(void), gadget_evex_permb(void), gadget_evex_permd(void), gadget_evex_permi2b(void), gadget_evex_permi2d(void), gadget_evex_permi2q(void), gadget_evex_permi2w(void), gadget_evex_permilpd_i(void), gadget_evex_permilpd_v(void), gadget_evex_permilps_v(void), gadget_evex_permq(void), gadget_evex_permqi(void), gadget_evex_permt2b(void), gadget_evex_permt2d(void), gadget_evex_permt2q(void), gadget_evex_permt2w(void), gadget_evex_permw(void), gadget_evex_pshufd(void), gadget_evex_pshufhw(void), gadget_evex_pshuflw(void), gadget_evex_shuf4(void), gadget_evex_shufpd(void), gadget_evex_shufps(void);
extern void gadget_evex_xf_addpd(void), gadget_evex_xf_addps(void), gadget_evex_xf_addsd(void), gadget_evex_xf_addss(void), gadget_evex_xf_cmppd(void), gadget_evex_xf_cmpps(void), gadget_evex_xf_cmpsd(void), gadget_evex_xf_cmpss(void), gadget_evex_xf_divpd(void), gadget_evex_xf_divps(void), gadget_evex_xf_divsd(void), gadget_evex_xf_divss(void), gadget_evex_xf_maxpd(void), gadget_evex_xf_maxps(void), gadget_evex_xf_maxsd(void), gadget_evex_xf_maxss(void), gadget_evex_xf_minpd(void), gadget_evex_xf_minps(void), gadget_evex_xf_minsd(void), gadget_evex_xf_minss(void), gadget_evex_xf_mulpd(void), gadget_evex_xf_mulps(void), gadget_evex_xf_mulsd(void), gadget_evex_xf_mulss(void), gadget_evex_xf_sqrtpd(void), gadget_evex_xf_sqrtps(void), gadget_evex_xf_sqrtsd(void), gadget_evex_xf_sqrtss(void), gadget_evex_xf_subpd(void), gadget_evex_xf_subps(void), gadget_evex_xf_subsd(void), gadget_evex_xf_subss(void);
extern void gadget_evex_bcast_b(void), gadget_evex_bcast_d(void), gadget_evex_bcast_q(void), gadget_evex_bcast_w(void), gadget_evex_blendm(void), gadget_evex_pabsq(void), gadget_evex_pmaxsq(void), gadget_evex_pmaxuq(void), gadget_evex_pminsq(void), gadget_evex_pminuq(void), gadget_evex_pmullq(void), gadget_evex_pslldq(void), gadget_evex_psrldq(void), gadget_evex_pternlog(void), gadget_evex_roli_d(void), gadget_evex_roli_q(void), gadget_evex_rolv_d(void), gadget_evex_rolv_q(void), gadget_evex_rori_d(void), gadget_evex_rori_q(void), gadget_evex_rorv_d(void), gadget_evex_rorv_q(void), gadget_evex_shi_slld(void), gadget_evex_shi_sllq(void), gadget_evex_shi_sllw(void), gadget_evex_shi_srad(void), gadget_evex_shi_sraq(void), gadget_evex_shi_sraw(void), gadget_evex_shi_srld(void), gadget_evex_shi_srlq(void), gadget_evex_shi_srlw(void), gadget_evex_shv_slld(void), gadget_evex_shv_sllq(void), gadget_evex_shv_sllw(void), gadget_evex_shv_srad(void), gadget_evex_shv_sraq(void), gadget_evex_shv_sraw(void), gadget_evex_shv_srld(void), gadget_evex_shv_srlq(void), gadget_evex_shv_srlw(void), gadget_evex_shx_slld(void), gadget_evex_shx_sllq(void), gadget_evex_shx_sllw(void), gadget_evex_shx_srad(void), gadget_evex_shx_sraq(void), gadget_evex_shx_sraw(void), gadget_evex_shx_srld(void), gadget_evex_shx_srlq(void), gadget_evex_shx_srlw(void);
extern void gadget_evex_pcmpeqb(void), gadget_evex_pcmpeqw(void), gadget_evex_pcmpeqd(void), gadget_evex_pcmpeqq(void), gadget_evex_pcmpgtb(void), gadget_evex_pcmpgtw(void), gadget_evex_pcmpgtd(void), gadget_evex_pcmpgtq(void), gadget_evex_pcmpb(void), gadget_evex_pcmpw(void), gadget_evex_pcmpd(void), gadget_evex_pcmpq(void), gadget_evex_pcmpub(void), gadget_evex_pcmpuw(void), gadget_evex_pcmpud(void), gadget_evex_pcmpuq(void), gadget_evex_ptestmb(void), gadget_evex_ptestmw(void), gadget_evex_ptestmd(void), gadget_evex_ptestmq(void), gadget_evex_ptestnmb(void), gadget_evex_ptestnmw(void), gadget_evex_ptestnmd(void), gadget_evex_ptestnmq(void);

#define EVEX_ROW(map, op, w, esz, bc, n) {map, 1, op, EVK_L3, w, esz, bc, bc ? EVT_FV : EVT_FVM, 0, 0, gadget_evex_vi_##n, 0, 0, 0, 0},
#define EVEX_ROW_UN(map, op, w, esz, bc, n) {map, 1, op, EVK_L2, w, esz, bc, bc ? EVT_FV : EVT_FVM, 0, 0, gadget_evex_vi_##n, 0, 0, 0, 0},
static const struct evex_entry evex_table[] = {
    // the moves: VMOVDQA32/64, VMOVDQU8/16/32/64, VMOVUPS/PD, VMOVAPS/PD
    {1, 1, 0x6f, EVK_LOAD, 1, 2, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x6f, EVK_LOAD, 2, 3, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 2, 0x6f, EVK_LOAD, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 2, 0x6f, EVK_LOAD, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 3, 0x6f, EVK_LOAD, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 3, 0x6f, EVK_LOAD, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 1, 0x7f, EVK_STORE, 1, 2, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x7f, EVK_STORE, 2, 3, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 2, 0x7f, EVK_STORE, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 2, 0x7f, EVK_STORE, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 3, 0x7f, EVK_STORE, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 3, 0x7f, EVK_STORE, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 0, 0x10, EVK_LOAD, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x10, EVK_LOAD, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 0, 0x11, EVK_STORE, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x11, EVK_STORE, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 0, 0x28, EVK_LOAD, 1, 2, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x28, EVK_LOAD, 2, 3, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0},
    {1, 0, 0x29, EVK_STORE, 1, 2, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0}, {1, 1, 0x29, EVK_STORE, 2, 3, 0, EVT_FVM, 1, 0, gadget_evex_mov, 0, 0, 0, 0},
    // the integer ops (vex.inc's bodies); VPSADBW takes no mask
    EVEX_INT(EVEX_ROW) EVEX_INT_UN(EVEX_ROW_UN)
    {1, 1, 0xf6, EVK_L3, 0, 3, 0, EVT_FVM, 0, 1, gadget_evex_vi_psadbw, 0, 0, 0, 0},
    // the compares and tests into an opmask
    {1, 1, 0x74, EVK_TOMASK, 0, 0, 0, EVT_FVM, 0, 0, gadget_evex_pcmpeqb, 0, 0, 0, 0},
    {1, 1, 0x75, EVK_TOMASK, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_pcmpeqw, 0, 0, 0, 0},
    {1, 1, 0x76, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pcmpeqd, 0, 0, 0, 0},
    {1, 1, 0x64, EVK_TOMASK, 0, 0, 0, EVT_FVM, 0, 0, gadget_evex_pcmpgtb, 0, 0, 0, 0},
    {1, 1, 0x65, EVK_TOMASK, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_pcmpgtw, 0, 0, 0, 0},
    {1, 1, 0x66, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pcmpgtd, 0, 0, 0, 0},
    {2, 1, 0x29, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pcmpeqq, 0, 0, 0, 0},
    {2, 1, 0x37, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pcmpgtq, 0, 0, 0, 0},
    {3, 1, 0x3f, EVK_TOMASK, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_pcmpb, 0, 0, 0, 0},
    {3, 1, 0x3f, EVK_TOMASK, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pcmpw, 0, 0, 0, 0},
    {3, 1, 0x3e, EVK_TOMASK, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_pcmpub, 0, 0, 0, 0},
    {3, 1, 0x3e, EVK_TOMASK, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pcmpuw, 0, 0, 0, 0},
    {3, 1, 0x1f, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pcmpd, 0, 0, 0, 0},
    {3, 1, 0x1f, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pcmpq, 0, 0, 0, 0},
    {3, 1, 0x1e, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pcmpud, 0, 0, 0, 0},
    {3, 1, 0x1e, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pcmpuq, 0, 0, 0, 0},
    {2, 1, 0x26, EVK_TOMASK, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_ptestmb, 0, 0, 0, 0},
    {2, 1, 0x26, EVK_TOMASK, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_ptestmw, 0, 0, 0, 0},
    {2, 1, 0x27, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_ptestmd, 0, 0, 0, 0},
    {2, 1, 0x27, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_ptestmq, 0, 0, 0, 0},
    {2, 2, 0x26, EVK_TOMASK, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_ptestnmb, 0, 0, 0, 0},
    {2, 2, 0x26, EVK_TOMASK, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_ptestnmw, 0, 0, 0, 0},
    {2, 2, 0x27, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_ptestnmd, 0, 0, 0, 0},
    {2, 2, 0x27, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_ptestnmq, 0, 0, 0, 0},
    // the shifts and rotates, the qword ops, VPTERNLOG, VPBLENDM, the broadcasts, the non-temporal moves
    {1, 1, 0x71, EVK_SHI, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_shi_srlw, 3, 0, 0, 0},
    {1, 1, 0x71, EVK_SHI, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_shi_sraw, 5, 0, 0, 0},
    {1, 1, 0x71, EVK_SHI, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_shi_sllw, 7, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rori_d, 1, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rori_q, 1, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_roli_d, 2, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_roli_q, 2, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shi_srld, 3, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shi_srad, 5, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shi_sraq, 5, 0, 0, 0},
    {1, 1, 0x72, EVK_SHI, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shi_slld, 7, 0, 0, 0},
    {1, 1, 0x73, EVK_SHI, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shi_srlq, 3, 0, 0, 0},
    {1, 1, 0x73, EVK_SHI, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shi_sllq, 7, 0, 0, 0},
    {1, 1, 0x73, EVK_SHI, 0, 3, 0, EVT_FVM, 0, 1, gadget_evex_psrldq, 4, 0, 0, 0},
    {1, 1, 0x73, EVK_SHI, 0, 3, 0, EVT_FVM, 0, 1, gadget_evex_pslldq, 8, 0, 0, 0},
    {1, 1, 0xd1, EVK_L3, 0, 1, 0, EVT_FIX, 0, 0, gadget_evex_shx_srlw, 0, 1, 16, 0},
    {1, 1, 0xd2, EVK_L3, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_shx_srld, 0, 1, 16, 0},
    {1, 1, 0xd3, EVK_L3, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_shx_srlq, 0, 1, 16, 0},
    {1, 1, 0xe1, EVK_L3, 0, 1, 0, EVT_FIX, 0, 0, gadget_evex_shx_sraw, 0, 1, 16, 0},
    {1, 1, 0xe2, EVK_L3, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_shx_srad, 0, 1, 16, 0},
    {1, 1, 0xe2, EVK_L3, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_shx_sraq, 0, 1, 16, 0},
    {1, 1, 0xf1, EVK_L3, 0, 1, 0, EVT_FIX, 0, 0, gadget_evex_shx_sllw, 0, 1, 16, 0},
    {1, 1, 0xf2, EVK_L3, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_shx_slld, 0, 1, 16, 0},
    {1, 1, 0xf3, EVK_L3, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_shx_sllq, 0, 1, 16, 0},
    {2, 1, 0x45, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shv_srld, 0, 0, 0, 0},
    {2, 1, 0x45, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shv_srlq, 0, 0, 0, 0},
    {2, 1, 0x46, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shv_srad, 0, 0, 0, 0},
    {2, 1, 0x46, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shv_sraq, 0, 0, 0, 0},
    {2, 1, 0x47, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shv_slld, 0, 0, 0, 0},
    {2, 1, 0x47, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shv_sllq, 0, 0, 0, 0},
    {2, 1, 0x10, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_shv_srlw, 0, 0, 0, 0},
    {2, 1, 0x11, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_shv_sraw, 0, 0, 0, 0},
    {2, 1, 0x12, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_shv_sllw, 0, 0, 0, 0},
    {2, 1, 0x15, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rolv_d, 0, 0, 0, 0},
    {2, 1, 0x15, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rolv_q, 0, 0, 0, 0},
    {2, 1, 0x14, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rorv_d, 0, 0, 0, 0},
    {2, 1, 0x14, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rorv_q, 0, 0, 0, 0},
    {2, 1, 0x39, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pminsq, 0, 0, 0, 0},
    {2, 1, 0x3b, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pminuq, 0, 0, 0, 0},
    {2, 1, 0x3d, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pmaxsq, 0, 0, 0, 0},
    {2, 1, 0x3f, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pmaxuq, 0, 0, 0, 0},
    {2, 1, 0x40, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pmullq, 0, 0, 0, 0},
    {2, 1, 0x1f, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pabsq, 0, 0, 0, 0},
    {3, 1, 0x25, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pternlog, 0, 8, 0, 0},
    {3, 1, 0x25, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pternlog, 0, 8, 0, 0},
    {2, 1, 0x64, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x64, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x65, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x65, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x66, EVK_L3, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x66, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_blendm, 0, 4, 0, 0},
    {2, 1, 0x78, EVK_BCAST, 1, 0, 0, EVT_FIX, 0, 0, gadget_evex_bcast_b, 0, 1, 1, 0},
    {2, 1, 0x79, EVK_BCAST, 1, 1, 0, EVT_FIX, 0, 0, gadget_evex_bcast_w, 0, 1, 2, 0},
    {2, 1, 0x58, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_bcast_d, 0, 1, 4, 0},
    {2, 1, 0x59, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_bcast_q, 0, 1, 8, 0},
    {2, 1, 0x59, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_bcast_q, 0, 1, 8, 0},
    {2, 1, 0x18, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_bcast_d, 0, 1, 4, 0},
    {2, 1, 0x19, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_bcast_q, 0, 65, 8, 0},
    {2, 1, 0x19, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_bcast_q, 0, 65, 8, 0},
    {2, 1, 0x5a, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 81, 16, 0},
    {2, 1, 0x5a, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 81, 16, 0},
    {2, 1, 0x1a, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 81, 16, 0},
    {2, 1, 0x1a, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 81, 16, 0},
    {2, 1, 0x5b, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 146, 32, 0},
    {2, 1, 0x5b, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 146, 32, 0},
    {2, 1, 0x1b, EVK_BCAST, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 146, 32, 0},
    {2, 1, 0x1b, EVK_BCAST, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_mov, 0, 146, 32, 0},
    {2, 1, 0x7a, EVK_BCASTG, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_bcast_b, 0, 33, 0, 0},
    {2, 1, 0x7b, EVK_BCASTG, 1, 1, 0, EVT_FVM, 0, 0, gadget_evex_bcast_w, 0, 33, 0, 0},
    {2, 1, 0x7c, EVK_BCASTG, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_bcast_d, 0, 33, 0, 0},
    {2, 1, 0x7c, EVK_BCASTG, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_bcast_q, 0, 33, 0, 0},
    {1, 1, 0xe7, EVK_STORE, 1, 2, 0, EVT_FVM, 1, 1, gadget_evex_mov, 0, 16, 0, 0},
    {1, 0, 0x2b, EVK_STORE, 1, 2, 0, EVT_FVM, 1, 1, gadget_evex_mov, 0, 16, 0, 0},
    {1, 1, 0x2b, EVK_STORE, 2, 3, 0, EVT_FVM, 1, 1, gadget_evex_mov, 0, 16, 0, 0},
    {2, 1, 0x2a, EVK_LOAD, 1, 2, 0, EVT_FVM, 1, 1, gadget_evex_mov, 0, 16, 0, 0},
    // floating point
    {1, 0, 0x58, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_addps, 0, 0, 0, 1},
    {1, 1, 0x58, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_addpd, 0, 0, 0, 1},
    {1, 2, 0x58, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_addss, 0, 0, 4, 1},
    {1, 3, 0x58, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_addsd, 0, 0, 8, 1},
    {1, 0, 0x59, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_mulps, 0, 0, 0, 1},
    {1, 1, 0x59, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_mulpd, 0, 0, 0, 1},
    {1, 2, 0x59, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_mulss, 0, 0, 4, 1},
    {1, 3, 0x59, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_mulsd, 0, 0, 8, 1},
    {1, 0, 0x5c, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_subps, 0, 0, 0, 1},
    {1, 1, 0x5c, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_subpd, 0, 0, 0, 1},
    {1, 2, 0x5c, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_subss, 0, 0, 4, 1},
    {1, 3, 0x5c, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_subsd, 0, 0, 8, 1},
    {1, 0, 0x5e, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_divps, 0, 0, 0, 1},
    {1, 1, 0x5e, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_divpd, 0, 0, 0, 1},
    {1, 2, 0x5e, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_divss, 0, 0, 4, 1},
    {1, 3, 0x5e, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_divsd, 0, 0, 8, 1},
    {1, 0, 0x5d, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_minps, 0, 0, 0, 2},
    {1, 1, 0x5d, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_minpd, 0, 0, 0, 2},
    {1, 2, 0x5d, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_minss, 0, 0, 4, 2},
    {1, 3, 0x5d, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_minsd, 0, 0, 8, 2},
    {1, 0, 0x5f, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_maxps, 0, 0, 0, 2},
    {1, 1, 0x5f, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_maxpd, 0, 0, 0, 2},
    {1, 2, 0x5f, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_maxss, 0, 0, 4, 2},
    {1, 3, 0x5f, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_maxsd, 0, 0, 8, 2},
    {1, 0, 0x51, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_sqrtps, 0, 0, 0, 1},
    {1, 1, 0x51, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_sqrtpd, 0, 0, 0, 1},
    {1, 2, 0x51, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_sqrtss, 0, 0, 4, 1},
    {1, 3, 0x51, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_sqrtsd, 0, 0, 8, 1},
    {1, 0, 0xc2, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_xf_cmpps, 0, 0, 0, 2},
    {1, 1, 0xc2, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_xf_cmppd, 0, 0, 0, 2},
    {1, 2, 0xc2, EVK_TOMASKS, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_xf_cmpss, 0, 0, 4, 2},
    {1, 3, 0xc2, EVK_TOMASKS, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_xf_cmpsd, 0, 0, 8, 2},
    // the lane-crossing ops (evex_full) and the in-lane shuffles
    {2, 1, 0x36, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permd, 0, 64, 0, 0},
    {2, 1, 0x36, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permq, 0, 64, 0, 0},
    {2, 1, 0x16, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permd, 0, 64, 0, 0},
    {2, 1, 0x16, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permq, 0, 64, 0, 0},
    {2, 1, 0x8d, EVK_FULL, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_permb, 0, 0, 0, 0},
    {2, 1, 0x8d, EVK_FULL, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_permw, 0, 0, 0, 0},
    {3, 1, 0x00, EVK_FULL1, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permqi, 0, 64, 0, 0},
    {3, 1, 0x01, EVK_FULL1, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permqi, 0, 64, 0, 0},
    {2, 1, 0x75, EVK_FULL, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_permi2b, 0, 0, 0, 0},
    {2, 1, 0x75, EVK_FULL, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_permi2w, 0, 0, 0, 0},
    {2, 1, 0x7d, EVK_FULL, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_permt2b, 0, 0, 0, 0},
    {2, 1, 0x7d, EVK_FULL, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_permt2w, 0, 0, 0, 0},
    {2, 1, 0x76, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permi2d, 0, 0, 0, 0},
    {2, 1, 0x76, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permi2q, 0, 0, 0, 0},
    {2, 1, 0x77, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permi2d, 0, 0, 0, 0},
    {2, 1, 0x77, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permi2q, 0, 0, 0, 0},
    {2, 1, 0x7e, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permt2d, 0, 0, 0, 0},
    {2, 1, 0x7e, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permt2q, 0, 0, 0, 0},
    {2, 1, 0x7f, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permt2d, 0, 0, 0, 0},
    {2, 1, 0x7f, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permt2q, 0, 0, 0, 0},
    {3, 1, 0x03, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_alignd, 0, 0, 0, 0},
    {3, 1, 0x03, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_alignq, 0, 0, 0, 0},
    {3, 1, 0x43, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shuf4, 0, 64, 0, 0},
    {3, 1, 0x43, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shuf4, 0, 64, 0, 0},
    {3, 1, 0x23, EVK_FULL, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shuf4, 0, 64, 0, 0},
    {3, 1, 0x23, EVK_FULL, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shuf4, 0, 64, 0, 0},
    {3, 1, 0x38, EVK_FULL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 64, 16, 0},
    {3, 1, 0x38, EVK_FULL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 64, 16, 0},
    {3, 1, 0x18, EVK_FULL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 64, 16, 0},
    {3, 1, 0x18, EVK_FULL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 64, 16, 0},
    {3, 1, 0x3a, EVK_FULL8, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 128, 32, 0},
    {3, 1, 0x3a, EVK_FULL8, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 128, 32, 0},
    {3, 1, 0x1a, EVK_FULL8, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 128, 32, 0},
    {3, 1, 0x1a, EVK_FULL8, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_insert, 0, 128, 32, 0},
    {3, 1, 0x39, EVK_EXTRACT, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 64, 16, 0},
    {3, 1, 0x39, EVK_EXTRACT, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 64, 16, 0},
    {3, 1, 0x19, EVK_EXTRACT, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 64, 16, 0},
    {3, 1, 0x19, EVK_EXTRACT, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 64, 16, 0},
    {3, 1, 0x3b, EVK_EXTRACT8, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 128, 32, 0},
    {3, 1, 0x3b, EVK_EXTRACT8, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 128, 32, 0},
    {3, 1, 0x1b, EVK_EXTRACT8, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 128, 32, 0},
    {3, 1, 0x1b, EVK_EXTRACT8, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_extract, 0, 128, 32, 0},
    {1, 1, 0x70, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshufd, 0, 0, 0, 0},
    {1, 2, 0x70, EVK_L2, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshufhw, 0, 0, 0, 0},
    {1, 3, 0x70, EVK_L2, 0, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshuflw, 0, 0, 0, 0},
    {1, 0, 0xc6, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_shufps, 0, 0, 0, 0},
    {1, 1, 0xc6, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_shufpd, 0, 0, 0, 0},
    {3, 1, 0x04, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshufd, 0, 0, 0, 0},
    {3, 1, 0x05, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permilpd_i, 0, 0, 0, 0},
    {2, 1, 0x0c, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_permilps_v, 0, 0, 0, 0},
    {2, 1, 0x0d, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_permilpd_v, 0, 0, 0, 0},
    {3, 1, 0x0f, EVK_L3, 0, 0, 0, EVT_FVM, 0, 0, gadget_evex_palignr, 0, 0, 0, 0},
    {1, 0, 0x14, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_punpckldq, 0, 0, 0, 0},
    {1, 0, 0x15, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_punpckhdq, 0, 0, 0, 0},
    {1, 1, 0x14, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_punpcklqdq, 0, 0, 0, 0},
    {1, 1, 0x15, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_punpckhqdq, 0, 0, 0, 0},
    // VPLZCNT, VPOPCNT, VPCONFLICT, the mask <-> vector moves
    {2, 1, 0x44, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_plzcntd, 0, 0, 0, 0},
    {2, 1, 0x44, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_plzcntq, 0, 0, 0, 0},
    {2, 1, 0x55, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_popcntd, 0, 0, 0, 0},
    {2, 1, 0x55, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_popcntq, 0, 0, 0, 0},
    {2, 1, 0xc4, EVK_FULL1, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pconflictd, 0, 0, 0, 0},
    {2, 1, 0xc4, EVK_FULL1, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pconflictq, 0, 0, 0, 0},
    {2, 2, 0x29, EVK_V2M, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_pmovb2m, 0, 32, 0, 0},
    {2, 2, 0x29, EVK_V2M, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pmovw2m, 0, 32, 0, 0},
    {2, 2, 0x39, EVK_V2M, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_pmovd2m, 0, 32, 0, 0},
    {2, 2, 0x39, EVK_V2M, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_pmovq2m, 0, 32, 0, 0},
    {2, 2, 0x28, EVK_M2V, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_pmovm2b, 0, 32, 0, 0},
    {2, 2, 0x28, EVK_M2V, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pmovm2w, 0, 32, 0, 0},
    {2, 2, 0x38, EVK_M2V, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_pmovm2d, 0, 32, 0, 0},
    {2, 2, 0x38, EVK_M2V, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_pmovm2q, 0, 32, 0, 0},
    // the extends, the narrowing moves, compress and expand
    {2, 1, 0x20, EVK_EXT, 0, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xbw, 0, 0, 1, 0},
    {2, 1, 0x21, EVK_EXT, 0, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xbd, 0, 0, 2, 0},
    {2, 1, 0x22, EVK_EXT, 0, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xbq, 0, 0, 3, 0},
    {2, 1, 0x23, EVK_EXT, 0, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xwd, 0, 0, 1, 0},
    {2, 1, 0x24, EVK_EXT, 0, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xwq, 0, 0, 2, 0},
    {2, 1, 0x25, EVK_EXT, 1, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov1xdq, 0, 0, 1, 0},
    {2, 1, 0x30, EVK_EXT, 0, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xbw, 0, 0, 1, 0},
    {2, 1, 0x31, EVK_EXT, 0, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xbd, 0, 0, 2, 0},
    {2, 1, 0x32, EVK_EXT, 0, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xbq, 0, 0, 3, 0},
    {2, 1, 0x33, EVK_EXT, 0, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xwd, 0, 0, 1, 0},
    {2, 1, 0x34, EVK_EXT, 0, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xwq, 0, 0, 2, 0},
    {2, 1, 0x35, EVK_EXT, 1, 3, 0, EVT_DIV, 0, 0, gadget_evex_pmov0xdq, 0, 0, 1, 0},
    {2, 2, 0x10, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_wb, 0, 0, 1, 0},
    {2, 2, 0x11, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_db, 0, 0, 2, 0},
    {2, 2, 0x12, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_qb, 0, 0, 3, 0},
    {2, 2, 0x13, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_dw, 0, 0, 1, 0},
    {2, 2, 0x14, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_qw, 0, 0, 2, 0},
    {2, 2, 0x15, EVK_NARROW, 1, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov_uqxtn_qd, 0, 0, 1, 0},
    {2, 2, 0x20, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_wb, 0, 0, 1, 0},
    {2, 2, 0x21, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_db, 0, 0, 2, 0},
    {2, 2, 0x22, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_qb, 0, 0, 3, 0},
    {2, 2, 0x23, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_dw, 0, 0, 1, 0},
    {2, 2, 0x24, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_qw, 0, 0, 2, 0},
    {2, 2, 0x25, EVK_NARROW, 1, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov_sqxtn_qd, 0, 0, 1, 0},
    {2, 2, 0x30, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_wb, 0, 0, 1, 0},
    {2, 2, 0x31, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_db, 0, 0, 2, 0},
    {2, 2, 0x32, EVK_NARROW, 1, 0, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_qb, 0, 0, 3, 0},
    {2, 2, 0x33, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_dw, 0, 0, 1, 0},
    {2, 2, 0x34, EVK_NARROW, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_qw, 0, 0, 2, 0},
    {2, 2, 0x35, EVK_NARROW, 1, 2, 0, EVT_DIV, 0, 0, gadget_evex_pmov_xtn_qd, 0, 0, 1, 0},
    {2, 1, 0x8b, EVK_COMPRESS, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_compress2, 0, 0, 4, 0},
    {2, 1, 0x8b, EVK_COMPRESS, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_compress3, 0, 0, 8, 0},
    {2, 1, 0x8a, EVK_COMPRESS, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_compress2, 0, 0, 4, 0},
    {2, 1, 0x8a, EVK_COMPRESS, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_compress3, 0, 0, 8, 0},
    {2, 1, 0x63, EVK_COMPRESS, 1, 0, 0, EVT_FIX, 0, 0, gadget_evex_compress0, 0, 0, 1, 0},
    {2, 1, 0x63, EVK_COMPRESS, 2, 1, 0, EVT_FIX, 0, 0, gadget_evex_compress1, 0, 0, 2, 0},
    {2, 1, 0x89, EVK_EXPAND, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_expand2, 0, 0, 4, 0},
    {2, 1, 0x89, EVK_EXPAND, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_expand3, 0, 0, 8, 0},
    {2, 1, 0x88, EVK_EXPAND, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_expand2, 0, 0, 4, 0},
    {2, 1, 0x88, EVK_EXPAND, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_expand3, 0, 0, 8, 0},
    {2, 1, 0x62, EVK_EXPAND, 1, 0, 0, EVT_FIX, 0, 0, gadget_evex_expand0, 0, 0, 1, 0},
    {2, 1, 0x62, EVK_EXPAND, 2, 1, 0, EVT_FIX, 0, 0, gadget_evex_expand1, 0, 0, 2, 0},
    // gathers and scatters (gadgets picked by the guest: gen_evex_vsib_word)
    {2, 1, 0x90, EVK_GATHER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0x90, EVK_GATHER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0x91, EVK_GATHER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0x91, EVK_GATHER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0x92, EVK_GATHER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0x92, EVK_GATHER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0x93, EVK_GATHER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0x93, EVK_GATHER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0xa0, EVK_SCATTER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0xa0, EVK_SCATTER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0xa1, EVK_SCATTER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0xa1, EVK_SCATTER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0xa2, EVK_SCATTER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0xa2, EVK_SCATTER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    {2, 1, 0xa3, EVK_SCATTER, 1, 2, 0, EVT_FIX, 0, 0, NULL, 0, 0, 4, 0},
    {2, 1, 0xa3, EVK_SCATTER, 2, 3, 0, EVT_FIX, 0, 0, NULL, 0, 0, 8, 0},
    // VBMI's VPMULTISHIFTQB, VBMI2's VPSHLD/VPSHRD(V), VNNI, IFMA, BITALG, GFNI
    {2, 1, 0x83, EVK_L3, 2, 0, 3, EVT_FV, 0, 0, gadget_evex_pmultishiftqb, 0, 0, 0, 0},
    {3, 1, 0x70, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshldw, 0, 0, 0, 0},
    {3, 1, 0x71, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshldd, 0, 0, 0, 0},
    {3, 1, 0x71, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pshldq, 0, 0, 0, 0},
    {3, 1, 0x72, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshrdw, 0, 0, 0, 0},
    {3, 1, 0x73, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshrdd, 0, 0, 0, 0},
    {3, 1, 0x73, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pshrdq, 0, 0, 0, 0},
    {2, 1, 0x70, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshldvw, 0, 8, 0, 0},
    {2, 1, 0x71, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshldvd, 0, 8, 0, 0},
    {2, 1, 0x71, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pshldvq, 0, 8, 0, 0},
    {2, 1, 0x72, EVK_L3, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_pshrdvw, 0, 8, 0, 0},
    {2, 1, 0x73, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pshrdvd, 0, 8, 0, 0},
    {2, 1, 0x73, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pshrdvq, 0, 8, 0, 0},
    {2, 1, 0x50, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pdpbusd, 0, 8, 0, 0},
    {2, 1, 0x51, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pdpbusds, 0, 8, 0, 0},
    {2, 1, 0x52, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pdpwssd, 0, 8, 0, 0},
    {2, 1, 0x53, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_pdpwssds, 0, 8, 0, 0},
    {2, 1, 0xb4, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pmadd52luq, 0, 8, 0, 0},
    {2, 1, 0xb5, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_pmadd52huq, 0, 8, 0, 0},
    {2, 1, 0x54, EVK_L2, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_popcntb, 0, 0, 0, 0},
    {2, 1, 0x54, EVK_L2, 2, 1, 0, EVT_FVM, 0, 0, gadget_evex_popcntw, 0, 0, 0, 0},
    {2, 1, 0x8f, EVK_TOMASK, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_pshufbitqmb, 0, 0, 0, 0},
    {2, 1, 0xcf, EVK_L3, 1, 0, 0, EVT_FVM, 0, 0, gadget_evex_gf2p8mulb, 0, 0, 0, 0},
    {3, 1, 0xce, EVK_L3, 2, 0, 3, EVT_FV, 0, 0, gadget_evex_gf2p8affineqb, 0, 0, 0, 0},
    {3, 1, 0xcf, EVK_L3, 2, 0, 3, EVT_FV, 0, 0, gadget_evex_gf2p8affineinvqb, 0, 0, 0, 0},
    // FMA: 132/213/231 (vex.inc fma_body; the destination in, word bit 36)
    {2, 1, 0x96, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_maddsub132ps, 0, 8, 0, 1},
    {2, 1, 0x96, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_maddsub132pd, 0, 8, 0, 1},
    {2, 1, 0x97, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msubadd132ps, 0, 8, 0, 1},
    {2, 1, 0x97, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msubadd132pd, 0, 8, 0, 1},
    {2, 1, 0x98, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_madd132ps, 0, 8, 0, 1},
    {2, 1, 0x98, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_madd132pd, 0, 8, 0, 1},
    {2, 1, 0x99, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd132ss, 0, 8, 4, 1},
    {2, 1, 0x99, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd132sd, 0, 8, 8, 1},
    {2, 1, 0x9a, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msub132ps, 0, 8, 0, 1},
    {2, 1, 0x9a, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msub132pd, 0, 8, 0, 1},
    {2, 1, 0x9b, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub132ss, 0, 8, 4, 1},
    {2, 1, 0x9b, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub132sd, 0, 8, 8, 1},
    {2, 1, 0x9c, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmadd132ps, 0, 8, 0, 1},
    {2, 1, 0x9c, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmadd132pd, 0, 8, 0, 1},
    {2, 1, 0x9d, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd132ss, 0, 8, 4, 1},
    {2, 1, 0x9d, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd132sd, 0, 8, 8, 1},
    {2, 1, 0x9e, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmsub132ps, 0, 8, 0, 1},
    {2, 1, 0x9e, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmsub132pd, 0, 8, 0, 1},
    {2, 1, 0x9f, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub132ss, 0, 8, 4, 1},
    {2, 1, 0x9f, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub132sd, 0, 8, 8, 1},
    {2, 1, 0xa6, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_maddsub213ps, 0, 8, 0, 1},
    {2, 1, 0xa6, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_maddsub213pd, 0, 8, 0, 1},
    {2, 1, 0xa7, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msubadd213ps, 0, 8, 0, 1},
    {2, 1, 0xa7, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msubadd213pd, 0, 8, 0, 1},
    {2, 1, 0xa8, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_madd213ps, 0, 8, 0, 1},
    {2, 1, 0xa8, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_madd213pd, 0, 8, 0, 1},
    {2, 1, 0xa9, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd213ss, 0, 8, 4, 1},
    {2, 1, 0xa9, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd213sd, 0, 8, 8, 1},
    {2, 1, 0xaa, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msub213ps, 0, 8, 0, 1},
    {2, 1, 0xaa, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msub213pd, 0, 8, 0, 1},
    {2, 1, 0xab, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub213ss, 0, 8, 4, 1},
    {2, 1, 0xab, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub213sd, 0, 8, 8, 1},
    {2, 1, 0xac, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmadd213ps, 0, 8, 0, 1},
    {2, 1, 0xac, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmadd213pd, 0, 8, 0, 1},
    {2, 1, 0xad, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd213ss, 0, 8, 4, 1},
    {2, 1, 0xad, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd213sd, 0, 8, 8, 1},
    {2, 1, 0xae, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmsub213ps, 0, 8, 0, 1},
    {2, 1, 0xae, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmsub213pd, 0, 8, 0, 1},
    {2, 1, 0xaf, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub213ss, 0, 8, 4, 1},
    {2, 1, 0xaf, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub213sd, 0, 8, 8, 1},
    {2, 1, 0xb6, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_maddsub231ps, 0, 8, 0, 1},
    {2, 1, 0xb6, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_maddsub231pd, 0, 8, 0, 1},
    {2, 1, 0xb7, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msubadd231ps, 0, 8, 0, 1},
    {2, 1, 0xb7, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msubadd231pd, 0, 8, 0, 1},
    {2, 1, 0xb8, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_madd231ps, 0, 8, 0, 1},
    {2, 1, 0xb8, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_madd231pd, 0, 8, 0, 1},
    {2, 1, 0xb9, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd231ss, 0, 8, 4, 1},
    {2, 1, 0xb9, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_madd231sd, 0, 8, 8, 1},
    {2, 1, 0xba, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_msub231ps, 0, 8, 0, 1},
    {2, 1, 0xba, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_msub231pd, 0, 8, 0, 1},
    {2, 1, 0xbb, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub231ss, 0, 8, 4, 1},
    {2, 1, 0xbb, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_msub231sd, 0, 8, 8, 1},
    {2, 1, 0xbc, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmadd231ps, 0, 8, 0, 1},
    {2, 1, 0xbc, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmadd231pd, 0, 8, 0, 1},
    {2, 1, 0xbd, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd231ss, 0, 8, 4, 1},
    {2, 1, 0xbd, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmadd231sd, 0, 8, 8, 1},
    {2, 1, 0xbe, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fma_nmsub231ps, 0, 8, 0, 1},
    {2, 1, 0xbe, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fma_nmsub231pd, 0, 8, 0, 1},
    {2, 1, 0xbf, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub231ss, 0, 8, 4, 1},
    {2, 1, 0xbf, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fma_nmsub231sd, 0, 8, 8, 1},
    // VGETEXP ({sae})
    {2, 1, 0x4c, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rcp14ps, 0, 0, 0, 0},
    {2, 1, 0x4c, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rcp14pd, 0, 0, 0, 0},
    {2, 1, 0x4d, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_rcp14ss, 0, 0, 4, 0},
    {2, 1, 0x4d, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_rcp14sd, 0, 0, 8, 0},
    {2, 1, 0x4e, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rsqrt14ps, 0, 0, 0, 0},
    {2, 1, 0x4e, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rsqrt14pd, 0, 0, 0, 0},
    {2, 1, 0x4f, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_rsqrt14ss, 0, 0, 4, 0},
    {2, 1, 0x4f, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_rsqrt14sd, 0, 0, 8, 0},
    {2, 1, 0x42, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_getexpps, 0, 0, 0, 2},
    {2, 1, 0x42, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_getexppd, 0, 0, 0, 2},
    {2, 1, 0x43, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_getexpss, 0, 0, 4, 2},
    {2, 1, 0x43, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_getexpsd, 0, 0, 8, 2},
    // VGETMANT (imm8, {sae})
    {3, 1, 0x26, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_getmantps, 0, 0, 0, 2},
    {3, 1, 0x26, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_getmantpd, 0, 0, 0, 2},
    {3, 1, 0x27, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_getmantss, 0, 0, 4, 2},
    {3, 1, 0x27, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_getmantsd, 0, 0, 8, 2},
    // VRNDSCALE (imm8, {sae})
    {3, 1, 0x08, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rndscaleps, 0, 0, 0, 2},
    {3, 1, 0x09, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rndscalepd, 0, 0, 0, 2},
    {3, 1, 0x0a, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_rndscaless, 0, 0, 4, 2},
    {3, 1, 0x0b, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_rndscalesd, 0, 0, 8, 2},
    // VREDUCE (imm8, {sae})
    {3, 1, 0x56, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_reduceps, 0, 0, 0, 2},
    {3, 1, 0x56, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_reducepd, 0, 0, 0, 2},
    {3, 1, 0x57, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_reducess, 0, 0, 4, 2},
    {3, 1, 0x57, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_reducesd, 0, 0, 8, 2},
    // VSCALEF ({er})
    {2, 1, 0x2c, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_scalefps, 0, 0, 0, 1},
    {2, 1, 0x2c, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_scalefpd, 0, 0, 0, 1},
    {2, 1, 0x2d, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_scalefss, 0, 0, 4, 1},
    {2, 1, 0x2d, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_scalefsd, 0, 0, 8, 1},
    // VRANGE (imm8, {sae})
    {3, 1, 0x50, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_rangeps, 0, 0, 0, 2},
    {3, 1, 0x50, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_rangepd, 0, 0, 0, 2},
    {3, 1, 0x51, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_rangess, 0, 0, 4, 2},
    {3, 1, 0x51, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_rangesd, 0, 0, 8, 2},
    // VFPCLASS (into an opmask; no flags)
    {3, 1, 0x66, EVK_TOMASK, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fpclassps, 0, EVF_NOVVVV, 0, 0},
    {3, 1, 0x66, EVK_TOMASK, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fpclasspd, 0, EVF_NOVVVV, 0, 0},
    {3, 1, 0x67, EVK_TOMASKS, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fpclassss, 0, EVF_NOVVVV, 4, 0},
    {3, 1, 0x67, EVK_TOMASKS, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fpclasssd, 0, EVF_NOVVVV, 8, 0},
    // VFIXUPIMM (imm8, {sae}; the destination an operand)
    {3, 1, 0x54, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_fixupimmps, 0, 8, 0, 2},
    {3, 1, 0x54, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_fixupimmpd, 0, 8, 0, 2},
    {3, 1, 0x55, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_fixupimmss, 0, 8, 4, 2},
    {3, 1, 0x55, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_fixupimmsd, 0, 8, 8, 2},
    // conversions, the same width: VCVT(U)DQ2PS, VCVT(U)QQ2PD ({er}); VCVT(T)PS2(U)DQ, VCVT(T)PD2(U)QQ
    {1, 0, 0x5b, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvtdq2ps, 0, 0, 0, 1},
    {1, 3, 0x7a, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvtudq2ps, 0, 0, 0, 1},
    {1, 2, 0xe6, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvtqq2pd, 0, 0, 0, 1},
    {1, 2, 0x7a, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvtuqq2pd, 0, 0, 0, 1},
    {1, 1, 0x5b, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvtps2dq, 0, 0, 0, 1},
    {1, 2, 0x5b, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvttps2dq, 0, 0, 0, 2},
    {1, 0, 0x79, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvtps2udq, 0, 0, 0, 1},
    {1, 0, 0x78, EVK_L2, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_cvttps2udq, 0, 0, 0, 2},
    {1, 1, 0x7b, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvtpd2qq, 0, 0, 0, 1},
    {1, 1, 0x7a, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvttpd2qq, 0, 0, 0, 2},
    {1, 1, 0x79, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvtpd2uqq, 0, 0, 0, 1},
    {1, 1, 0x78, EVK_L2, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_cvttpd2uqq, 0, 0, 0, 2},
    // conversions that widen (from VL / 2) or narrow (to VL / 2): evex_cvtw/cvtn
    {1, 0, 0x5a, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvtps2pd, 0, 0, 1, 2},
    {1, 2, 0xe6, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvtdq2pd, 0, 0, 1, 0},
    {1, 2, 0x7a, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvtudq2pd, 0, 0, 1, 0},
    {1, 1, 0x7b, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvtps2qq, 0, 0, 1, 1},
    {1, 1, 0x7a, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvttps2qq, 0, 0, 1, 2},
    {1, 1, 0x79, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvtps2uqq, 0, 0, 1, 1},
    {1, 1, 0x78, EVK_CVTW, 1, 3, 2, EVT_DIV, 0, 0, gadget_evex_cvttps2uqq, 0, 0, 1, 2},
    {1, 1, 0x5a, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvtpd2ps, 0, 0, 0, 1},
    {1, 0, 0x5b, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvtqq2ps, 0, 0, 0, 1},
    {1, 3, 0x7a, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvtuqq2ps, 0, 0, 0, 1},
    {1, 3, 0xe6, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvtpd2dq, 0, 0, 0, 1},
    {1, 1, 0xe6, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvttpd2dq, 0, 0, 0, 2},
    {1, 0, 0x79, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvtpd2udq, 0, 0, 0, 1},
    {1, 0, 0x78, EVK_CVTN, 2, 2, 3, EVT_FV, 0, 0, gadget_evex_cvttpd2udq, 0, 0, 0, 2},
    // scalar conversions: to and from general registers, SS <-> SD
    {1, 2, 0x2d, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtss2si32_0, 0, 0, 4, 1},
    {1, 2, 0x2d, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtss2si64_0, 0, 0, 4, 1},
    {1, 2, 0x79, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtss2si32_1, 0, 0, 4, 1},
    {1, 2, 0x79, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtss2si64_1, 0, 0, 4, 1},
    {1, 2, 0x2c, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttss2si32_0, 0, 0, 4, 2},
    {1, 2, 0x2c, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttss2si64_0, 0, 0, 4, 2},
    {1, 2, 0x78, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttss2si32_1, 0, 0, 4, 2},
    {1, 2, 0x78, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttss2si64_1, 0, 0, 4, 2},
    {1, 2, 0x2a, EVK_CVTSI, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsi2ss32, 0, 0, 4, 1},
    {1, 2, 0x2a, EVK_CVTSI, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsi2ss64, 0, 0, 8, 1},
    {1, 2, 0x7b, EVK_CVTSI, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtusi2ss32, 0, 0, 4, 1},
    {1, 2, 0x7b, EVK_CVTSI, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtusi2ss64, 0, 0, 8, 1},
    {1, 3, 0x2d, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsd2si32_0, 0, 0, 8, 1},
    {1, 3, 0x2d, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsd2si64_0, 0, 0, 8, 1},
    {1, 3, 0x79, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsd2si32_1, 0, 0, 8, 1},
    {1, 3, 0x79, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvtsd2si64_1, 0, 0, 8, 1},
    {1, 3, 0x2c, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttsd2si32_0, 0, 0, 8, 2},
    {1, 3, 0x2c, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttsd2si64_0, 0, 0, 8, 2},
    {1, 3, 0x78, EVK_CVT2GPR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttsd2si32_1, 0, 0, 8, 2},
    {1, 3, 0x78, EVK_CVT2GPR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_cvttsd2si64_1, 0, 0, 8, 2},
    {1, 3, 0x2a, EVK_CVTSI, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_cvtsi2sd32, 0, 0, 4, 0},
    {1, 3, 0x2a, EVK_CVTSI, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_cvtsi2sd64, 0, 0, 8, 1},
    {1, 3, 0x7b, EVK_CVTSI, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_cvtusi2sd32, 0, 0, 4, 0},
    {1, 3, 0x7b, EVK_CVTSI, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_cvtusi2sd64, 0, 0, 8, 1},
    {1, 2, 0x5a, EVK_SCAL, 1, 3, 0, EVT_FIX, 0, 0, gadget_evex_cvtss2sd, 0, 0, 4, 2},
    {1, 3, 0x5a, EVK_SCAL, 2, 2, 0, EVT_FIX, 0, 0, gadget_evex_cvtsd2ss, 0, 0, 8, 1},
    // VCVTPH2PS ({sae}), VCVTPS2PH (imm8, {sae}; to a register or memory)
    {2, 1, 0x13, EVK_CVTW, 1, 2, 0, EVT_DIV, 0, 0, gadget_evex_cvtph2ps, 0, 0, 1, 2},
    {3, 1, 0x1d, EVK_CVTNR, 1, 1, 0, EVT_DIV, 0, 0, gadget_evex_cvtps2ph, 0, 0, 1, 2},
    // AVX512DQ's float logic: the integer ops at the float element sizes
    {1, 0, 0x54, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_pand, 0, 0, 0, 0},
    {1, 1, 0x54, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_pand, 0, 0, 0, 0},
    {1, 0, 0x55, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_pandn, 0, 0, 0, 0},
    {1, 1, 0x55, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_pandn, 0, 0, 0, 0},
    {1, 0, 0x56, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_por, 0, 0, 0, 0},
    {1, 1, 0x56, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_por, 0, 0, 0, 0},
    {1, 0, 0x57, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_vi_pxor, 0, 0, 0, 0},
    {1, 1, 0x57, EVK_L3, 2, 3, 3, EVT_FV, 0, 0, gadget_evex_vi_pxor, 0, 0, 0, 0},
    // VMOVSLDUP/SHDUP/DDUP; VPBROADCASTMB2Q/MW2D; (V)(U)COMISS/SD ({sae})
    {1, 2, 0x12, EVK_L2, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_movsldup, 0, 0, 0, 0},
    {1, 2, 0x16, EVK_L2, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_movshdup, 0, 0, 0, 0},
    {1, 3, 0x12, EVK_L2, 2, 3, 0, EVT_DUP, 0, 0, gadget_evex_movddup, 0, 0, 0, 0},
    {2, 2, 0x2a, EVK_M2V, 2, 3, 0, EVT_FVM, 0, 0, gadget_evex_bcastmb2q, 0, 32, 0, 0},
    {2, 2, 0x3a, EVK_M2V, 1, 2, 0, EVT_FVM, 0, 0, gadget_evex_bcastmw2d, 0, 32, 0, 0},
    {1, 0, 0x2f, EVK_FLAGS, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_comiss, 0, 0, 4, 2},
    {1, 0, 0x2e, EVK_FLAGS, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_ucomiss, 0, 0, 4, 2},
    {1, 1, 0x2f, EVK_FLAGS, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_comisd, 0, 0, 8, 2},
    {1, 1, 0x2e, EVK_FLAGS, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_ucomisd, 0, 0, 8, 2},
    // the EVEX.128 element moves: VMOVSS/SD, VMOVLPS/HPS/LPD/HPD/HLPS/LHPS, VMOVD/VMOVQ, VPINSR*, VPEXTR*,
    // VEXTRACTPS, VINSERTPS
    {1, 2, 0x10, EVK_SCAL, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_movss, 0, EVF_MEMNOVVVV, 4, 0},
    {1, 3, 0x10, EVK_SCAL, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_movsd, 0, EVF_MEMNOVVVV, 8, 0},
    {1, 2, 0x11, EVK_SSTORE, 1, 2, 0, EVT_FIX, 0, 0, gadget_evex_movss, 0, 0, 4, 0},
    {1, 3, 0x11, EVK_SSTORE, 2, 3, 0, EVT_FIX, 0, 0, gadget_evex_movsd, 0, 0, 8, 0},
    {1, 0, 0x12, EVK_L3, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_movlo, 0, EVF_L128, 8, 0},
    {1, 1, 0x12, EVK_L3, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_movlo, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 0, 0x13, EVK_STORE, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_mov, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 1, 0x13, EVK_STORE, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_mov, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 0, 0x16, EVK_L3, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_movhi, 0, EVF_L128, 8, 0},
    {1, 1, 0x16, EVK_L3, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_movhi, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 0, 0x17, EVK_STORE, 1, 3, 0, EVT_FIX, 0, 1, gadget_evex_hi2lo, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 1, 0x17, EVK_STORE, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_hi2lo, 0, EVF_L128 | EVF_MEMONLY, 8, 0},
    {1, 1, 0x6e, EVK_INS, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_insd, 0, EVF_L128 | EVF_ZEROS1, 4, 0},
    {1, 1, 0x6e, EVK_INS, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_insq, 0, EVF_L128 | EVF_ZEROS1, 8, 0},
    {1, 1, 0x7e, EVK_EXTR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_extrd, 0, EVF_L128, 4, 0},
    {1, 1, 0x7e, EVK_EXTR, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_extrq, 0, EVF_L128, 8, 0},
    {1, 2, 0x7e, EVK_L2, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_movq0, 0, EVF_L128, 8, 0},
    {1, 1, 0xd6, EVK_STORE, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_movq0, 0, EVF_L128, 8, 0},
    {1, 1, 0xc4, EVK_INS, 1, 1, 0, EVT_FIX, 0, 1, gadget_evex_insw, 0, EVF_L128, 2, 0},
    {1, 1, 0xc5, EVK_EXTR, 1, 1, 0, EVT_FIX, 0, 1, gadget_evex_extrw, 0, EVF_L128 | EVF_REGONLY | EVF_EXTR_SWAP, 2, 0},
    {3, 1, 0x14, EVK_EXTR, 1, 0, 0, EVT_FIX, 0, 1, gadget_evex_extrb, 0, EVF_L128, 1, 0},
    {3, 1, 0x15, EVK_EXTR, 1, 1, 0, EVT_FIX, 0, 1, gadget_evex_extrw, 0, EVF_L128, 2, 0},
    {3, 1, 0x17, EVK_EXTR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_extrd, 0, EVF_L128, 4, 0},
    {3, 1, 0x20, EVK_INS, 1, 0, 0, EVT_FIX, 0, 1, gadget_evex_insb, 0, EVF_L128, 1, 0},
    {1, 1, 0xc4, EVK_INS, 2, 1, 0, EVT_FIX, 0, 1, gadget_evex_insw, 0, EVF_L128, 2, 0},
    {1, 1, 0xc5, EVK_EXTR, 2, 1, 0, EVT_FIX, 0, 1, gadget_evex_extrw, 0, EVF_L128 | EVF_REGONLY | EVF_EXTR_SWAP, 2, 0},
    {3, 1, 0x14, EVK_EXTR, 2, 0, 0, EVT_FIX, 0, 1, gadget_evex_extrb, 0, EVF_L128, 1, 0},
    {3, 1, 0x15, EVK_EXTR, 2, 1, 0, EVT_FIX, 0, 1, gadget_evex_extrw, 0, EVF_L128, 2, 0},
    {3, 1, 0x17, EVK_EXTR, 2, 2, 0, EVT_FIX, 0, 1, gadget_evex_extrd, 0, EVF_L128, 4, 0},
    {3, 1, 0x20, EVK_INS, 2, 0, 0, EVT_FIX, 0, 1, gadget_evex_insb, 0, EVF_L128, 1, 0},
    {3, 1, 0x16, EVK_EXTR, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_extrd, 0, EVF_L128, 4, 0},
    {3, 1, 0x16, EVK_EXTR, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_extrq, 0, EVF_L128, 8, 0},
    {3, 1, 0x21, EVK_L3, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_insertps, 0, EVF_L128, 4, 0},
    {3, 1, 0x22, EVK_INS, 1, 2, 0, EVT_FIX, 0, 1, gadget_evex_insd, 0, EVF_L128, 4, 0},
    {3, 1, 0x22, EVK_INS, 2, 3, 0, EVT_FIX, 0, 1, gadget_evex_insq, 0, EVF_L128, 8, 0},
    // VDBPSADBW; BF16: VCVTNEPS2BF16, VCVTNE2PS2BF16, VDPBF16PS
    {3, 1, 0x42, EVK_L3, 1, 1, 0, EVT_FVM, 0, 0, gadget_evex_dbpsadbw, 0, 0, 0, 0},
    {2, 2, 0x72, EVK_CVTN, 1, 1, 2, EVT_FV, 0, 0, gadget_evex_cvtneps2bf16, 0, 0, 0, 0},
    {2, 3, 0x72, EVK_FULL, 1, 1, 2, EVT_FV, 0, 0, gadget_evex_cvtne2ps2bf16, 0, 0, 0, 0},
    {2, 2, 0x52, EVK_L3, 1, 2, 2, EVT_FV, 0, 0, gadget_evex_dpbf16ps, 0, 8, 0, 0},
    // AES and PCLMULQDQ (VAES, VPCLMULQDQ; the SSE and VEX forms through vex_to_evex)
    {2, 1, 0xdc, EVK_L3, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aesenc, 0, 0, 0, 0},
    {2, 1, 0xdd, EVK_L3, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aesenclast, 0, 0, 0, 0},
    {2, 1, 0xde, EVK_L3, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aesdec, 0, 0, 0, 0},
    {2, 1, 0xdf, EVK_L3, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aesdeclast, 0, 0, 0, 0},
    {2, 1, 0xdb, EVK_L2, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aesimc, 0, EVF_LEGACY, 0, 0},
    {3, 1, 0xdf, EVK_L2, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_aeskeygenassist, 0, EVF_LEGACY, 0, 0},
    {3, 1, 0x44, EVK_L3, 0, 2, 0, EVT_FVM, 0, 1, gadget_evex_pclmulqdq, 0, 0, 0, 0},
};
struct evex_insn {
    unsigned map, pp, op, w, vvvv, reg, rm, ll, aaa;
    bool z, b, mem;
    uint8_t imm;
    bool vvvv_hi;               // 32-bit mode: vvvv's bit 3 was set (vvvv holds the other bits)
};
static const struct evex_entry *evex_lookup(const struct evex_insn *v) {
    for (unsigned i = 0; i < sizeof(evex_table) / sizeof(evex_table[0]); i++) {
        const struct evex_entry *e = &evex_table[i];
        if (e->map == v->map && e->pp == v->pp && e->op == v->op &&
                (e->wreq == 0 || e->wreq == (v->w ? 2 : 1)) && (e->grp == 0 || e->grp == (v->reg & 7) + 1))
            return e;
    }
    return NULL;
}
// disp8 * N for the memory operand
static unsigned evex_disp_scale(const struct evex_entry *e, const struct evex_insn *v) {
    if (v->b && e->bcast != 0 && (e->kind == EVK_CVTW || e->kind == EVK_CVTN))
        return 1u << e->bcast;
    if (e->tuple == EVT_FV && v->b)
        return 1u << e->bcast;
    if (e->tuple == EVT_FIX)
        return e->ld;
    if (e->tuple == EVT_DIV)
        return (16u << v->ll) >> e->ld;
    if (e->tuple == EVT_DUP)
        return v->ll == 0 ? 8 : 16u << v->ll;
    return 16u << v->ll;
}
// VPEXTR*, VEXTRACTPS, VMOVD/VMOVQ out: evex_extr's word, or -1 for #UD:
// vvvv 1111b, no masking, EVEX.128. g the GPR (amd64; i386 slot 0).
static long gen_evex_extr_word(const struct evex_entry *e, const struct evex_insn *v, unsigned g) {
    if ((v->vvvv & 15) != 0 || v->vvvv_hi || v->aaa != 0 || v->z || v->b || v->ll != 0)
        return -1;
    if ((e->flags & EVF_REGONLY) && v->mem)
        return -1;
    unsigned src = (e->flags & EVF_EXTR_SWAP) ? v->rm : v->reg;
    return (long) (g | (unsigned long) (src & 31) << 10 | (unsigned long) v->imm << 24 | (v->mem ? 1ul << 32 : 0));
}
// VCVT(T)SS/SD2(U)SI's word (evex.inc evex_cvt2gpr), or -1 for #UD: vvvv
// 1111b, no masking, EVEX.b on a register only ({er}, or {sae} truncating).
static long gen_evex_cvt2gpr_word(const struct evex_entry *e, const struct evex_insn *v, unsigned g) {
    if ((v->vvvv & 15) != 0 || v->vvvv_hi || v->aaa != 0 || v->z || (v->b && v->mem))
        return -1;
    unsigned long w = g | (unsigned long) (v->rm & 31) << 10 | (v->mem ? 1ul << 15 : 0);
    if (v->b)
        w |= 1ul << 51 | (e->fp == 1 ? 1ul << 48 | (unsigned long) v->ll << 49 : 0);
    return (long) w;
}
// A gather's or scatter's word (evex.inc evg_*), or -1 for #UD: memory with
// a SIB (index: its index register, 0-31), an opmask, no EVEX.z or b,
// vvvv 1111b, a gather's destination not its index.
static long gen_evex_vsib_word(const struct evex_entry *e, const struct evex_insn *v, bool sib,
        unsigned index, unsigned scale) {
    if (!v->mem || !sib || v->aaa == 0 || v->z || v->b || (v->vvvv & 15) != 0 || v->vvvv_hi || v->ll == 3)
        return -1;
    if (e->kind == EVK_GATHER && index == v->reg)
        return -1;
    return (long) (v->reg | index << 5 | scale << 10 | v->w << 12 | (v->op & 1) << 13 | v->ll << 16 |
            v->aaa << 18 | (e->kind == EVK_SCATTER ? 1u << 21 : 0));
}
struct evex_plan {
    bool ud;
    unsigned long word;
    unsigned ld_bytes, bcast;   // the memory source: a loader for these bytes, or a broadcast of 1 << bcast
    unsigned st_bytes;          // a store of the result (from EVEX_STAGE)
    bool st_masked;             // ... of only the elements the mask enables
    unsigned align;             // the memory operand must be aligned to this
    int gpr_stage;              // a GPR to stage as s2 (VPBROADCAST from a GPR), or -1
    bool gpr_w;                 // ... all 64 bits of it
    bool ld_masked;             // the load reads only the enabled elements (with ld_word)
    unsigned long ld_word;
};
// False: v is not in the table (the caller's old path).
static bool evex_plan(const struct evex_insn *v, struct evex_plan *p) {
    const struct evex_entry *e = evex_lookup(v);
    if (e == NULL)
        return false;
    memset(p, 0, sizeof(*p));
    p->ud = true;
    p->gpr_stage = -1;
    bool scalar = e->kind == EVK_SCAL || e->kind == EVK_TOMASKS || e->kind == EVK_CVTSI || e->kind == EVK_FLAGS ||
            (e->kind == EVK_SSTORE && !v->mem);
    bool round = v->b && !v->mem && e->fp != 0;   // {er} or {sae}: L'L is no length
    unsigned ll = round || scalar ? (scalar ? 0 : 2) : v->ll;
    unsigned bytes = 16u << ll;
    if (((e->flags & EVF_MEMONLY) && !v->mem) || ((e->flags & EVF_REGONLY) && v->mem) ||
            ((e->flags & EVF_MIN256) && v->ll == 0) || ((e->flags & EVF_MIN512) && v->ll < 2))
        return true;
    if ((v->ll == 3 && !round) || (v->z && v->aaa == 0) || (e->nomask && (v->aaa != 0 || v->z)))
        return true;
    if (((e->flags & EVF_L128) && v->ll != 0) || ((e->flags & EVF_MEMNOVVVV) && v->mem && (v->vvvv != 0 || v->vvvv_hi)))
        return true;
    if (v->b && (v->mem ? e->bcast == 0 : e->fp == 0))
        return true;                            // no broadcast for this op, or no rounding control
    unsigned dst = v->reg, s1 = v->vvvv, s2 = v->rm;
    bool stage = v->mem, to_stage = false;
    unsigned aaa = v->aaa;
    bool z = v->z;
    switch (e->kind) {
    case EVK_L3:
        break;
    case EVK_SHI:
        dst = v->vvvv;
        s1 = 0;
        break;
    case EVK_BCAST:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        break;
    case EVK_BCASTG:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        p->gpr_stage = (int) v->rm;
        p->gpr_w = v->w;
        stage = true;
        break;
    case EVK_SCAL:
    case EVK_FULL:
    case EVK_FULL8:
        break;
    case EVK_FULL1:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = 0;
        break;
    case EVK_EXTRACT:
    case EVK_EXTRACT8:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = v->reg;
        if (v->mem) {
            if (v->z)
                return true;                    // zeroing into memory
            stage = false;
            to_stage = true;
            p->st_bytes = e->kind == EVK_EXTRACT8 ? 32 : 16;
            p->st_masked = v->aaa != 0;
            aaa = 0;
            z = false;
            dst = 0;
        } else {
            dst = v->rm;
        }
        break;
    case EVK_EXT:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        break;
    case EVK_NARROW:
    case EVK_COMPRESS:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = v->reg;
        if (v->mem) {
            if (v->z)
                return true;                    // zeroing into memory
            stage = false;
            to_stage = true;
            p->st_bytes = e->kind == EVK_NARROW ? bytes >> e->ld : bytes;
            p->st_masked = v->aaa != 0;
            dst = 0;
        } else {
            dst = v->rm;
        }
        aaa = 0;                                // (the body masks: word bits 54-57)
        z = false;
        break;
    case EVK_EXPAND:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        aaa = 0;
        z = false;
        break;
    case EVK_CVTW:
    case EVK_CVTN:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = v->rm;
        break;
    case EVK_CVTNR:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s2 = v->reg;
        stage = false;
        if (v->mem) {
            if (v->z)
                return true;                    // zeroing into memory
            to_stage = true;
            p->st_bytes = bytes >> 1;
            p->st_masked = v->aaa != 0;
            z = false;                          // (aaa stays: the frame's masked-off elements raise
            dst = 0;                            //  nothing; the stage takes the result unmasked)
        } else {
            dst = v->rm;
        }
        break;
    case EVK_FLAGS:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = v->reg;
        dst = 0;
        break;
    case EVK_INS:
        if ((e->flags & EVF_ZEROS1) && (v->vvvv != 0 || v->vvvv_hi))
            return true;
        if (!v->mem) {
            p->gpr_stage = (int) v->rm;
            p->gpr_w = v->w;
            stage = true;
        }
        break;
    case EVK_EXTR:
        return true;                            // (gen_evex_extr_word's)
    case EVK_SSTORE:
        s2 = v->reg;
        if (v->mem) {
            if (v->z || v->vvvv != 0 || v->vvvv_hi)
                return true;
            stage = false;
            to_stage = true;
            p->st_bytes = e->ld;
            p->st_masked = v->aaa != 0;
            aaa = 0;
            z = false;
            dst = 0;
        } else {
            stage = false;
            dst = v->rm;
        }
        break;
    case EVK_CVTSI:
        if (!v->mem) {
            p->gpr_stage = (int) v->rm;
            p->gpr_w = v->w;
            stage = true;
        }
        break;
    case EVK_CVT2GPR:
        return true;                            // (gen_evex_cvt2gpr_word's)
    case EVK_V2M:
        if (v->vvvv != 0 || v->vvvv_hi || v->aaa != 0 || v->reg > 7)
            return true;
        dst = v->reg;
        break;
    case EVK_M2V:
        if (v->vvvv != 0 || v->vvvv_hi || v->aaa != 0 || v->z)
            return true;
        s2 = 0;
        break;
    case EVK_TOMASKS:
    case EVK_TOMASK:
        if (v->z || v->reg > 7)
            return true;                        // zeroing is the only kind; EVEX.R/R' on a k register (SDE)
        if ((e->flags & EVF_NOVVVV) && (v->vvvv != 0 || v->vvvv_hi))
            return true;
        dst = v->reg;
        break;
    case EVK_L2:
    case EVK_LOAD:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s1 = v->rm;
        break;
    case EVK_STORE:
        if (v->vvvv != 0 || v->vvvv_hi)
            return true;
        s2 = v->reg;
        if (v->mem) {
            if (v->z)
                return true;                    // zeroing into memory
            stage = false;
            to_stage = true;
            p->st_bytes = e->ld ? e->ld : bytes;
            p->st_masked = v->aaa != 0;
            aaa = 0;                            // (the store applies it)
            z = false;
            dst = 0;
        } else {
            dst = v->rm;
        }
        break;
    }
    if (v->mem && e->align)
        p->align = bytes;
    if (stage && p->gpr_stage < 0) {
        if (v->b)
            p->bcast = e->bcast;
        else
            p->ld_bytes = e->tuple == EVT_DIV ? bytes >> e->ld : e->tuple == EVT_DUP && ll == 0 ? 8 :
                    e->kind == EVK_EXPAND ? bytes : e->ld ? e->ld : bytes;
    }
    p->ud = false;
    p->word = (dst & 31) | (unsigned long) (s1 & 31) << 5 | (unsigned long) (s2 & 31) << 10 |
            (stage ? 1ul << 15 : 0) | (unsigned long) ll << 16 | (unsigned long) (aaa & 7) << 18 |
            (z ? 1ul << 21 : 0) | (unsigned long) e->esz << 22 | (unsigned long) v->imm << 24 |
            (to_stage ? 1ul << 32 : 0) | (unsigned long) (e->flags & 15) << 33 |
            (e->fp ? 1ul << 37 : 0) | (scalar ? 1ul << 38 : 0);
    if (e->kind == EVK_EXTRACT || e->kind == EVK_EXTRACT8)   // the result's VL, the source's at 52-53
        p->word = (p->word & ~(3ul << 16)) | (e->kind == EVK_EXTRACT8 ? 1ul << 16 : 0) | (unsigned long) ll << 52;
    if (e->kind == EVK_FULL8 || e->kind == EVK_EXTRACT8)
        p->word |= 1ul << 39;
    if (e->kind == EVK_M2V)                     // the source k, for the body
        p->word |= (unsigned long) (v->rm & 7) << 54;
    if (e->kind == EVK_NARROW || e->kind == EVK_COMPRESS || e->kind == EVK_EXPAND)   // the body's mask
        p->word |= (unsigned long) (v->aaa & 7) << 54 | (v->z ? 1ul << 57 : 0);
    if (e->kind == EVK_NARROW) {                // the result's VL; the source's at 52-53
        unsigned rb = bytes >> e->ld;
        p->word = (p->word & ~(3ul << 16)) | (rb > 16 ? 1ul << 16 : 0) | (unsigned long) ll << 52;
        if (p->st_masked)                       // a store of rb bytes, element by element
            p->word |= 1ul << 58 | (unsigned long) __builtin_ctz(rb) << 59;
    }
    if (e->kind == EVK_CVTN || e->kind == EVK_CVTNR)   // the destination's VL half the source's (at 52-53)
        p->word = (p->word & ~(3ul << 16)) | (unsigned long) (ll ? ll - 1 : 0) << 16 | (unsigned long) ll << 52 |
                (ll == 0 && !to_stage ? 1ul << 47 : 0);
    if (e->kind == EVK_CVTNR && p->st_masked)   // a store of VL / 2 bytes, element by element
        p->word |= 1ul << 58 | (unsigned long) __builtin_ctz(bytes >> 1) << 59;
    if ((e->kind == EVK_SSTORE || e->kind == EVK_STORE) && p->st_masked && e->ld)   // (one element's bytes)
        p->word |= 1ul << 58 | (unsigned long) __builtin_ctz(e->ld) << 59;
    if (e->flags & EVF_ZEROS1)
        p->word |= 1ul << 46;
    if (e->kind == EVK_COMPRESS && p->st_masked)
        p->word |= 1ul << 62;                   // the store: the first popcount(k) elements
    p->ld_word = p->word;
    p->ld_masked = v->aaa != 0 && (p->bcast != 0 || (p->ld_bytes == bytes && e->tuple != EVT_FIX)) &&
            e->kind != EVK_CVTW && e->kind != EVK_CVTN && e->kind != EVK_CVTNR;  // (not the mask's elements: whole)
    if (e->kind == EVK_EXPAND && v->mem && v->aaa != 0) {   // read only the first popcount(k) elements
        p->ld_masked = true;
        p->ld_word = p->word | (unsigned long) (v->aaa & 7) << 18 | 1ul << 62;
    }
    if (round)                                  // {sae}; {er} sets the rounding too
        p->word |= 1ul << 51 | (e->fp == 1 ? 1ul << 48 | (unsigned long) v->ll << 49 : 0);
    // the store gadget's own word: the mask and element size
    if (p->st_masked)
        p->word |= (unsigned long) (v->aaa & 7) << 40 | (unsigned long) e->esz << 44;
    return true;
}

// amd64: the EVEX instruction at state->amd64_ip (just past its 62 lead
// byte). As gen_amd64_vex: 1 when emitted (a gadget, or #UD for anything the
// table lacks), -1 with the IP untouched when its bytes cannot be read.
// An EVEX instruction from its P0-P2, opcode and ModRM, ip at the ModRM.
// from: EVF_EVEX, or a VEX or legacy SSE encoding of an op the EVEX table
// has (GFNI), P0-P2 made from its fields (vex_to_evex): no disp8*N, the
// prefix checks already done; SSE's operand is 16-byte aligned and the
// bits above 128 are left alone (word bit 63).
static int gen_amd64_evex_at(struct gen_state *state, struct tlb *tlb, const struct amd64_jit_insn *insn,
        byte_t p0, byte_t p1, byte_t p2, byte_t op, byte_t modrm, guest_addr_t ip, int from) {
    bool from_vex = from != EVF_EVEX;
    struct evex_insn v = {0};
    v.map = p0 & 7;
    v.op = op;
    v.w = p1 >> 7;
    v.pp = p1 & 3;
    v.z = p2 >> 7;
    v.ll = (p2 >> 5) & 3;
    v.b = (p2 >> 4) & 1;
    v.aaa = p2 & 7;
    bool r = !(p0 & 0x80), x = !(p0 & 0x40), b = !(p0 & 0x20), r2 = !(p0 & 0x10), v2 = !(p2 & 8);
    v.vvvv = ((~p1 >> 3) & 15) | (v2 ? 16 : 0);
    v.reg = amd64_modrm_reg(modrm) | (r ? 8 : 0) | (r2 ? 16 : 0);
    v.mem = amd64_modrm_mod(modrm) != 3;
    v.rm = amd64_modrm_rm(modrm) | (b ? 8 : 0) | (!v.mem && x ? 16 : 0);
    if (v.map == 0 || (p0 & 0x08) || !(p1 & 4))
        return gen_amd64_ud(state);             // map 0, P0 bit 3 set or P1 bit 2 clear: reserved
    if (v.map > 3)
        return gen_amd64_ud(state);             // maps 4-7 (AVX512-FP16's 5 and 6): none here
    const struct evex_entry *e = evex_lookup(&v);
    if (e == NULL) {
        for (unsigned i = 0; i < sizeof(evex_table) / sizeof(evex_table[0]); i++)
            if (evex_table[i].map == v.map && evex_table[i].pp == v.pp && evex_table[i].op == v.op &&
                    (evex_table[i].grp == 0 || evex_table[i].grp == (v.reg & 7) + 1))
                return gen_amd64_ud(state);     // the opcode is here, but not with this VEX.W
        return from_vex ? -1 : gen_amd64_ud(state); // an EVEX encoding the table lacks: #UD
    }
    if (!from_vex && (insn->operand_size_prefix || insn->rep_mode != amd64_jit_rep_none || insn->lock_prefix ||
            insn->rex.present))
        return gen_amd64_ud(state);             // a legacy prefix or REX before 62
    if ((e->flags & EVF_LEGACY) && (from == EVF_EVEX || v.ll != 0))
        return gen_amd64_ud(state);
    struct amd64_jit_insn m = *insn;
    m.modrm = modrm;
    m.has_modrm = true;
    m.rex.present = true;
    m.rex.r = r;
    m.rex.x = x;
    m.rex.b = b;
    m.rex.w = v.w;
    guest_addr_t saved = state->amd64_ip;
    state->amd64_ip = ip;
    unsigned long meta = 0, disp = 0;
    guest_addr_t next_ip;
    bool ok = v.mem ? gen_amd64_decode_mem_meta(state, tlb, &m, 128, &meta, &disp, &next_ip)
                    : gen_amd64_decode_rm_extent(state, tlb, &m, &next_ip);
    if (ok && evex_has_imm8(v.map, v.op)) {
        ok = tlb_read(tlb, next_ip, &v.imm, 1);
        next_ip++;
    }
    if (!ok) {
        state->amd64_ip = saved;
        return -1;
    }
    if (e->kind == EVK_EXTR) {
        unsigned g = (e->flags & EVF_EXTR_SWAP) ? v.reg & 15 : v.rm & 15;
        long word = from != EVF_EVEX ? -1 : gen_evex_extr_word(e, &v, g);
        if (word < 0)
            return gen_amd64_ud(state);
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) e->gadget);
        gen(state, (unsigned long) word);
        if (v.mem) {
            extern void gadget_vex_st_amd64_1(void), gadget_vex_st_amd64_2(void), gadget_vex_st_amd64_4(void),
                    gadget_vex_st_amd64_8(void);
            gen(state, (unsigned long) (e->ld == 8 ? gadget_vex_st_amd64_8 : e->ld == 4 ? gadget_vex_st_amd64_4 :
                    e->ld == 2 ? gadget_vex_st_amd64_2 : gadget_vex_st_amd64_1));
            gen(state, meta);
            gen(state, disp * (amd64_modrm_mod(modrm) == 1 ? e->ld : 1));
            gen(state, (unsigned long) next_ip);
            gen(state, VEX_STAGE_OFF);
        }
        gen_amd64_defer_rip(state, next_ip);
        return 1;
    }
    if (e->kind == EVK_CVT2GPR) {
        long word = from != EVF_EVEX ? -1 : gen_evex_cvt2gpr_word(e, &v, v.reg & 15);
        if (word < 0)
            return gen_amd64_ud(state);
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        if (v.mem) {
            extern void gadget_vex_ld_amd64_4(void), gadget_vex_ld_amd64_8(void);
            gen(state, (unsigned long) (e->ld == 8 ? gadget_vex_ld_amd64_8 : gadget_vex_ld_amd64_4));
            gen(state, meta);
            gen(state, disp * (amd64_modrm_mod(modrm) == 1 ? e->ld : 1));
            gen(state, (unsigned long) next_ip);
        }
        gen(state, (unsigned long) e->gadget);
        gen(state, (unsigned long) word);
        gen_amd64_defer_rip(state, next_ip);
        return 1;
    }
    if (e->kind == EVK_GATHER || e->kind == EVK_SCATTER) {
        byte_t sib = 0;
        bool has_sib = v.mem && amd64_modrm_rm(modrm) == 4;
        if (has_sib && !tlb_read(tlb, ip + 1, &sib, 1)) {
            state->amd64_ip = saved;
            return -1;
        }
        long word = from != EVF_EVEX ? -1 : gen_evex_vsib_word(e, &v, has_sib,
                ((sib >> 3) & 7u) | (x ? 8u : 0u) | (v2 ? 16u : 0u), sib >> 6);
        if (word < 0)
            return gen_amd64_ud(state);
        state->amd64_ip = next_ip;
        if (amd64_modrm_mod(modrm) == 1)
            disp = (unsigned long) ((long) disp * (long) evex_disp_scale(e, &v));
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        // the address without the SIB's index: that is the vector register
        meta &= ~(AMD64_JIT_MEM_HAS_INDEX | 0xful << AMD64_JIT_MEM_INDEX_SHIFT | 3ul << AMD64_JIT_MEM_SCALE_SHIFT);
        extern void gadget_evex_gather_amd64(void), gadget_evex_scatter_amd64(void);
        gen(state, (unsigned long) (e->kind == EVK_GATHER ? gadget_evex_gather_amd64 : gadget_evex_scatter_amd64));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) word);
        gen_amd64_defer_rip(state, next_ip);
        return 1;
    }
    struct evex_plan p;
    evex_plan(&v, &p);
    if (p.ud)
        return gen_amd64_ud(state);
    if (from == EVF_SSE) {
        p.word |= 1ul << 63;
        if (v.mem && p.align == 0)
            p.align = 16;
    }
    state->amd64_ip = next_ip;
    if (v.mem && amd64_modrm_mod(modrm) == 1 && !from_vex)
        disp = (unsigned long) ((long) disp * (long) evex_disp_scale(e, &v));
    if (v.mem || p.gpr_stage >= 0) {
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
    }
    if (p.gpr_stage >= 0) {
        extern void gadget_vex_gst_amd64(void);
        gen(state, (unsigned long) gadget_vex_gst_amd64);
        gen(state, (unsigned long) (p.gpr_stage & 15) | (p.gpr_w ? 16ul : 0));
    }
    unsigned long align = p.align == 64 ? AMD64_JIT_MEM_ALIGN64 : p.align == 32 ? AMD64_JIT_MEM_ALIGN32 :
            p.align == 16 ? AMD64_JIT_MEM_ALIGN16 : 0;
    if (p.ld_bytes != 0 || p.bcast != 0) {
        // masked: only the enabled elements are read (a masked-off one may sit on an unmapped page)
        extern void gadget_vex_ld_amd64_1(void), gadget_vex_ld_amd64_2(void), gadget_vex_ld_amd64_4(void),
                gadget_vex_ld_amd64_8(void), gadget_vex_ld_amd64_16(void), gadget_vex_ld_amd64_32(void),
                gadget_evex_ld_amd64_64(void), gadget_evex_ldb_amd64_4(void), gadget_evex_ldb_amd64_8(void),
                gadget_evex_ldm_amd64(void), gadget_evex_ldbm_amd64_4(void), gadget_evex_ldbm_amd64_8(void);
        // masked: only the enabled elements are read -- a full-width operand (a fixed-size
        // one is read whole: TODO, see evex.inc)
        bool masked = p.ld_masked;
        void (*ld)(void) = p.bcast == 2 ? (masked ? gadget_evex_ldbm_amd64_4 : gadget_evex_ldb_amd64_4) :
                p.bcast == 3 ? (masked ? gadget_evex_ldbm_amd64_8 : gadget_evex_ldb_amd64_8) :
                masked ? gadget_evex_ldm_amd64 :
                p.ld_bytes == 64 ? gadget_evex_ld_amd64_64 : p.ld_bytes == 32 ? gadget_vex_ld_amd64_32 :
                p.ld_bytes == 16 ? gadget_vex_ld_amd64_16 : p.ld_bytes == 8 ? gadget_vex_ld_amd64_8 :
                p.ld_bytes == 4 ? gadget_vex_ld_amd64_4 : p.ld_bytes == 2 ? gadget_vex_ld_amd64_2 :
                gadget_vex_ld_amd64_1;
        gen(state, (unsigned long) ld);
        gen(state, meta | align);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        if (masked)
            gen(state, p.ld_word);
    }
    gen(state, (unsigned long) e->gadget);
    gen(state, p.word);
    if (p.st_bytes != 0) {
        extern void gadget_evex_st_amd64_16(void), gadget_evex_st_amd64_32(void), gadget_evex_st_amd64_64(void),
                gadget_evex_stm_amd64(void), gadget_vex_st_amd64_2(void), gadget_vex_st_amd64_4(void),
                gadget_vex_st_amd64_8(void);
        bool small = !p.st_masked && p.st_bytes < 16;      // (VEX's, from cpu offsets)
        gen(state, (unsigned long) (p.st_masked ? gadget_evex_stm_amd64 : p.st_bytes == 64 ? gadget_evex_st_amd64_64 :
                p.st_bytes == 32 ? gadget_evex_st_amd64_32 : p.st_bytes == 16 ? gadget_evex_st_amd64_16 :
                p.st_bytes == 8 ? gadget_vex_st_amd64_8 : p.st_bytes == 4 ? gadget_vex_st_amd64_4 :
                gadget_vex_st_amd64_2));
        gen(state, meta | align);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        if (p.st_masked)
            gen(state, p.word);
        if (small)
            gen(state, VEX_STAGE_OFF);
    }
    gen_amd64_defer_rip(state, next_ip);
    return 1;
}

static int gen_amd64_evex(struct gen_state *state, struct tlb *tlb, const struct amd64_jit_insn *insn) {
    guest_addr_t ip = state->amd64_ip;
    byte_t p0, p1, p2, op, modrm;
    if (!tlb_read(tlb, ip, &p0, 1) || !tlb_read(tlb, ip + 1, &p1, 1) || !tlb_read(tlb, ip + 2, &p2, 1) ||
            !tlb_read(tlb, ip + 3, &op, 1) || !tlb_read(tlb, ip + 4, &modrm, 1))
        return -1;
    return gen_amd64_evex_at(state, tlb, insn, p0, p1, p2, op, modrm, ip + 4, EVF_EVEX);
}

#endif
