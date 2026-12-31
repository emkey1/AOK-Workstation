// The fused pairs of the ppc64 guest: which two gadgets, when one follows the
// other in a block, are replaced by one gadget that does both
// (jit/guest-ppc64/frag.h). Read by the assembler, which builds a gadget for
// each FUSE2 line (alu.S), and by the translator, which looks adjacent gadgets
// up in the same list (jit/gen_ppc64.c). The `fuse2` bit of
// /proc/ish/ppc64_jit_fuse turns the pass off, and `fwd` the forwarding.
//
// F_, NP_, HR_, K_ and OPS_ are what jit/guest-riscv64/pairs.h says they are.
// A compare's result is its CR field's word, which is what a branch reads.
//
// The second table is chosen by measurement: the commonest adjacent pairs of
// such gadgets in the gadget-level JIT profiles of gcc, Python, a shell script
// with sort, awk and gzip, and qsort (ISH_JIT_PROFILE), most frequent first.
// Regenerate it with
//
//     python3 tools/jitprof-gadget-pairs.py --fuse jit/guest-ppc64/pairs.h --min 0.015 PROFILE...

#define F_add 1
#define HR_add 1
#define K_add 2
#define OPS_add {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_add 3
#define F_subf 1
#define HR_subf 1
#define K_subf 2
#define OPS_subf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_subf 3
#define F_and 1
#define HR_and 1
#define K_and 2
#define OPS_and {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_and 3
#define F_andc 1
#define HR_andc 1
#define K_andc 2
#define OPS_andc {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_andc 3
#define F_or 1
#define HR_or 1
#define K_or 2
#define OPS_or {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_or 3
#define F_xor 1
#define HR_xor 1
#define K_xor 2
#define OPS_xor {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_xor 3
#define F_nor 1
#define HR_nor 1
#define K_nor 2
#define OPS_nor {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_nor 3
#define F_mulld 1
#define HR_mulld 1
#define K_mulld 2
#define OPS_mulld {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_mulld 3
#define F_mullw 1
#define HR_mullw 1
#define K_mullw 2
#define OPS_mullw {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_mullw 3
#define F_sld 1
#define HR_sld 1
#define K_sld 2
#define OPS_sld {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_sld 3
#define F_srd 1
#define HR_srd 1
#define K_srd 2
#define OPS_srd {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_srd 3
#define F_slw 1
#define HR_slw 1
#define K_slw 2
#define OPS_slw {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_slw 3
#define F_srw 1
#define HR_srw 1
#define K_srw 2
#define OPS_srw {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_srw 3
#define F_addi 1
#define HR_addi 1
#define K_addi 1
#define OPS_addi {1, PAIR_OP_SLOT}
#define NP_addi 3
#define F_ori 1
#define HR_ori 1
#define K_ori 1
#define OPS_ori {1, PAIR_OP_SLOT}
#define NP_ori 3
#define F_xori 1
#define HR_xori 1
#define K_xori 1
#define OPS_xori {1, PAIR_OP_SLOT}
#define NP_xori 3
#define F_mulli 1
#define HR_mulli 1
#define K_mulli 1
#define OPS_mulli {1, PAIR_OP_SLOT}
#define NP_mulli 3
#define F_andi_rc 1
#define HR_andi_rc 0
#define K_andi_rc 1
#define OPS_andi_rc {1, PAIR_OP_SLOT}
#define NP_andi_rc 3
#define F_mov 1
#define HR_mov 1
#define K_mov 1
#define OPS_mov {1, PAIR_OP_SLOT}
#define NP_mov 2
#define F_extsw 1
#define HR_extsw 1
#define K_extsw 1
#define OPS_extsw {1, PAIR_OP_SLOT}
#define NP_extsw 2
#define F_extsb 1
#define HR_extsb 1
#define K_extsb 1
#define OPS_extsb {1, PAIR_OP_SLOT}
#define NP_extsb 2
#define F_extsh 1
#define HR_extsh 1
#define K_extsh 1
#define OPS_extsh {1, PAIR_OP_SLOT}
#define NP_extsh 2
#define F_neg 1
#define HR_neg 1
#define K_neg 1
#define OPS_neg {1, PAIR_OP_SLOT}
#define NP_neg 2
#define F_cntlzd 1
#define HR_cntlzd 1
#define K_cntlzd 1
#define OPS_cntlzd {1, PAIR_OP_SLOT}
#define NP_cntlzd 2
#define F_cntlzw 1
#define HR_cntlzw 1
#define K_cntlzw 1
#define OPS_cntlzw {1, PAIR_OP_SLOT}
#define NP_cntlzw 2
#define F_rotd 1
#define HR_rotd 1
#define K_rotd 1
#define OPS_rotd {1, PAIR_OP_SLOT}
#define NP_rotd 4
#define F_rotw 1
#define HR_rotw 1
#define K_rotw 1
#define OPS_rotw {1, PAIR_OP_SLOT}
#define NP_rotw 4
#define F_cmpd 1
#define HR_cmpd 1
#define K_cmpd 2
#define OPS_cmpd {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_cmpd 3
#define F_cmpw 1
#define HR_cmpw 1
#define K_cmpw 2
#define OPS_cmpw {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_cmpw 3
#define F_cmpld 1
#define HR_cmpld 1
#define K_cmpld 2
#define OPS_cmpld {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_cmpld 3
#define F_cmplw 1
#define HR_cmplw 1
#define K_cmplw 2
#define OPS_cmplw {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_cmplw 3
#define F_cmpdi 1
#define HR_cmpdi 1
#define K_cmpdi 1
#define OPS_cmpdi {1, PAIR_OP_SLOT}
#define NP_cmpdi 3
#define F_cmpwi 1
#define HR_cmpwi 1
#define K_cmpwi 1
#define OPS_cmpwi {1, PAIR_OP_SLOT}
#define NP_cmpwi 3
#define F_cmpldi 1
#define HR_cmpldi 1
#define K_cmpldi 1
#define OPS_cmpldi {1, PAIR_OP_SLOT}
#define NP_cmpldi 3
#define F_cmplwi 1
#define HR_cmplwi 1
#define K_cmplwi 1
#define OPS_cmplwi {1, PAIR_OP_SLOT}
#define NP_cmplwi 3
#define F_mov_const 1
#define HR_mov_const 1
#define K_mov_const 0
#define NP_mov_const 2
#define F_lbz 1
#define HR_lbz 1
#define K_lbz 1
#define OPS_lbz {1, PAIR_OP_SLOT}
#define NP_lbz 4
#define F_lbzx 1
#define HR_lbzx 1
#define K_lbzx 2
#define OPS_lbzx {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lbzx 4
#define F_lbzu 1
#define HR_lbzu 1
#define K_lbzu 1
#define OPS_lbzu {1, PAIR_OP_SLOT}
#define NP_lbzu 4
#define F_lbzux 1
#define HR_lbzux 1
#define K_lbzux 2
#define OPS_lbzux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lbzux 4
#define F_lhz 1
#define HR_lhz 1
#define K_lhz 1
#define OPS_lhz {1, PAIR_OP_SLOT}
#define NP_lhz 4
#define F_lhzx 1
#define HR_lhzx 1
#define K_lhzx 2
#define OPS_lhzx {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lhzx 4
#define F_lhzu 1
#define HR_lhzu 1
#define K_lhzu 1
#define OPS_lhzu {1, PAIR_OP_SLOT}
#define NP_lhzu 4
#define F_lhzux 1
#define HR_lhzux 1
#define K_lhzux 2
#define OPS_lhzux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lhzux 4
#define F_lha 1
#define HR_lha 1
#define K_lha 1
#define OPS_lha {1, PAIR_OP_SLOT}
#define NP_lha 4
#define F_lhax 1
#define HR_lhax 1
#define K_lhax 2
#define OPS_lhax {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lhax 4
#define F_lhau 1
#define HR_lhau 1
#define K_lhau 1
#define OPS_lhau {1, PAIR_OP_SLOT}
#define NP_lhau 4
#define F_lhaux 1
#define HR_lhaux 1
#define K_lhaux 2
#define OPS_lhaux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lhaux 4
#define F_lwz 1
#define HR_lwz 1
#define K_lwz 1
#define OPS_lwz {1, PAIR_OP_SLOT}
#define NP_lwz 4
#define F_lwzx 1
#define HR_lwzx 1
#define K_lwzx 2
#define OPS_lwzx {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lwzx 4
#define F_lwzu 1
#define HR_lwzu 1
#define K_lwzu 1
#define OPS_lwzu {1, PAIR_OP_SLOT}
#define NP_lwzu 4
#define F_lwzux 1
#define HR_lwzux 1
#define K_lwzux 2
#define OPS_lwzux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lwzux 4
#define F_lwa 1
#define HR_lwa 1
#define K_lwa 1
#define OPS_lwa {1, PAIR_OP_SLOT}
#define NP_lwa 4
#define F_lwax 1
#define HR_lwax 1
#define K_lwax 2
#define OPS_lwax {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lwax 4
#define F_lwau 1
#define HR_lwau 1
#define K_lwau 1
#define OPS_lwau {1, PAIR_OP_SLOT}
#define NP_lwau 4
#define F_lwaux 1
#define HR_lwaux 1
#define K_lwaux 2
#define OPS_lwaux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_lwaux 4
#define F_ld 1
#define HR_ld 1
#define K_ld 1
#define OPS_ld {1, PAIR_OP_SLOT}
#define NP_ld 4
#define F_ldx 1
#define HR_ldx 1
#define K_ldx 2
#define OPS_ldx {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ldx 4
#define F_ldu 1
#define HR_ldu 1
#define K_ldu 1
#define OPS_ldu {1, PAIR_OP_SLOT}
#define NP_ldu 4
#define F_ldux 1
#define HR_ldux 1
#define K_ldux 2
#define OPS_ldux {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ldux 4
#define F_stb 1
#define HR_stb 0
#define K_stb 2
#define OPS_stb {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stb 4
#define F_stbx 1
#define HR_stbx 0
#define K_stbx 2
#define OPS_stbx {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stbx 4
#define F_stbu 1
#define HR_stbu 0
#define K_stbu 2
#define OPS_stbu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stbu 4
#define F_stbux 1
#define HR_stbux 0
#define K_stbux 2
#define OPS_stbux {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stbux 4
#define F_sth 1
#define HR_sth 0
#define K_sth 2
#define OPS_sth {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_sth 4
#define F_sthx 1
#define HR_sthx 0
#define K_sthx 2
#define OPS_sthx {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_sthx 4
#define F_sthu 1
#define HR_sthu 0
#define K_sthu 2
#define OPS_sthu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_sthu 4
#define F_sthux 1
#define HR_sthux 0
#define K_sthux 2
#define OPS_sthux {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_sthux 4
#define F_stw 1
#define HR_stw 0
#define K_stw 2
#define OPS_stw {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stw 4
#define F_stwx 1
#define HR_stwx 0
#define K_stwx 2
#define OPS_stwx {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stwx 4
#define F_stwu 1
#define HR_stwu 0
#define K_stwu 2
#define OPS_stwu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stwu 4
#define F_stwux 1
#define HR_stwux 0
#define K_stwux 2
#define OPS_stwux {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stwux 4
#define F_std 1
#define HR_std 0
#define K_std 2
#define OPS_std {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_std 4
#define F_stdx 1
#define HR_stdx 0
#define K_stdx 2
#define OPS_stdx {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stdx 4
#define F_stdu 1
#define HR_stdu 0
#define K_stdu 2
#define OPS_stdu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stdu 4
#define F_stdux 1
#define HR_stdux 0
#define K_stdux 2
#define OPS_stdux {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_stdux 4
#define F_bc_t 1
#define HR_bc_t 0
#define K_bc_t 1
#define OPS_bc_t {0, PAIR_OP_SLOT}
#define F_bc_f 1
#define HR_bc_f 0
#define K_bc_f 1
#define OPS_bc_f {0, PAIR_OP_SLOT}
#define F_b 1
#define HR_b 0
#define K_b 0
#define F_bl 1
#define HR_bl 0
#define K_bl 0
#define F_blr 1
#define HR_blr 0
#define K_blr 0
#define F_bctr 1
#define HR_bctr 0
#define K_bctr 0
#define F_bctrl 1
#define HR_bctrl 0
#define K_bctrl 0

FUSE2(ld, ld)
FUSE2(mov, mov)
FUSE2(std, std)
FUSE2(ld, mov)
FUSE2(mov, std)
FUSE2(addi, ld)
FUSE2(addi, addi)
FUSE2(cmpwi, bc_t)
FUSE2(cmpdi, bc_t)
FUSE2(addi, mov)
FUSE2(cmpwi, bc_f)
FUSE2(std, stdu)
FUSE2(mov, blr)
FUSE2(std, mov)
FUSE2(ld, cmpdi)
FUSE2(ld, addi)
FUSE2(mov, ld)
FUSE2(ld, std)
FUSE2(extsw, blr)
FUSE2(rotd, rotd)
FUSE2(std, addi)
FUSE2(mov, bc_f)
FUSE2(mov, bl)
FUSE2(mov, addi)
FUSE2(mov, bctrl)
FUSE2(addi, rotd)
FUSE2(lbz, cmpwi)
FUSE2(cmpdi, bc_f)
FUSE2(cmplwi, bc_t)
FUSE2(andi_rc, bc_t)
FUSE2(addi, cmpwi)
FUSE2(std, mov_const)
FUSE2(stdu, std)
FUSE2(subf, subf)
FUSE2(mov, bctr)
FUSE2(addi, std)
FUSE2(addi, b)
FUSE2(subf, extsw)
FUSE2(subf, rotd)
FUSE2(ld, rotd)
FUSE2(std, bctrl)
FUSE2(rotd, subf)
FUSE2(mov, cmpwi)
FUSE2(std, ld)
FUSE2(addi, extsw)
FUSE2(rotd, addi)
FUSE2(lwa, lwa)
FUSE2(lwa, subf)
FUSE2(add, mov)
FUSE2(lbz, addi)
FUSE2(addi, add)
FUSE2(rotd, mov)
FUSE2(addi, rotw)
FUSE2(cmpw, bc_t)
FUSE2(add, std)
FUSE2(mov, bc_t)
FUSE2(ld, lwz)
FUSE2(ld, cmpd)
FUSE2(rotd, ldx)
FUSE2(andi_rc, bc_f)
FUSE2(ld, add)
FUSE2(mov_const, addi)
FUSE2(lwz, cmpwi)
FUSE2(mov_const, std)
FUSE2(std, bl)
FUSE2(mov, add)
FUSE2(cmpd, bc_t)
FUSE2(ld, mov_const)
FUSE2(cmpld, bc_t)
FUSE2(ld, bl)
FUSE2(mov_const, mov_const)
FUSE2(ld, xor)
FUSE2(ld, blr)
FUSE2(stdu, ld)
FUSE2(add, rotd)
FUSE2(cmpd, bc_f)
FUSE2(subf, mov)
FUSE2(mov, b)
FUSE2(rotd, ld)
FUSE2(rotd, add)
FUSE2(ld, cmpwi)
FUSE2(cmpw, bc_f)
FUSE2(ld, subf)
FUSE2(cmpld, mov)
FUSE2(cmpwi, addi)
FUSE2(mov_const, mov)
FUSE2(lwz, ld)
FUSE2(extsw, mov)
FUSE2(addi, bl)
FUSE2(ld, extsw)
FUSE2(rotw, cmplwi)
FUSE2(cmpwi, mov)
FUSE2(rotw, cmpwi)
FUSE2(lwz, addi)
FUSE2(mov_const, bc_f)
FUSE2(lbz, cmpw)
FUSE2(std, cmpld)
FUSE2(cmplw, bc_f)
FUSE2(ldu, ld)
FUSE2(cmplwi, bc_f)
FUSE2(mov_const, ld)
FUSE2(ldx, ld)
FUSE2(lwz, lwz)
FUSE2(add, ld)
FUSE2(addi, cmplwi)
FUSE2(ld, lbz)
FUSE2(std, bc_t)
FUSE2(stdu, mov)
FUSE2(addi, mov_const)
FUSE2(cmpld, bc_f)
FUSE2(mov_const, bc_t)
FUSE2(rotw, rotw)
FUSE2(addi, stw)
FUSE2(cmplw, bc_t)
FUSE2(addi, bc_t)
FUSE2(std, blr)
FUSE2(ld, andi_rc)
FUSE2(mov, mov_const)
FUSE2(mov, rotd)
FUSE2(sld, add)
FUSE2(mov, ldx)
FUSE2(extsw, rotd)
FUSE2(rotd, std)
FUSE2(rotd, stdx)
FUSE2(ld, b)
FUSE2(stw, std)
FUSE2(add, add)
FUSE2(extsw, addi)
FUSE2(lwz, cmplw)
FUSE2(addi, lbz)
FUSE2(stb, addi)
FUSE2(lwz, mov)
FUSE2(cmpdi, std)
FUSE2(ldx, add)
FUSE2(stdx, mov)
FUSE2(lbzu, lbz)
FUSE2(std, stw)
FUSE2(lbz, rotw)
FUSE2(addi, blr)
FUSE2(addi, lwz)
FUSE2(stdu, bl)
FUSE2(std, rotd)
FUSE2(cmpldi, bc_t)
FUSE2(lwz, andi_rc)
FUSE2(stw, bc_t)
FUSE2(rotw, mov)
FUSE2(ldx, mov)
FUSE2(rotw, add)
FUSE2(add, blr)
FUSE2(lbzu, andi_rc)
FUSE2(mov, stw)
FUSE2(lwz, mov_const)
FUSE2(std, bc_f)
FUSE2(rotw, addi)
FUSE2(cmpwi, stw)
FUSE2(stdu, addi)
FUSE2(std, b)
FUSE2(rotw, rotd)
FUSE2(mov_const, rotd)
FUSE2(add, addi)
FUSE2(lbz, lbz)
FUSE2(extsw, bl)
FUSE2(rotd, mov_const)
FUSE2(ld, rotw)
FUSE2(stw, addi)
FUSE2(lbz, mov)
FUSE2(ld, cmpld)
FUSE2(ld, bc_t)
FUSE2(stdu, bc_t)
FUSE2(rotd, or)
FUSE2(ldx, cmpdi)
FUSE2(lhz, cmpwi)
FUSE2(rotd, lhzx)
FUSE2(lwz, cmplwi)
FUSE2(cmpldi, bc_f)
FUSE2(addi, bc_f)
FUSE2(mov_const, add)
FUSE2(rotd, extsw)
FUSE2(mov, cmpdi)
FUSE2(mov, rotw)
FUSE2(stw, stw)
FUSE2(mov, lwz)
FUSE2(rotd, lwzx)
FUSE2(cmpdi, mov)
FUSE2(mov_const, b)
FUSE2(add, rotw)
FUSE2(rotd, blr)
FUSE2(mov, cmpd)
FUSE2(ldx, cmpld)
FUSE2(lwax, add)
FUSE2(mov_const, bl)
FUSE2(stw, bc_f)
FUSE2(lwz, cmpw)
FUSE2(mov, lbz)
FUSE2(mov, extsw)
FUSE2(mov_const, rotw)
FUSE2(and, bc_t)
FUSE2(rotd, lwax)
FUSE2(addi, cmpd)
FUSE2(add, and)
FUSE2(andi_rc, std)
FUSE2(xor, rotd)
FUSE2(add, lbz)
FUSE2(addi, cmpdi)
FUSE2(add, bc_t)
FUSE2(addi, stdx)
FUSE2(extsw, add)
FUSE2(std, cmpdi)
FUSE2(srd, andi_rc)
FUSE2(rotd, rotw)
FUSE2(rotw, bc_t)
FUSE2(lbzx, cmpw)
FUSE2(cmpdi, addi)
FUSE2(add, cmpwi)
FUSE2(or, rotd)
FUSE2(mov, subf)
FUSE2(rotd, xor)
FUSE2(addi, and)
FUSE2(mov_const, ori)
FUSE2(cmpldi, rotd)
FUSE2(cmpwi, cmpw)
FUSE2(stw, bl)
FUSE2(rotd, cmpdi)
FUSE2(lwz, rotw)
FUSE2(add, lwz)
FUSE2(lhz, addi)
FUSE2(lbz, andi_rc)
FUSE2(addi, lbzu)
FUSE2(rotw, bc_f)
FUSE2(lbzx, extsb)
FUSE2(ld, ldx)
FUSE2(stdx, bc_f)
FUSE2(mov_const, cmpdi)
FUSE2(cmpwi, sld)
FUSE2(neg, addi)
FUSE2(rotw, lbzx)
FUSE2(ori, ori)
FUSE2(stdu, lbz)
FUSE2(srd, sld)
FUSE2(std, lbz)
FUSE2(add, extsw)
FUSE2(stw, mov)
FUSE2(andi_rc, addi)
FUSE2(stw, ld)
FUSE2(extsw, b)
FUSE2(lhz, mov)
FUSE2(std, ldx)
FUSE2(lhzx, cmplw)
FUSE2(lbzu, cmpwi)
FUSE2(or, srd)
FUSE2(andi_rc, rotw)
FUSE2(std, add)
FUSE2(xor, subf)
FUSE2(ldx, subf)
FUSE2(subf, rotw)
FUSE2(rotd, b)
FUSE2(add, b)
FUSE2(and, mov)
FUSE2(ld, lhz)
FUSE2(xor, add)
FUSE2(lwz, std)
FUSE2(ld, stdu)
FUSE2(sld, addi)
FUSE2(lhz, lhz)
FUSE2(extsw, or)
FUSE2(srd, cmpldi)
FUSE2(cmpdi, ld)
FUSE2(extsw, std)
FUSE2(addi, sld)
FUSE2(mov_const, cmplw)
FUSE2(stw, mov_const)
FUSE2(mov_const, stw)
FUSE2(extsw, ld)
FUSE2(stdu, bc_f)
FUSE2(mov, cmplwi)
FUSE2(mulli, add)
FUSE2(ld, srd)
FUSE2(rotw, xor)
FUSE2(rotw, ld)
FUSE2(std, lwz)
FUSE2(ldx, bctrl)
FUSE2(mov_const, extsw)
FUSE2(addi, andi_rc)
FUSE2(subf, cmpld)
FUSE2(andi_rc, ld)
FUSE2(add, lbzx)
FUSE2(stw, b)
FUSE2(lbzx, cmpwi)
FUSE2(rotw, ldx)
FUSE2(lhz, ld)
FUSE2(mov, sld)
FUSE2(addi, cmpldi)
FUSE2(and, or)
FUSE2(lbz, ld)
FUSE2(addi, cmpld)
FUSE2(cmpwi, std)
FUSE2(xor, xor)
FUSE2(rotw, or)
FUSE2(lwz, rotd)
FUSE2(addi, ldx)
FUSE2(mov_const, lwz)
FUSE2(ori, mov_const)
FUSE2(cmplwi, addi)
FUSE2(rotw, mov_const)
FUSE2(mulli, addi)
FUSE2(subf, cmpdi)
FUSE2(cmpld, std)
FUSE2(addi, subf)
FUSE2(rotw, andi_rc)
FUSE2(lbz, std)
FUSE2(std, rotw)
FUSE2(mov, andi_rc)
FUSE2(rotd, cmpld)
FUSE2(stw, stdu)
FUSE2(rotw, cmplw)
FUSE2(rotw, cmpw)
FUSE2(ld, bc_f)
FUSE2(ldx, srd)
FUSE2(mov_const, blr)
FUSE2(subf, addi)
FUSE2(subf, std)
FUSE2(subf, add)
FUSE2(stdu, rotw)
FUSE2(add, ldx)
FUSE2(addi, lhzx)
FUSE2(mov_const, stb)
FUSE2(lwa, addi)
FUSE2(rotd, stw)
FUSE2(mov_const, lbz)
FUSE2(cmpd, std)
FUSE2(lwzx, cmpwi)
FUSE2(or, and)
FUSE2(rotd, bc_f)
FUSE2(ori, addi)
FUSE2(cmpdi, mov_const)
FUSE2(cmpwi, ld)
FUSE2(mov, neg)
FUSE2(std, cmpwi)
FUSE2(or, std)
FUSE2(lbzx, addi)
FUSE2(srw, andi_rc)
FUSE2(mov, stdu)
FUSE2(ld, and)
FUSE2(std, ori)
FUSE2(mov, ori)
FUSE2(lhz, rotd)
FUSE2(cmpwi, mov_const)
FUSE2(slw, addi)
FUSE2(lwz, cmpdi)
FUSE2(stdu, andi_rc)
FUSE2(mullw, cmpw)
FUSE2(and, cmpwi)
FUSE2(lbz, add)
FUSE2(addi, cmplw)
FUSE2(rotd, bl)
FUSE2(stw, lwz)
FUSE2(srd, rotw)
FUSE2(add, lbzu)
FUSE2(addi, cmpw)
FUSE2(ldx, std)
FUSE2(stb, std)
FUSE2(cmpdi, cmpwi)
FUSE2(lwz, add)
FUSE2(extsw, cmpld)
FUSE2(addi, stb)
FUSE2(add, cmpld)
FUSE2(sld, rotw)
FUSE2(rotw, std)
FUSE2(stdu, mov_const)
FUSE2(cmpldi, mov)
FUSE2(stb, ld)
FUSE2(stdu, cmpdi)
FUSE2(lhz, rotw)
FUSE2(addi, xor)
FUSE2(std, stb)
FUSE2(cmpwi, add)
FUSE2(rotw, stw)
FUSE2(ld, sld)
FUSE2(add, xor)
FUSE2(extsw, mov_const)
FUSE2(cntlzw, rotw)
FUSE2(lbz, rotd)
FUSE2(rotd, bc_t)
FUSE2(lwz, srw)
FUSE2(lhz, andi_rc)
FUSE2(addi, stdu)
FUSE2(mov, and)
FUSE2(add, stw)
FUSE2(neg, std)
FUSE2(rotd, mulli)
FUSE2(cmplwi, std)
FUSE2(lhzx, rotd)
FUSE2(cmpw, addi)
FUSE2(addi, mulli)
FUSE2(xor, rotw)
FUSE2(cmpwi, rotw)
FUSE2(rotw, extsw)
FUSE2(ori, ld)
FUSE2(extsb, cmpwi)
FUSE2(rotw, b)
FUSE2(lbzx, andi_rc)
FUSE2(cmplwi, mov)
FUSE2(add, bl)
FUSE2(mulli, subf)
FUSE2(mov, stb)
FUSE2(rotw, xori)
FUSE2(std, extsw)
FUSE2(lbz, mov_const)
FUSE2(lwzx, cmpw)
FUSE2(andi_rc, mov)
FUSE2(lbz, lhz)
FUSE2(lwz, lbz)
FUSE2(lwz, stw)
FUSE2(andc, andc)
FUSE2(ld, stw)
FUSE2(andc, or)
FUSE2(rotd, cmpldi)
FUSE2(lwa, rotd)
FUSE2(extsw, mulli)
FUSE2(lbzu, rotw)
FUSE2(stw, rotw)
FUSE2(cmpwi, cmpwi)
FUSE2(extsw, bc_f)
FUSE2(stdx, add)
FUSE2(rotd, mulld)
FUSE2(add, lwzx)
FUSE2(cmpld, addi)
FUSE2(ld, or)
FUSE2(mulld, mulld)
FUSE2(subf, cmpd)
FUSE2(sth, bc_f)
FUSE2(mov_const, subf)
FUSE2(or, cntlzd)
FUSE2(mov_const, andi_rc)
FUSE2(addi, lbzx)
FUSE2(stbx, addi)
FUSE2(cntlzd, std)
FUSE2(add, bc_f)
FUSE2(rotw, slw)
FUSE2(ld, cmpldi)
FUSE2(mullw, subf)
FUSE2(lbzu, lbzu)
FUSE2(cmpwi, rotd)
FUSE2(std, subf)
FUSE2(cmplw, add)
FUSE2(mov_const, cmpwi)
FUSE2(subf, cmpw)
FUSE2(ldx, lwz)
FUSE2(sth, bc_t)
FUSE2(neg, extsw)
FUSE2(std, cmpd)
FUSE2(add, srd)
FUSE2(lbz, extsw)
FUSE2(extsw, cmpd)
FUSE2(cmpd, ld)
FUSE2(addi, ori)
FUSE2(addi, andc)
FUSE2(lwzx, xor)
FUSE2(lhzx, mullw)
FUSE2(subf, cmpwi)
FUSE2(rotw, blr)
FUSE2(std, andi_rc)
FUSE2(cmpwi, stbx)
FUSE2(stw, blr)
FUSE2(ori, rotd)
FUSE2(andi_rc, mov_const)
FUSE2(mov, cmpw)
FUSE2(lwz, b)
