// The fused pairs of the arm64 guest: which two gadgets, when one follows the
// other in a block, are replaced by one gadget that does both (frag.h has the
// how and the why). Read by the assembler, which builds a gadget for each
// FUSE2 line (alu_spec.S), and by the translator, which looks adjacent gadgets
// up in the same list (gen.c's arm64_pair_fuse). The `pair` bit of
// /proc/ish/arm64_jit_fuse turns the pass off.
//
// A gadget takes part once it has a line in the first table: F_<gadget> is
// its body's family and arguments (frag.h), padded to five with `_`;
// R_<gadget> the host register its body leaves its result in (`_`: none) and
// HR_ whether it has one; K_<gadget> how many of its operands a pair can
// forward to it and OPS_ where the translator finds each one's register
// among its parameters (frag.h's fuse2, gen.c's jit_pair_fuse); and
// NP_<gadget> the number of parameter words that follow it in the stream. A
// gadget that ends its block (a branch) has no NP_: it can only be the second
// of a pair, and that is the only place such gadgets appear in the profiles.
//
// The second table is chosen by measurement, not by hand: it is the commonest
// adjacent pairs of such gadgets in the gadget-level JIT profiles of Python,
// sqlite, gcc, 7-Zip, perl, a shell-and-coreutils script, openssl (its
// speed tests, and separately its digests and ciphers), the coreutils
// digests, and awk, sort and gzip (ISH_JIT_PROFILE,
// tools/jitprof-gadget-pairs.py --fuse --min 0.015), most frequent first.
// Regenerate it with
//
//     python3 tools/jitprof-gadget-pairs.py --fuse jit/guest-arm64/pairs.h --min 0.015 PROFILE...
//
// after adding a family, or to weigh in another workload.

#define F_ospec_addi64 f_alu_imm, add, x, 0, _, _
#define R_ospec_addi64 12
#define HR_ospec_addi64 1
#define K_ospec_addi64 1
#define OPS_ospec_addi64 {1, PAIR_OP_SLOT}
#define NP_ospec_addi64 3
#define F_ospec_addsi64 f_alu_imm, adds, x, 1, _, _
#define R_ospec_addsi64 12
#define HR_ospec_addsi64 1
#define K_ospec_addsi64 1
#define OPS_ospec_addsi64 {1, PAIR_OP_SLOT}
#define NP_ospec_addsi64 3
#define F_ospec_addr64 f_alu_reg, add, x, 0, _, _
#define R_ospec_addr64 12
#define HR_ospec_addr64 1
#define K_ospec_addr64 2
#define OPS_ospec_addr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr64 3
#define F_ospec_addsr64 f_alu_reg, adds, x, 1, _, _
#define R_ospec_addsr64 12
#define HR_ospec_addsr64 1
#define K_ospec_addsr64 2
#define OPS_ospec_addsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addsr64 3
#define F_ospec_addr_lsl64 f_alu_reg_lsl, add, x, _, _, _
#define R_ospec_addr_lsl64 12
#define HR_ospec_addr_lsl64 1
#define K_ospec_addr_lsl64 2
#define OPS_ospec_addr_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_lsl64 4
#define F_ospec_addi32 f_alu_imm, add, w, 0, _, _
#define R_ospec_addi32 12
#define HR_ospec_addi32 1
#define K_ospec_addi32 1
#define OPS_ospec_addi32 {1, PAIR_OP_SLOT}
#define NP_ospec_addi32 3
#define F_ospec_addsi32 f_alu_imm, adds, w, 1, _, _
#define R_ospec_addsi32 12
#define HR_ospec_addsi32 1
#define K_ospec_addsi32 1
#define OPS_ospec_addsi32 {1, PAIR_OP_SLOT}
#define NP_ospec_addsi32 3
#define F_ospec_addr32 f_alu_reg, add, w, 0, _, _
#define R_ospec_addr32 12
#define HR_ospec_addr32 1
#define K_ospec_addr32 2
#define OPS_ospec_addr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr32 3
#define F_ospec_addsr32 f_alu_reg, adds, w, 1, _, _
#define R_ospec_addsr32 12
#define HR_ospec_addsr32 1
#define K_ospec_addsr32 2
#define OPS_ospec_addsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addsr32 3
#define F_ospec_addr_lsl32 f_alu_reg_lsl, add, w, _, _, _
#define R_ospec_addr_lsl32 12
#define HR_ospec_addr_lsl32 1
#define K_ospec_addr_lsl32 2
#define OPS_ospec_addr_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_lsl32 4
#define F_ospec_subi64 f_alu_imm, sub, x, 0, _, _
#define R_ospec_subi64 12
#define HR_ospec_subi64 1
#define K_ospec_subi64 1
#define OPS_ospec_subi64 {1, PAIR_OP_SLOT}
#define NP_ospec_subi64 3
#define F_ospec_subsi64 f_alu_imm, subs, x, 1, _, _
#define R_ospec_subsi64 12
#define HR_ospec_subsi64 1
#define K_ospec_subsi64 1
#define OPS_ospec_subsi64 {1, PAIR_OP_SLOT}
#define NP_ospec_subsi64 3
#define F_ospec_subr64 f_alu_reg, sub, x, 0, _, _
#define R_ospec_subr64 12
#define HR_ospec_subr64 1
#define K_ospec_subr64 2
#define OPS_ospec_subr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr64 3
#define F_ospec_subsr64 f_alu_reg, subs, x, 1, _, _
#define R_ospec_subsr64 12
#define HR_ospec_subsr64 1
#define K_ospec_subsr64 2
#define OPS_ospec_subsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subsr64 3
#define F_ospec_subr_lsl64 f_alu_reg_lsl, sub, x, _, _, _
#define R_ospec_subr_lsl64 12
#define HR_ospec_subr_lsl64 1
#define K_ospec_subr_lsl64 2
#define OPS_ospec_subr_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_lsl64 4
#define F_ospec_subi32 f_alu_imm, sub, w, 0, _, _
#define R_ospec_subi32 12
#define HR_ospec_subi32 1
#define K_ospec_subi32 1
#define OPS_ospec_subi32 {1, PAIR_OP_SLOT}
#define NP_ospec_subi32 3
#define F_ospec_subsi32 f_alu_imm, subs, w, 1, _, _
#define R_ospec_subsi32 12
#define HR_ospec_subsi32 1
#define K_ospec_subsi32 1
#define OPS_ospec_subsi32 {1, PAIR_OP_SLOT}
#define NP_ospec_subsi32 3
#define F_ospec_subr32 f_alu_reg, sub, w, 0, _, _
#define R_ospec_subr32 12
#define HR_ospec_subr32 1
#define K_ospec_subr32 2
#define OPS_ospec_subr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr32 3
#define F_ospec_subsr32 f_alu_reg, subs, w, 1, _, _
#define R_ospec_subsr32 12
#define HR_ospec_subsr32 1
#define K_ospec_subsr32 2
#define OPS_ospec_subsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subsr32 3
#define F_ospec_subr_lsl32 f_alu_reg_lsl, sub, w, _, _, _
#define R_ospec_subr_lsl32 12
#define HR_ospec_subr_lsl32 1
#define K_ospec_subr_lsl32 2
#define OPS_ospec_subr_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_lsl32 4
#define F_ospec_andi64 f_alu_imm, and, x, 0, _, _
#define R_ospec_andi64 12
#define HR_ospec_andi64 1
#define K_ospec_andi64 1
#define OPS_ospec_andi64 {1, PAIR_OP_SLOT}
#define NP_ospec_andi64 3
#define F_ospec_andr64 f_alu_reg, and, x, 0, _, _
#define R_ospec_andr64 12
#define HR_ospec_andr64 1
#define K_ospec_andr64 2
#define OPS_ospec_andr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_andr64 3
#define F_ospec_andi32 f_alu_imm, and, w, 0, _, _
#define R_ospec_andi32 12
#define HR_ospec_andi32 1
#define K_ospec_andi32 1
#define OPS_ospec_andi32 {1, PAIR_OP_SLOT}
#define NP_ospec_andi32 3
#define F_ospec_andr32 f_alu_reg, and, w, 0, _, _
#define R_ospec_andr32 12
#define HR_ospec_andr32 1
#define K_ospec_andr32 2
#define OPS_ospec_andr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_andr32 3
#define F_ospec_orri64 f_alu_imm, orr, x, 0, _, _
#define R_ospec_orri64 12
#define HR_ospec_orri64 1
#define K_ospec_orri64 1
#define OPS_ospec_orri64 {1, PAIR_OP_SLOT}
#define NP_ospec_orri64 3
#define F_ospec_orrr64 f_alu_reg, orr, x, 0, _, _
#define R_ospec_orrr64 12
#define HR_ospec_orrr64 1
#define K_ospec_orrr64 2
#define OPS_ospec_orrr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orrr64 3
#define F_ospec_orri32 f_alu_imm, orr, w, 0, _, _
#define R_ospec_orri32 12
#define HR_ospec_orri32 1
#define K_ospec_orri32 1
#define OPS_ospec_orri32 {1, PAIR_OP_SLOT}
#define NP_ospec_orri32 3
#define F_ospec_orrr32 f_alu_reg, orr, w, 0, _, _
#define R_ospec_orrr32 12
#define HR_ospec_orrr32 1
#define K_ospec_orrr32 2
#define OPS_ospec_orrr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orrr32 3
#define F_ospec_eori64 f_alu_imm, eor, x, 0, _, _
#define R_ospec_eori64 12
#define HR_ospec_eori64 1
#define K_ospec_eori64 1
#define OPS_ospec_eori64 {1, PAIR_OP_SLOT}
#define NP_ospec_eori64 3
#define F_ospec_eorr64 f_alu_reg, eor, x, 0, _, _
#define R_ospec_eorr64 12
#define HR_ospec_eorr64 1
#define K_ospec_eorr64 2
#define OPS_ospec_eorr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eorr64 3
#define F_ospec_eori32 f_alu_imm, eor, w, 0, _, _
#define R_ospec_eori32 12
#define HR_ospec_eori32 1
#define K_ospec_eori32 1
#define OPS_ospec_eori32 {1, PAIR_OP_SLOT}
#define NP_ospec_eori32 3
#define F_ospec_eorr32 f_alu_reg, eor, w, 0, _, _
#define R_ospec_eorr32 12
#define HR_ospec_eorr32 1
#define K_ospec_eorr32 2
#define OPS_ospec_eorr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eorr32 3
#define F_ospec_andsi64 f_alu_imm, ands, x, 1, _, _
#define R_ospec_andsi64 12
#define HR_ospec_andsi64 1
#define K_ospec_andsi64 1
#define OPS_ospec_andsi64 {1, PAIR_OP_SLOT}
#define NP_ospec_andsi64 3
#define F_ospec_andsr64 f_alu_reg, ands, x, 1, _, _
#define R_ospec_andsr64 12
#define HR_ospec_andsr64 1
#define K_ospec_andsr64 2
#define OPS_ospec_andsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_andsr64 3
#define F_ospec_ubfm64 f_bfm, lsrv, x, _, _, _
#define R_ospec_ubfm64 12
#define HR_ospec_ubfm64 1
#define K_ospec_ubfm64 1
#define OPS_ospec_ubfm64 {1, PAIR_OP_SLOT}
#define NP_ospec_ubfm64 4
#define F_ospec_sbfm64 f_bfm, asrv, x, _, _, _
#define R_ospec_sbfm64 12
#define HR_ospec_sbfm64 1
#define K_ospec_sbfm64 1
#define OPS_ospec_sbfm64 {1, PAIR_OP_SLOT}
#define NP_ospec_sbfm64 4
#define F_ospec_andsi32 f_alu_imm, ands, w, 1, _, _
#define R_ospec_andsi32 12
#define HR_ospec_andsi32 1
#define K_ospec_andsi32 1
#define OPS_ospec_andsi32 {1, PAIR_OP_SLOT}
#define NP_ospec_andsi32 3
#define F_ospec_andsr32 f_alu_reg, ands, w, 1, _, _
#define R_ospec_andsr32 12
#define HR_ospec_andsr32 1
#define K_ospec_andsr32 2
#define OPS_ospec_andsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_andsr32 3
#define F_ospec_ubfm32 f_bfm, lsrv, w, _, _, _
#define R_ospec_ubfm32 12
#define HR_ospec_ubfm32 1
#define K_ospec_ubfm32 1
#define OPS_ospec_ubfm32 {1, PAIR_OP_SLOT}
#define NP_ospec_ubfm32 4
#define F_ospec_sbfm32 f_bfm, asrv, w, _, _, _
#define R_ospec_sbfm32 12
#define HR_ospec_sbfm32 1
#define K_ospec_sbfm32 1
#define OPS_ospec_sbfm32 {1, PAIR_OP_SLOT}
#define NP_ospec_sbfm32 4
#define F_vspec_umov64 f_umov, ldr, x12, _, _, _
#define R_vspec_umov64 12
#define HR_vspec_umov64 1
#define K_vspec_umov64 1
#define OPS_vspec_umov64 {1, PAIR_OP_SLOT}
#define NP_vspec_umov64 2
#define F_vspec_umov32 f_umov, ldr, w12, _, _, _
#define R_vspec_umov32 12
#define HR_vspec_umov32 1
#define K_vspec_umov32 1
#define OPS_vspec_umov32 {1, PAIR_OP_SLOT}
#define NP_vspec_umov32 2
#define F_mov_const f_mov_const, _, _, _, _, _
#define R_mov_const 12
#define HR_mov_const 1
#define K_mov_const 0
#define NP_mov_const 2
#define F_load8_fast f_load, 8, ldrb, w17, _, _
#define R_load8_fast 17
#define HR_load8_fast 1
#define K_load8_fast 1
#define OPS_load8_fast {1, PAIR_OP_SLOT}
#define NP_load8_fast 4
#define F_load16_fast f_load, 16, ldrh, w17, _, _
#define R_load16_fast 17
#define HR_load16_fast 1
#define K_load16_fast 1
#define OPS_load16_fast {1, PAIR_OP_SLOT}
#define NP_load16_fast 4
#define F_load32_fast f_load, 32, ldr, w17, _, _
#define R_load32_fast 17
#define HR_load32_fast 1
#define K_load32_fast 1
#define OPS_load32_fast {1, PAIR_OP_SLOT}
#define NP_load32_fast 4
#define F_load64_fast f_load, 64, ldr, x17, _, _
#define R_load64_fast 17
#define HR_load64_fast 1
#define K_load64_fast 1
#define OPS_load64_fast {1, PAIR_OP_SLOT}
#define NP_load64_fast 4
#define F_loads8_32_fast f_load, 8, ldrsb, w17, _, _
#define R_loads8_32_fast 17
#define HR_loads8_32_fast 1
#define K_loads8_32_fast 1
#define OPS_loads8_32_fast {1, PAIR_OP_SLOT}
#define NP_loads8_32_fast 4
#define F_loads8_64_fast f_load, 8, ldrsb, x17, _, _
#define R_loads8_64_fast 17
#define HR_loads8_64_fast 1
#define K_loads8_64_fast 1
#define OPS_loads8_64_fast {1, PAIR_OP_SLOT}
#define NP_loads8_64_fast 4
#define F_loads16_32_fast f_load, 16, ldrsh, w17, _, _
#define R_loads16_32_fast 17
#define HR_loads16_32_fast 1
#define K_loads16_32_fast 1
#define OPS_loads16_32_fast {1, PAIR_OP_SLOT}
#define NP_loads16_32_fast 4
#define F_loads16_64_fast f_load, 16, ldrsh, x17, _, _
#define R_loads16_64_fast 17
#define HR_loads16_64_fast 1
#define K_loads16_64_fast 1
#define OPS_loads16_64_fast {1, PAIR_OP_SLOT}
#define NP_loads16_64_fast 4
#define F_loads32_64_fast f_load, 32, ldrsw, x17, _, _
#define R_loads32_64_fast 17
#define HR_loads32_64_fast 1
#define K_loads32_64_fast 1
#define OPS_loads32_64_fast {1, PAIR_OP_SLOT}
#define NP_loads32_64_fast 4
#define F_store8_fast f_store, 8, strb, w17, _, _
#define R_store8_fast _
#define HR_store8_fast 0
#define K_store8_fast 2
#define OPS_store8_fast {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_fast 4
#define F_store16_fast f_store, 16, strh, w17, _, _
#define R_store16_fast _
#define HR_store16_fast 0
#define K_store16_fast 2
#define OPS_store16_fast {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_fast 4
#define F_store32_fast f_store, 32, str, w17, _, _
#define R_store32_fast _
#define HR_store32_fast 0
#define K_store32_fast 2
#define OPS_store32_fast {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_fast 4
#define F_store64_fast f_store, 64, str, x17, _, _
#define R_store64_fast _
#define HR_store64_fast 0
#define K_store64_fast 2
#define OPS_store64_fast {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_fast 4
#define F_load8_rxl f_load_rx, 8, ldrb, w17, 0, _
#define R_load8_rxl 17
#define HR_load8_rxl 1
#define K_load8_rxl 2
#define OPS_load8_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load8_rxl 5
#define F_load8_rxs f_load_rx, 8, ldrb, w17, 1, _
#define R_load8_rxs 17
#define HR_load8_rxs 1
#define K_load8_rxs 2
#define OPS_load8_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load8_rxs 5
#define F_load8_rxu f_load_rx, 8, ldrb, w17, 2, _
#define R_load8_rxu 17
#define HR_load8_rxu 1
#define K_load8_rxu 2
#define OPS_load8_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load8_rxu 5
#define F_load16_rxl f_load_rx, 16, ldrh, w17, 0, _
#define R_load16_rxl 17
#define HR_load16_rxl 1
#define K_load16_rxl 2
#define OPS_load16_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load16_rxl 5
#define F_load16_rxs f_load_rx, 16, ldrh, w17, 1, _
#define R_load16_rxs 17
#define HR_load16_rxs 1
#define K_load16_rxs 2
#define OPS_load16_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load16_rxs 5
#define F_load16_rxu f_load_rx, 16, ldrh, w17, 2, _
#define R_load16_rxu 17
#define HR_load16_rxu 1
#define K_load16_rxu 2
#define OPS_load16_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load16_rxu 5
#define F_load32_rxl f_load_rx, 32, ldr, w17, 0, _
#define R_load32_rxl 17
#define HR_load32_rxl 1
#define K_load32_rxl 2
#define OPS_load32_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load32_rxl 5
#define F_load32_rxs f_load_rx, 32, ldr, w17, 1, _
#define R_load32_rxs 17
#define HR_load32_rxs 1
#define K_load32_rxs 2
#define OPS_load32_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load32_rxs 5
#define F_load32_rxu f_load_rx, 32, ldr, w17, 2, _
#define R_load32_rxu 17
#define HR_load32_rxu 1
#define K_load32_rxu 2
#define OPS_load32_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load32_rxu 5
#define F_load64_rxl f_load_rx, 64, ldr, x17, 0, _
#define R_load64_rxl 17
#define HR_load64_rxl 1
#define K_load64_rxl 2
#define OPS_load64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load64_rxl 5
#define F_load64_rxs f_load_rx, 64, ldr, x17, 1, _
#define R_load64_rxs 17
#define HR_load64_rxs 1
#define K_load64_rxs 2
#define OPS_load64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load64_rxs 5
#define F_load64_rxu f_load_rx, 64, ldr, x17, 2, _
#define R_load64_rxu 17
#define HR_load64_rxu 1
#define K_load64_rxu 2
#define OPS_load64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_load64_rxu 5
#define F_loads8_32_rxl f_load_rx, 8, ldrsb, w17, 0, _
#define R_loads8_32_rxl 17
#define HR_loads8_32_rxl 1
#define K_loads8_32_rxl 2
#define OPS_loads8_32_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_32_rxl 5
#define F_loads8_32_rxs f_load_rx, 8, ldrsb, w17, 1, _
#define R_loads8_32_rxs 17
#define HR_loads8_32_rxs 1
#define K_loads8_32_rxs 2
#define OPS_loads8_32_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_32_rxs 5
#define F_loads8_32_rxu f_load_rx, 8, ldrsb, w17, 2, _
#define R_loads8_32_rxu 17
#define HR_loads8_32_rxu 1
#define K_loads8_32_rxu 2
#define OPS_loads8_32_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_32_rxu 5
#define F_loads8_64_rxl f_load_rx, 8, ldrsb, x17, 0, _
#define R_loads8_64_rxl 17
#define HR_loads8_64_rxl 1
#define K_loads8_64_rxl 2
#define OPS_loads8_64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_64_rxl 5
#define F_loads8_64_rxs f_load_rx, 8, ldrsb, x17, 1, _
#define R_loads8_64_rxs 17
#define HR_loads8_64_rxs 1
#define K_loads8_64_rxs 2
#define OPS_loads8_64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_64_rxs 5
#define F_loads8_64_rxu f_load_rx, 8, ldrsb, x17, 2, _
#define R_loads8_64_rxu 17
#define HR_loads8_64_rxu 1
#define K_loads8_64_rxu 2
#define OPS_loads8_64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads8_64_rxu 5
#define F_loads16_32_rxl f_load_rx, 16, ldrsh, w17, 0, _
#define R_loads16_32_rxl 17
#define HR_loads16_32_rxl 1
#define K_loads16_32_rxl 2
#define OPS_loads16_32_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_32_rxl 5
#define F_loads16_32_rxs f_load_rx, 16, ldrsh, w17, 1, _
#define R_loads16_32_rxs 17
#define HR_loads16_32_rxs 1
#define K_loads16_32_rxs 2
#define OPS_loads16_32_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_32_rxs 5
#define F_loads16_32_rxu f_load_rx, 16, ldrsh, w17, 2, _
#define R_loads16_32_rxu 17
#define HR_loads16_32_rxu 1
#define K_loads16_32_rxu 2
#define OPS_loads16_32_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_32_rxu 5
#define F_loads16_64_rxl f_load_rx, 16, ldrsh, x17, 0, _
#define R_loads16_64_rxl 17
#define HR_loads16_64_rxl 1
#define K_loads16_64_rxl 2
#define OPS_loads16_64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_64_rxl 5
#define F_loads16_64_rxs f_load_rx, 16, ldrsh, x17, 1, _
#define R_loads16_64_rxs 17
#define HR_loads16_64_rxs 1
#define K_loads16_64_rxs 2
#define OPS_loads16_64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_64_rxs 5
#define F_loads16_64_rxu f_load_rx, 16, ldrsh, x17, 2, _
#define R_loads16_64_rxu 17
#define HR_loads16_64_rxu 1
#define K_loads16_64_rxu 2
#define OPS_loads16_64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads16_64_rxu 5
#define F_loads32_64_rxl f_load_rx, 32, ldrsw, x17, 0, _
#define R_loads32_64_rxl 17
#define HR_loads32_64_rxl 1
#define K_loads32_64_rxl 2
#define OPS_loads32_64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads32_64_rxl 5
#define F_loads32_64_rxs f_load_rx, 32, ldrsw, x17, 1, _
#define R_loads32_64_rxs 17
#define HR_loads32_64_rxs 1
#define K_loads32_64_rxs 2
#define OPS_loads32_64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads32_64_rxs 5
#define F_loads32_64_rxu f_load_rx, 32, ldrsw, x17, 2, _
#define R_loads32_64_rxu 17
#define HR_loads32_64_rxu 1
#define K_loads32_64_rxu 2
#define OPS_loads32_64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_loads32_64_rxu 5
#define F_store8_rxl f_store_rx, 8, strb, w17, 0, _
#define R_store8_rxl _
#define HR_store8_rxl 0
#define K_store8_rxl 2
#define OPS_store8_rxl {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_rxl 5
#define F_store8_rxs f_store_rx, 8, strb, w17, 1, _
#define R_store8_rxs _
#define HR_store8_rxs 0
#define K_store8_rxs 2
#define OPS_store8_rxs {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_rxs 5
#define F_store8_rxu f_store_rx, 8, strb, w17, 2, _
#define R_store8_rxu _
#define HR_store8_rxu 0
#define K_store8_rxu 2
#define OPS_store8_rxu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_rxu 5
#define F_store16_rxl f_store_rx, 16, strh, w17, 0, _
#define R_store16_rxl _
#define HR_store16_rxl 0
#define K_store16_rxl 2
#define OPS_store16_rxl {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_rxl 5
#define F_store16_rxs f_store_rx, 16, strh, w17, 1, _
#define R_store16_rxs _
#define HR_store16_rxs 0
#define K_store16_rxs 2
#define OPS_store16_rxs {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_rxs 5
#define F_store16_rxu f_store_rx, 16, strh, w17, 2, _
#define R_store16_rxu _
#define HR_store16_rxu 0
#define K_store16_rxu 2
#define OPS_store16_rxu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_rxu 5
#define F_store32_rxl f_store_rx, 32, str, w17, 0, _
#define R_store32_rxl _
#define HR_store32_rxl 0
#define K_store32_rxl 2
#define OPS_store32_rxl {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_rxl 5
#define F_store32_rxs f_store_rx, 32, str, w17, 1, _
#define R_store32_rxs _
#define HR_store32_rxs 0
#define K_store32_rxs 2
#define OPS_store32_rxs {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_rxs 5
#define F_store32_rxu f_store_rx, 32, str, w17, 2, _
#define R_store32_rxu _
#define HR_store32_rxu 0
#define K_store32_rxu 2
#define OPS_store32_rxu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_rxu 5
#define F_store64_rxl f_store_rx, 64, str, x17, 0, _
#define R_store64_rxl _
#define HR_store64_rxl 0
#define K_store64_rxl 2
#define OPS_store64_rxl {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_rxl 5
#define F_store64_rxs f_store_rx, 64, str, x17, 1, _
#define R_store64_rxs _
#define HR_store64_rxs 0
#define K_store64_rxs 2
#define OPS_store64_rxs {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_rxs 5
#define F_store64_rxu f_store_rx, 64, str, x17, 2, _
#define R_store64_rxu _
#define HR_store64_rxu 0
#define K_store64_rxu 2
#define OPS_store64_rxu {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_rxu 5
#define F_ldp64_fast f_ldp, 128, 8, x17, x25, _
#define R_ldp64_fast _
#define HR_ldp64_fast 0
#define K_ldp64_fast 1
#define OPS_ldp64_fast {1, PAIR_OP_SLOT}
#define NP_ldp64_fast 4
#define F_stp64_fast f_stp, 128, 8, x17, x25, _
#define R_stp64_fast _
#define HR_stp64_fast 0
#define K_stp64_fast 1
#define OPS_stp64_fast {1, PAIR_OP_SLOT}
#define NP_stp64_fast 4
#define F_ldp64_post f_ldp_wb, 128, 8, x17, x25, 0
#define R_ldp64_post _
#define HR_ldp64_post 0
#define K_ldp64_post 1
#define OPS_ldp64_post {1, PAIR_OP_SLOT}
#define NP_ldp64_post 4
#define F_stp64_pre f_stp_wb, 128, 8, x17, x25, 1
#define R_stp64_pre _
#define HR_stp64_pre 0
#define K_stp64_pre 1
#define OPS_stp64_pre {1, PAIR_OP_SLOT}
#define NP_stp64_pre 4
#define F_b f_b, _, _, _, _, _
#define R_b _
#define HR_b 0
#define K_b 0
#define F_bl f_bl, _, _, _, _, _
#define R_bl _
#define HR_bl 0
#define K_bl 0
#define F_br_cached f_br_cached, _, _, _, _, _
#define R_br_cached _
#define HR_br_cached 0
#define K_br_cached 1
#define OPS_br_cached {0, PAIR_OP_SLOT}
#define F_blr_cached f_blr_cached, _, _, _, _, _
#define R_blr_cached _
#define HR_blr_cached 0
#define K_blr_cached 1
#define OPS_blr_cached {0, PAIR_OP_SLOT}
#define F_ret_cached f_br_cached, _, _, _, _, _
#define R_ret_cached _
#define HR_ret_cached 0
#define K_ret_cached 1
#define OPS_ret_cached {0, PAIR_OP_SLOT}
#define F_cbz_x f_cb, x9, cbz, _, _, _
#define R_cbz_x _
#define HR_cbz_x 0
#define K_cbz_x 1
#define OPS_cbz_x {0, PAIR_OP_SLOT}
#define F_cbz_x_bk f_cb_bk, x9, cbnz, _, _, _
#define R_cbz_x_bk _
#define HR_cbz_x_bk 0
#define K_cbz_x_bk 1
#define OPS_cbz_x_bk {0, PAIR_OP_SLOT}
#define F_cbz_w f_cb, w9, cbz, _, _, _
#define R_cbz_w _
#define HR_cbz_w 0
#define K_cbz_w 1
#define OPS_cbz_w {0, PAIR_OP_SLOT}
#define F_cbz_w_bk f_cb_bk, w9, cbnz, _, _, _
#define R_cbz_w_bk _
#define HR_cbz_w_bk 0
#define K_cbz_w_bk 1
#define OPS_cbz_w_bk {0, PAIR_OP_SLOT}
#define F_cbnz_x f_cb, x9, cbnz, _, _, _
#define R_cbnz_x _
#define HR_cbnz_x 0
#define K_cbnz_x 1
#define OPS_cbnz_x {0, PAIR_OP_SLOT}
#define F_cbnz_x_bk f_cb_bk, x9, cbz, _, _, _
#define R_cbnz_x_bk _
#define HR_cbnz_x_bk 0
#define K_cbnz_x_bk 1
#define OPS_cbnz_x_bk {0, PAIR_OP_SLOT}
#define F_cbnz_w f_cb, w9, cbnz, _, _, _
#define R_cbnz_w _
#define HR_cbnz_w 0
#define K_cbnz_w 1
#define OPS_cbnz_w {0, PAIR_OP_SLOT}
#define F_cbnz_w_bk f_cb_bk, w9, cbz, _, _, _
#define R_cbnz_w_bk _
#define HR_cbnz_w_bk 0
#define K_cbnz_w_bk 1
#define OPS_cbnz_w_bk {0, PAIR_OP_SLOT}
#define F_tb_z f_tb, cbz, _, _, _, _
#define R_tb_z _
#define HR_tb_z 0
#define K_tb_z 1
#define OPS_tb_z {0, PAIR_OP_SLOT}
#define F_tb_z_bk f_tb_bk, cbnz, _, _, _, _
#define R_tb_z_bk _
#define HR_tb_z_bk 0
#define K_tb_z_bk 1
#define OPS_tb_z_bk {0, PAIR_OP_SLOT}
#define F_tb_nz f_tb, cbnz, _, _, _, _
#define R_tb_nz _
#define HR_tb_nz 0
#define K_tb_nz 1
#define OPS_tb_nz {0, PAIR_OP_SLOT}
#define F_tb_nz_bk f_tb_bk, cbz, _, _, _, _
#define R_tb_nz_bk _
#define HR_tb_nz_bk 0
#define K_tb_nz_bk 1
#define OPS_tb_nz_bk {0, PAIR_OP_SLOT}
#define F_bcond_eq f_bcond, eq, _, _, _, _
#define R_bcond_eq _
#define HR_bcond_eq 0
#define K_bcond_eq 0
#define F_bcond_nf_eq f_bcond_nf, eq, _, _, _, _
#define R_bcond_nf_eq _
#define HR_bcond_nf_eq 0
#define K_bcond_nf_eq 0
#define F_fused_cmpi64_eq f_fused_cmpi, subs, xzr, x15, x11, eq
#define R_fused_cmpi64_eq _
#define HR_fused_cmpi64_eq 0
#define K_fused_cmpi64_eq 1
#define OPS_fused_cmpi64_eq {0, PAIR_OP_REG}
#define F_fused_cmpi32_eq f_fused_cmpi, subs, wzr, w15, w11, eq
#define R_fused_cmpi32_eq _
#define HR_fused_cmpi32_eq 0
#define K_fused_cmpi32_eq 1
#define OPS_fused_cmpi32_eq {0, PAIR_OP_REG}
#define F_fused_cmpr64_eq f_fused_cmpr, subs, xzr, x15, x13, eq
#define R_fused_cmpr64_eq _
#define HR_fused_cmpr64_eq 0
#define K_fused_cmpr64_eq 2
#define OPS_fused_cmpr64_eq {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_eq f_fused_cmpr, subs, wzr, w15, w13, eq
#define R_fused_cmpr32_eq _
#define HR_fused_cmpr32_eq 0
#define K_fused_cmpr32_eq 2
#define OPS_fused_cmpr32_eq {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_ne f_bcond, ne, _, _, _, _
#define R_bcond_ne _
#define HR_bcond_ne 0
#define K_bcond_ne 0
#define F_bcond_nf_ne f_bcond_nf, ne, _, _, _, _
#define R_bcond_nf_ne _
#define HR_bcond_nf_ne 0
#define K_bcond_nf_ne 0
#define F_fused_cmpi64_ne f_fused_cmpi, subs, xzr, x15, x11, ne
#define R_fused_cmpi64_ne _
#define HR_fused_cmpi64_ne 0
#define K_fused_cmpi64_ne 1
#define OPS_fused_cmpi64_ne {0, PAIR_OP_REG}
#define F_fused_cmpi32_ne f_fused_cmpi, subs, wzr, w15, w11, ne
#define R_fused_cmpi32_ne _
#define HR_fused_cmpi32_ne 0
#define K_fused_cmpi32_ne 1
#define OPS_fused_cmpi32_ne {0, PAIR_OP_REG}
#define F_fused_cmpr64_ne f_fused_cmpr, subs, xzr, x15, x13, ne
#define R_fused_cmpr64_ne _
#define HR_fused_cmpr64_ne 0
#define K_fused_cmpr64_ne 2
#define OPS_fused_cmpr64_ne {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_ne f_fused_cmpr, subs, wzr, w15, w13, ne
#define R_fused_cmpr32_ne _
#define HR_fused_cmpr32_ne 0
#define K_fused_cmpr32_ne 2
#define OPS_fused_cmpr32_ne {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_cs f_bcond, cs, _, _, _, _
#define R_bcond_cs _
#define HR_bcond_cs 0
#define K_bcond_cs 0
#define F_bcond_nf_cs f_bcond_nf, cs, _, _, _, _
#define R_bcond_nf_cs _
#define HR_bcond_nf_cs 0
#define K_bcond_nf_cs 0
#define F_fused_cmpi64_cs f_fused_cmpi, subs, xzr, x15, x11, cs
#define R_fused_cmpi64_cs _
#define HR_fused_cmpi64_cs 0
#define K_fused_cmpi64_cs 1
#define OPS_fused_cmpi64_cs {0, PAIR_OP_REG}
#define F_fused_cmpi32_cs f_fused_cmpi, subs, wzr, w15, w11, cs
#define R_fused_cmpi32_cs _
#define HR_fused_cmpi32_cs 0
#define K_fused_cmpi32_cs 1
#define OPS_fused_cmpi32_cs {0, PAIR_OP_REG}
#define F_fused_cmpr64_cs f_fused_cmpr, subs, xzr, x15, x13, cs
#define R_fused_cmpr64_cs _
#define HR_fused_cmpr64_cs 0
#define K_fused_cmpr64_cs 2
#define OPS_fused_cmpr64_cs {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_cs f_fused_cmpr, subs, wzr, w15, w13, cs
#define R_fused_cmpr32_cs _
#define HR_fused_cmpr32_cs 0
#define K_fused_cmpr32_cs 2
#define OPS_fused_cmpr32_cs {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_cc f_bcond, cc, _, _, _, _
#define R_bcond_cc _
#define HR_bcond_cc 0
#define K_bcond_cc 0
#define F_bcond_nf_cc f_bcond_nf, cc, _, _, _, _
#define R_bcond_nf_cc _
#define HR_bcond_nf_cc 0
#define K_bcond_nf_cc 0
#define F_fused_cmpi64_cc f_fused_cmpi, subs, xzr, x15, x11, cc
#define R_fused_cmpi64_cc _
#define HR_fused_cmpi64_cc 0
#define K_fused_cmpi64_cc 1
#define OPS_fused_cmpi64_cc {0, PAIR_OP_REG}
#define F_fused_cmpi32_cc f_fused_cmpi, subs, wzr, w15, w11, cc
#define R_fused_cmpi32_cc _
#define HR_fused_cmpi32_cc 0
#define K_fused_cmpi32_cc 1
#define OPS_fused_cmpi32_cc {0, PAIR_OP_REG}
#define F_fused_cmpr64_cc f_fused_cmpr, subs, xzr, x15, x13, cc
#define R_fused_cmpr64_cc _
#define HR_fused_cmpr64_cc 0
#define K_fused_cmpr64_cc 2
#define OPS_fused_cmpr64_cc {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_cc f_fused_cmpr, subs, wzr, w15, w13, cc
#define R_fused_cmpr32_cc _
#define HR_fused_cmpr32_cc 0
#define K_fused_cmpr32_cc 2
#define OPS_fused_cmpr32_cc {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_mi f_bcond, mi, _, _, _, _
#define R_bcond_mi _
#define HR_bcond_mi 0
#define K_bcond_mi 0
#define F_bcond_nf_mi f_bcond_nf, mi, _, _, _, _
#define R_bcond_nf_mi _
#define HR_bcond_nf_mi 0
#define K_bcond_nf_mi 0
#define F_fused_cmpi64_mi f_fused_cmpi, subs, xzr, x15, x11, mi
#define R_fused_cmpi64_mi _
#define HR_fused_cmpi64_mi 0
#define K_fused_cmpi64_mi 1
#define OPS_fused_cmpi64_mi {0, PAIR_OP_REG}
#define F_fused_cmpi32_mi f_fused_cmpi, subs, wzr, w15, w11, mi
#define R_fused_cmpi32_mi _
#define HR_fused_cmpi32_mi 0
#define K_fused_cmpi32_mi 1
#define OPS_fused_cmpi32_mi {0, PAIR_OP_REG}
#define F_fused_cmpr64_mi f_fused_cmpr, subs, xzr, x15, x13, mi
#define R_fused_cmpr64_mi _
#define HR_fused_cmpr64_mi 0
#define K_fused_cmpr64_mi 2
#define OPS_fused_cmpr64_mi {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_mi f_fused_cmpr, subs, wzr, w15, w13, mi
#define R_fused_cmpr32_mi _
#define HR_fused_cmpr32_mi 0
#define K_fused_cmpr32_mi 2
#define OPS_fused_cmpr32_mi {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_pl f_bcond, pl, _, _, _, _
#define R_bcond_pl _
#define HR_bcond_pl 0
#define K_bcond_pl 0
#define F_bcond_nf_pl f_bcond_nf, pl, _, _, _, _
#define R_bcond_nf_pl _
#define HR_bcond_nf_pl 0
#define K_bcond_nf_pl 0
#define F_fused_cmpi64_pl f_fused_cmpi, subs, xzr, x15, x11, pl
#define R_fused_cmpi64_pl _
#define HR_fused_cmpi64_pl 0
#define K_fused_cmpi64_pl 1
#define OPS_fused_cmpi64_pl {0, PAIR_OP_REG}
#define F_fused_cmpi32_pl f_fused_cmpi, subs, wzr, w15, w11, pl
#define R_fused_cmpi32_pl _
#define HR_fused_cmpi32_pl 0
#define K_fused_cmpi32_pl 1
#define OPS_fused_cmpi32_pl {0, PAIR_OP_REG}
#define F_fused_cmpr64_pl f_fused_cmpr, subs, xzr, x15, x13, pl
#define R_fused_cmpr64_pl _
#define HR_fused_cmpr64_pl 0
#define K_fused_cmpr64_pl 2
#define OPS_fused_cmpr64_pl {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_pl f_fused_cmpr, subs, wzr, w15, w13, pl
#define R_fused_cmpr32_pl _
#define HR_fused_cmpr32_pl 0
#define K_fused_cmpr32_pl 2
#define OPS_fused_cmpr32_pl {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_vs f_bcond, vs, _, _, _, _
#define R_bcond_vs _
#define HR_bcond_vs 0
#define K_bcond_vs 0
#define F_bcond_nf_vs f_bcond_nf, vs, _, _, _, _
#define R_bcond_nf_vs _
#define HR_bcond_nf_vs 0
#define K_bcond_nf_vs 0
#define F_fused_cmpi64_vs f_fused_cmpi, subs, xzr, x15, x11, vs
#define R_fused_cmpi64_vs _
#define HR_fused_cmpi64_vs 0
#define K_fused_cmpi64_vs 1
#define OPS_fused_cmpi64_vs {0, PAIR_OP_REG}
#define F_fused_cmpi32_vs f_fused_cmpi, subs, wzr, w15, w11, vs
#define R_fused_cmpi32_vs _
#define HR_fused_cmpi32_vs 0
#define K_fused_cmpi32_vs 1
#define OPS_fused_cmpi32_vs {0, PAIR_OP_REG}
#define F_fused_cmpr64_vs f_fused_cmpr, subs, xzr, x15, x13, vs
#define R_fused_cmpr64_vs _
#define HR_fused_cmpr64_vs 0
#define K_fused_cmpr64_vs 2
#define OPS_fused_cmpr64_vs {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_vs f_fused_cmpr, subs, wzr, w15, w13, vs
#define R_fused_cmpr32_vs _
#define HR_fused_cmpr32_vs 0
#define K_fused_cmpr32_vs 2
#define OPS_fused_cmpr32_vs {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_vc f_bcond, vc, _, _, _, _
#define R_bcond_vc _
#define HR_bcond_vc 0
#define K_bcond_vc 0
#define F_bcond_nf_vc f_bcond_nf, vc, _, _, _, _
#define R_bcond_nf_vc _
#define HR_bcond_nf_vc 0
#define K_bcond_nf_vc 0
#define F_fused_cmpi64_vc f_fused_cmpi, subs, xzr, x15, x11, vc
#define R_fused_cmpi64_vc _
#define HR_fused_cmpi64_vc 0
#define K_fused_cmpi64_vc 1
#define OPS_fused_cmpi64_vc {0, PAIR_OP_REG}
#define F_fused_cmpi32_vc f_fused_cmpi, subs, wzr, w15, w11, vc
#define R_fused_cmpi32_vc _
#define HR_fused_cmpi32_vc 0
#define K_fused_cmpi32_vc 1
#define OPS_fused_cmpi32_vc {0, PAIR_OP_REG}
#define F_fused_cmpr64_vc f_fused_cmpr, subs, xzr, x15, x13, vc
#define R_fused_cmpr64_vc _
#define HR_fused_cmpr64_vc 0
#define K_fused_cmpr64_vc 2
#define OPS_fused_cmpr64_vc {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_vc f_fused_cmpr, subs, wzr, w15, w13, vc
#define R_fused_cmpr32_vc _
#define HR_fused_cmpr32_vc 0
#define K_fused_cmpr32_vc 2
#define OPS_fused_cmpr32_vc {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_hi f_bcond, hi, _, _, _, _
#define R_bcond_hi _
#define HR_bcond_hi 0
#define K_bcond_hi 0
#define F_bcond_nf_hi f_bcond_nf, hi, _, _, _, _
#define R_bcond_nf_hi _
#define HR_bcond_nf_hi 0
#define K_bcond_nf_hi 0
#define F_fused_cmpi64_hi f_fused_cmpi, subs, xzr, x15, x11, hi
#define R_fused_cmpi64_hi _
#define HR_fused_cmpi64_hi 0
#define K_fused_cmpi64_hi 1
#define OPS_fused_cmpi64_hi {0, PAIR_OP_REG}
#define F_fused_cmpi32_hi f_fused_cmpi, subs, wzr, w15, w11, hi
#define R_fused_cmpi32_hi _
#define HR_fused_cmpi32_hi 0
#define K_fused_cmpi32_hi 1
#define OPS_fused_cmpi32_hi {0, PAIR_OP_REG}
#define F_fused_cmpr64_hi f_fused_cmpr, subs, xzr, x15, x13, hi
#define R_fused_cmpr64_hi _
#define HR_fused_cmpr64_hi 0
#define K_fused_cmpr64_hi 2
#define OPS_fused_cmpr64_hi {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_hi f_fused_cmpr, subs, wzr, w15, w13, hi
#define R_fused_cmpr32_hi _
#define HR_fused_cmpr32_hi 0
#define K_fused_cmpr32_hi 2
#define OPS_fused_cmpr32_hi {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_ls f_bcond, ls, _, _, _, _
#define R_bcond_ls _
#define HR_bcond_ls 0
#define K_bcond_ls 0
#define F_bcond_nf_ls f_bcond_nf, ls, _, _, _, _
#define R_bcond_nf_ls _
#define HR_bcond_nf_ls 0
#define K_bcond_nf_ls 0
#define F_fused_cmpi64_ls f_fused_cmpi, subs, xzr, x15, x11, ls
#define R_fused_cmpi64_ls _
#define HR_fused_cmpi64_ls 0
#define K_fused_cmpi64_ls 1
#define OPS_fused_cmpi64_ls {0, PAIR_OP_REG}
#define F_fused_cmpi32_ls f_fused_cmpi, subs, wzr, w15, w11, ls
#define R_fused_cmpi32_ls _
#define HR_fused_cmpi32_ls 0
#define K_fused_cmpi32_ls 1
#define OPS_fused_cmpi32_ls {0, PAIR_OP_REG}
#define F_fused_cmpr64_ls f_fused_cmpr, subs, xzr, x15, x13, ls
#define R_fused_cmpr64_ls _
#define HR_fused_cmpr64_ls 0
#define K_fused_cmpr64_ls 2
#define OPS_fused_cmpr64_ls {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_ls f_fused_cmpr, subs, wzr, w15, w13, ls
#define R_fused_cmpr32_ls _
#define HR_fused_cmpr32_ls 0
#define K_fused_cmpr32_ls 2
#define OPS_fused_cmpr32_ls {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_ge f_bcond, ge, _, _, _, _
#define R_bcond_ge _
#define HR_bcond_ge 0
#define K_bcond_ge 0
#define F_bcond_nf_ge f_bcond_nf, ge, _, _, _, _
#define R_bcond_nf_ge _
#define HR_bcond_nf_ge 0
#define K_bcond_nf_ge 0
#define F_fused_cmpi64_ge f_fused_cmpi, subs, xzr, x15, x11, ge
#define R_fused_cmpi64_ge _
#define HR_fused_cmpi64_ge 0
#define K_fused_cmpi64_ge 1
#define OPS_fused_cmpi64_ge {0, PAIR_OP_REG}
#define F_fused_cmpi32_ge f_fused_cmpi, subs, wzr, w15, w11, ge
#define R_fused_cmpi32_ge _
#define HR_fused_cmpi32_ge 0
#define K_fused_cmpi32_ge 1
#define OPS_fused_cmpi32_ge {0, PAIR_OP_REG}
#define F_fused_cmpr64_ge f_fused_cmpr, subs, xzr, x15, x13, ge
#define R_fused_cmpr64_ge _
#define HR_fused_cmpr64_ge 0
#define K_fused_cmpr64_ge 2
#define OPS_fused_cmpr64_ge {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_ge f_fused_cmpr, subs, wzr, w15, w13, ge
#define R_fused_cmpr32_ge _
#define HR_fused_cmpr32_ge 0
#define K_fused_cmpr32_ge 2
#define OPS_fused_cmpr32_ge {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_lt f_bcond, lt, _, _, _, _
#define R_bcond_lt _
#define HR_bcond_lt 0
#define K_bcond_lt 0
#define F_bcond_nf_lt f_bcond_nf, lt, _, _, _, _
#define R_bcond_nf_lt _
#define HR_bcond_nf_lt 0
#define K_bcond_nf_lt 0
#define F_fused_cmpi64_lt f_fused_cmpi, subs, xzr, x15, x11, lt
#define R_fused_cmpi64_lt _
#define HR_fused_cmpi64_lt 0
#define K_fused_cmpi64_lt 1
#define OPS_fused_cmpi64_lt {0, PAIR_OP_REG}
#define F_fused_cmpi32_lt f_fused_cmpi, subs, wzr, w15, w11, lt
#define R_fused_cmpi32_lt _
#define HR_fused_cmpi32_lt 0
#define K_fused_cmpi32_lt 1
#define OPS_fused_cmpi32_lt {0, PAIR_OP_REG}
#define F_fused_cmpr64_lt f_fused_cmpr, subs, xzr, x15, x13, lt
#define R_fused_cmpr64_lt _
#define HR_fused_cmpr64_lt 0
#define K_fused_cmpr64_lt 2
#define OPS_fused_cmpr64_lt {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_lt f_fused_cmpr, subs, wzr, w15, w13, lt
#define R_fused_cmpr32_lt _
#define HR_fused_cmpr32_lt 0
#define K_fused_cmpr32_lt 2
#define OPS_fused_cmpr32_lt {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_gt f_bcond, gt, _, _, _, _
#define R_bcond_gt _
#define HR_bcond_gt 0
#define K_bcond_gt 0
#define F_bcond_nf_gt f_bcond_nf, gt, _, _, _, _
#define R_bcond_nf_gt _
#define HR_bcond_nf_gt 0
#define K_bcond_nf_gt 0
#define F_fused_cmpi64_gt f_fused_cmpi, subs, xzr, x15, x11, gt
#define R_fused_cmpi64_gt _
#define HR_fused_cmpi64_gt 0
#define K_fused_cmpi64_gt 1
#define OPS_fused_cmpi64_gt {0, PAIR_OP_REG}
#define F_fused_cmpi32_gt f_fused_cmpi, subs, wzr, w15, w11, gt
#define R_fused_cmpi32_gt _
#define HR_fused_cmpi32_gt 0
#define K_fused_cmpi32_gt 1
#define OPS_fused_cmpi32_gt {0, PAIR_OP_REG}
#define F_fused_cmpr64_gt f_fused_cmpr, subs, xzr, x15, x13, gt
#define R_fused_cmpr64_gt _
#define HR_fused_cmpr64_gt 0
#define K_fused_cmpr64_gt 2
#define OPS_fused_cmpr64_gt {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_gt f_fused_cmpr, subs, wzr, w15, w13, gt
#define R_fused_cmpr32_gt _
#define HR_fused_cmpr32_gt 0
#define K_fused_cmpr32_gt 2
#define OPS_fused_cmpr32_gt {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_bcond_le f_bcond, le, _, _, _, _
#define R_bcond_le _
#define HR_bcond_le 0
#define K_bcond_le 0
#define F_bcond_nf_le f_bcond_nf, le, _, _, _, _
#define R_bcond_nf_le _
#define HR_bcond_nf_le 0
#define K_bcond_nf_le 0
#define F_fused_cmpi64_le f_fused_cmpi, subs, xzr, x15, x11, le
#define R_fused_cmpi64_le _
#define HR_fused_cmpi64_le 0
#define K_fused_cmpi64_le 1
#define OPS_fused_cmpi64_le {0, PAIR_OP_REG}
#define F_fused_cmpi32_le f_fused_cmpi, subs, wzr, w15, w11, le
#define R_fused_cmpi32_le _
#define HR_fused_cmpi32_le 0
#define K_fused_cmpi32_le 1
#define OPS_fused_cmpi32_le {0, PAIR_OP_REG}
#define F_fused_cmpr64_le f_fused_cmpr, subs, xzr, x15, x13, le
#define R_fused_cmpr64_le _
#define HR_fused_cmpr64_le 0
#define K_fused_cmpr64_le 2
#define OPS_fused_cmpr64_le {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_fused_cmpr32_le f_fused_cmpr, subs, wzr, w15, w13, le
#define R_fused_cmpr32_le _
#define HR_fused_cmpr32_le 0
#define K_fused_cmpr32_le 2
#define OPS_fused_cmpr32_le {0, PAIR_OP_REG}, {0, PAIR_OP_REG8}
#define F_ospec_adc64 f_adc, adc, x, 0, 0, _
#define R_ospec_adc64 12
#define HR_ospec_adc64 1
#define K_ospec_adc64 2
#define OPS_ospec_adc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adc64 3
#define F_ospec_adc64_nf f_adc, adc, x, 0, 1, _
#define R_ospec_adc64_nf 12
#define HR_ospec_adc64_nf 1
#define K_ospec_adc64_nf 2
#define OPS_ospec_adc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adc64_nf 3
#define F_ospec_adc32 f_adc, adc, w, 0, 0, _
#define R_ospec_adc32 12
#define HR_ospec_adc32 1
#define K_ospec_adc32 2
#define OPS_ospec_adc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adc32 3
#define F_ospec_adc32_nf f_adc, adc, w, 0, 1, _
#define R_ospec_adc32_nf 12
#define HR_ospec_adc32_nf 1
#define K_ospec_adc32_nf 2
#define OPS_ospec_adc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adc32_nf 3
#define F_ospec_adcs64 f_adc, adcs, x, 1, 0, _
#define R_ospec_adcs64 12
#define HR_ospec_adcs64 1
#define K_ospec_adcs64 2
#define OPS_ospec_adcs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adcs64 3
#define F_ospec_adcs64_nf f_adc, adcs, x, 1, 1, _
#define R_ospec_adcs64_nf 12
#define HR_ospec_adcs64_nf 1
#define K_ospec_adcs64_nf 2
#define OPS_ospec_adcs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adcs64_nf 3
#define F_ospec_adcs32 f_adc, adcs, w, 1, 0, _
#define R_ospec_adcs32 12
#define HR_ospec_adcs32 1
#define K_ospec_adcs32 2
#define OPS_ospec_adcs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adcs32 3
#define F_ospec_adcs32_nf f_adc, adcs, w, 1, 1, _
#define R_ospec_adcs32_nf 12
#define HR_ospec_adcs32_nf 1
#define K_ospec_adcs32_nf 2
#define OPS_ospec_adcs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_adcs32_nf 3
#define F_ospec_sbc64 f_adc, sbc, x, 0, 0, _
#define R_ospec_sbc64 12
#define HR_ospec_sbc64 1
#define K_ospec_sbc64 2
#define OPS_ospec_sbc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbc64 3
#define F_ospec_sbc64_nf f_adc, sbc, x, 0, 1, _
#define R_ospec_sbc64_nf 12
#define HR_ospec_sbc64_nf 1
#define K_ospec_sbc64_nf 2
#define OPS_ospec_sbc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbc64_nf 3
#define F_ospec_sbc32 f_adc, sbc, w, 0, 0, _
#define R_ospec_sbc32 12
#define HR_ospec_sbc32 1
#define K_ospec_sbc32 2
#define OPS_ospec_sbc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbc32 3
#define F_ospec_sbc32_nf f_adc, sbc, w, 0, 1, _
#define R_ospec_sbc32_nf 12
#define HR_ospec_sbc32_nf 1
#define K_ospec_sbc32_nf 2
#define OPS_ospec_sbc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbc32_nf 3
#define F_ospec_sbcs64 f_adc, sbcs, x, 1, 0, _
#define R_ospec_sbcs64 12
#define HR_ospec_sbcs64 1
#define K_ospec_sbcs64 2
#define OPS_ospec_sbcs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbcs64 3
#define F_ospec_sbcs64_nf f_adc, sbcs, x, 1, 1, _
#define R_ospec_sbcs64_nf 12
#define HR_ospec_sbcs64_nf 1
#define K_ospec_sbcs64_nf 2
#define OPS_ospec_sbcs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbcs64_nf 3
#define F_ospec_sbcs32 f_adc, sbcs, w, 1, 0, _
#define R_ospec_sbcs32 12
#define HR_ospec_sbcs32 1
#define K_ospec_sbcs32 2
#define OPS_ospec_sbcs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbcs32 3
#define F_ospec_sbcs32_nf f_adc, sbcs, w, 1, 1, _
#define R_ospec_sbcs32_nf 12
#define HR_ospec_sbcs32_nf 1
#define K_ospec_sbcs32_nf 2
#define OPS_ospec_sbcs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sbcs32_nf 3
#define F_ospec_mul64 f_alu_reg, mul, x, 0, _, _
#define R_ospec_mul64 12
#define HR_ospec_mul64 1
#define K_ospec_mul64 2
#define OPS_ospec_mul64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_mul64 3
#define F_ospec_mul32 f_alu_reg, mul, w, 0, _, _
#define R_ospec_mul32 12
#define HR_ospec_mul32 1
#define K_ospec_mul32 2
#define OPS_ospec_mul32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_mul32 3
#define F_ospec_umulh f_alu_reg, umulh, x, 0, _, _
#define R_ospec_umulh 12
#define HR_ospec_umulh 1
#define K_ospec_umulh 2
#define OPS_ospec_umulh {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_umulh 3
#define F_ospec_smulh f_alu_reg, smulh, x, 0, _, _
#define R_ospec_smulh 12
#define HR_ospec_smulh 1
#define K_ospec_smulh 2
#define OPS_ospec_smulh {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_smulh 3
#define F_ospec_madd64 f_madd, madd, x, _, _, _
#define R_ospec_madd64 12
#define HR_ospec_madd64 1
#define K_ospec_madd64 2
#define OPS_ospec_madd64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_madd64 4
#define F_ospec_madd32 f_madd, madd, w, _, _, _
#define R_ospec_madd32 12
#define HR_ospec_madd32 1
#define K_ospec_madd32 2
#define OPS_ospec_madd32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_madd32 4
#define F_ospec_msub64 f_madd, msub, x, _, _, _
#define R_ospec_msub64 12
#define HR_ospec_msub64 1
#define K_ospec_msub64 2
#define OPS_ospec_msub64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_msub64 4
#define F_ospec_msub32 f_madd, msub, w, _, _, _
#define R_ospec_msub32 12
#define HR_ospec_msub32 1
#define K_ospec_msub32 2
#define OPS_ospec_msub32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_msub32 4
#define F_ospec_umull f_mull, umull, _, _, _, _
#define R_ospec_umull 12
#define HR_ospec_umull 1
#define K_ospec_umull 2
#define OPS_ospec_umull {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_umull 3
#define F_ospec_smull f_mull, smull, _, _, _, _
#define R_ospec_smull 12
#define HR_ospec_smull 1
#define K_ospec_smull 2
#define OPS_ospec_smull {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_smull 3
#define F_ospec_ror64 f_alu_imm, rorv, x, 0, _, _
#define R_ospec_ror64 12
#define HR_ospec_ror64 1
#define K_ospec_ror64 1
#define OPS_ospec_ror64 {1, PAIR_OP_SLOT}
#define NP_ospec_ror64 3
#define F_ospec_ror32 f_alu_imm, rorv, w, 0, _, _
#define R_ospec_ror32 12
#define HR_ospec_ror32 1
#define K_ospec_ror32 1
#define OPS_ospec_ror32 {1, PAIR_OP_SLOT}
#define NP_ospec_ror32 3
#define F_ospec_mvn64 f_mvn, x, _, _, _, _
#define R_ospec_mvn64 12
#define HR_ospec_mvn64 1
#define K_ospec_mvn64 1
#define OPS_ospec_mvn64 {1, PAIR_OP_SLOT}
#define NP_ospec_mvn64 2
#define F_ospec_mvn32 f_mvn, w, _, _, _, _
#define R_ospec_mvn32 12
#define HR_ospec_mvn32 1
#define K_ospec_mvn32 1
#define OPS_ospec_mvn32 {1, PAIR_OP_SLOT}
#define NP_ospec_mvn32 2
#define F_ospec_bicr64 f_alu_reg, bic, x, 0, _, _
#define R_ospec_bicr64 12
#define HR_ospec_bicr64 1
#define K_ospec_bicr64 2
#define OPS_ospec_bicr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bicr64 3
#define F_ospec_bicr32 f_alu_reg, bic, w, 0, _, _
#define R_ospec_bicr32 12
#define HR_ospec_bicr32 1
#define K_ospec_bicr32 2
#define OPS_ospec_bicr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bicr32 3
#define F_ospec_ornr64 f_alu_reg, orn, x, 0, _, _
#define R_ospec_ornr64 12
#define HR_ospec_ornr64 1
#define K_ospec_ornr64 2
#define OPS_ospec_ornr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_ornr64 3
#define F_ospec_ornr32 f_alu_reg, orn, w, 0, _, _
#define R_ospec_ornr32 12
#define HR_ospec_ornr32 1
#define K_ospec_ornr32 2
#define OPS_ospec_ornr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_ornr32 3
#define F_ospec_eonr64 f_alu_reg, eon, x, 0, _, _
#define R_ospec_eonr64 12
#define HR_ospec_eonr64 1
#define K_ospec_eonr64 2
#define OPS_ospec_eonr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eonr64 3
#define F_ospec_eonr32 f_alu_reg, eon, w, 0, _, _
#define R_ospec_eonr32 12
#define HR_ospec_eonr32 1
#define K_ospec_eonr32 2
#define OPS_ospec_eonr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eonr32 3
#define F_ospec_and_lsl64 f_alu_reg_sh, and, x, lslv, _, _
#define R_ospec_and_lsl64 12
#define HR_ospec_and_lsl64 1
#define K_ospec_and_lsl64 2
#define OPS_ospec_and_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_lsl64 4
#define F_ospec_and_lsl32 f_alu_reg_sh, and, w, lslv, _, _
#define R_ospec_and_lsl32 12
#define HR_ospec_and_lsl32 1
#define K_ospec_and_lsl32 2
#define OPS_ospec_and_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_lsl32 4
#define F_ospec_and_lsr64 f_alu_reg_sh, and, x, lsrv, _, _
#define R_ospec_and_lsr64 12
#define HR_ospec_and_lsr64 1
#define K_ospec_and_lsr64 2
#define OPS_ospec_and_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_lsr64 4
#define F_ospec_and_lsr32 f_alu_reg_sh, and, w, lsrv, _, _
#define R_ospec_and_lsr32 12
#define HR_ospec_and_lsr32 1
#define K_ospec_and_lsr32 2
#define OPS_ospec_and_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_lsr32 4
#define F_ospec_and_asr64 f_alu_reg_sh, and, x, asrv, _, _
#define R_ospec_and_asr64 12
#define HR_ospec_and_asr64 1
#define K_ospec_and_asr64 2
#define OPS_ospec_and_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_asr64 4
#define F_ospec_and_asr32 f_alu_reg_sh, and, w, asrv, _, _
#define R_ospec_and_asr32 12
#define HR_ospec_and_asr32 1
#define K_ospec_and_asr32 2
#define OPS_ospec_and_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_asr32 4
#define F_ospec_and_ror64 f_alu_reg_sh, and, x, rorv, _, _
#define R_ospec_and_ror64 12
#define HR_ospec_and_ror64 1
#define K_ospec_and_ror64 2
#define OPS_ospec_and_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_ror64 4
#define F_ospec_and_ror32 f_alu_reg_sh, and, w, rorv, _, _
#define R_ospec_and_ror32 12
#define HR_ospec_and_ror32 1
#define K_ospec_and_ror32 2
#define OPS_ospec_and_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_and_ror32 4
#define F_ospec_orr_lsl64 f_alu_reg_sh, orr, x, lslv, _, _
#define R_ospec_orr_lsl64 12
#define HR_ospec_orr_lsl64 1
#define K_ospec_orr_lsl64 2
#define OPS_ospec_orr_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_lsl64 4
#define F_ospec_orr_lsl32 f_alu_reg_sh, orr, w, lslv, _, _
#define R_ospec_orr_lsl32 12
#define HR_ospec_orr_lsl32 1
#define K_ospec_orr_lsl32 2
#define OPS_ospec_orr_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_lsl32 4
#define F_ospec_orr_lsr64 f_alu_reg_sh, orr, x, lsrv, _, _
#define R_ospec_orr_lsr64 12
#define HR_ospec_orr_lsr64 1
#define K_ospec_orr_lsr64 2
#define OPS_ospec_orr_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_lsr64 4
#define F_ospec_orr_lsr32 f_alu_reg_sh, orr, w, lsrv, _, _
#define R_ospec_orr_lsr32 12
#define HR_ospec_orr_lsr32 1
#define K_ospec_orr_lsr32 2
#define OPS_ospec_orr_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_lsr32 4
#define F_ospec_orr_asr64 f_alu_reg_sh, orr, x, asrv, _, _
#define R_ospec_orr_asr64 12
#define HR_ospec_orr_asr64 1
#define K_ospec_orr_asr64 2
#define OPS_ospec_orr_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_asr64 4
#define F_ospec_orr_asr32 f_alu_reg_sh, orr, w, asrv, _, _
#define R_ospec_orr_asr32 12
#define HR_ospec_orr_asr32 1
#define K_ospec_orr_asr32 2
#define OPS_ospec_orr_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_asr32 4
#define F_ospec_orr_ror64 f_alu_reg_sh, orr, x, rorv, _, _
#define R_ospec_orr_ror64 12
#define HR_ospec_orr_ror64 1
#define K_ospec_orr_ror64 2
#define OPS_ospec_orr_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_ror64 4
#define F_ospec_orr_ror32 f_alu_reg_sh, orr, w, rorv, _, _
#define R_ospec_orr_ror32 12
#define HR_ospec_orr_ror32 1
#define K_ospec_orr_ror32 2
#define OPS_ospec_orr_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orr_ror32 4
#define F_ospec_eor_lsl64 f_alu_reg_sh, eor, x, lslv, _, _
#define R_ospec_eor_lsl64 12
#define HR_ospec_eor_lsl64 1
#define K_ospec_eor_lsl64 2
#define OPS_ospec_eor_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_lsl64 4
#define F_ospec_eor_lsl32 f_alu_reg_sh, eor, w, lslv, _, _
#define R_ospec_eor_lsl32 12
#define HR_ospec_eor_lsl32 1
#define K_ospec_eor_lsl32 2
#define OPS_ospec_eor_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_lsl32 4
#define F_ospec_eor_lsr64 f_alu_reg_sh, eor, x, lsrv, _, _
#define R_ospec_eor_lsr64 12
#define HR_ospec_eor_lsr64 1
#define K_ospec_eor_lsr64 2
#define OPS_ospec_eor_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_lsr64 4
#define F_ospec_eor_lsr32 f_alu_reg_sh, eor, w, lsrv, _, _
#define R_ospec_eor_lsr32 12
#define HR_ospec_eor_lsr32 1
#define K_ospec_eor_lsr32 2
#define OPS_ospec_eor_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_lsr32 4
#define F_ospec_eor_asr64 f_alu_reg_sh, eor, x, asrv, _, _
#define R_ospec_eor_asr64 12
#define HR_ospec_eor_asr64 1
#define K_ospec_eor_asr64 2
#define OPS_ospec_eor_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_asr64 4
#define F_ospec_eor_asr32 f_alu_reg_sh, eor, w, asrv, _, _
#define R_ospec_eor_asr32 12
#define HR_ospec_eor_asr32 1
#define K_ospec_eor_asr32 2
#define OPS_ospec_eor_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_asr32 4
#define F_ospec_eor_ror64 f_alu_reg_sh, eor, x, rorv, _, _
#define R_ospec_eor_ror64 12
#define HR_ospec_eor_ror64 1
#define K_ospec_eor_ror64 2
#define OPS_ospec_eor_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_ror64 4
#define F_ospec_eor_ror32 f_alu_reg_sh, eor, w, rorv, _, _
#define R_ospec_eor_ror32 12
#define HR_ospec_eor_ror32 1
#define K_ospec_eor_ror32 2
#define OPS_ospec_eor_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eor_ror32 4
#define F_ospec_bic_lsl64 f_alu_reg_sh, bic, x, lslv, _, _
#define R_ospec_bic_lsl64 12
#define HR_ospec_bic_lsl64 1
#define K_ospec_bic_lsl64 2
#define OPS_ospec_bic_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_lsl64 4
#define F_ospec_bic_lsl32 f_alu_reg_sh, bic, w, lslv, _, _
#define R_ospec_bic_lsl32 12
#define HR_ospec_bic_lsl32 1
#define K_ospec_bic_lsl32 2
#define OPS_ospec_bic_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_lsl32 4
#define F_ospec_bic_lsr64 f_alu_reg_sh, bic, x, lsrv, _, _
#define R_ospec_bic_lsr64 12
#define HR_ospec_bic_lsr64 1
#define K_ospec_bic_lsr64 2
#define OPS_ospec_bic_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_lsr64 4
#define F_ospec_bic_lsr32 f_alu_reg_sh, bic, w, lsrv, _, _
#define R_ospec_bic_lsr32 12
#define HR_ospec_bic_lsr32 1
#define K_ospec_bic_lsr32 2
#define OPS_ospec_bic_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_lsr32 4
#define F_ospec_bic_asr64 f_alu_reg_sh, bic, x, asrv, _, _
#define R_ospec_bic_asr64 12
#define HR_ospec_bic_asr64 1
#define K_ospec_bic_asr64 2
#define OPS_ospec_bic_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_asr64 4
#define F_ospec_bic_asr32 f_alu_reg_sh, bic, w, asrv, _, _
#define R_ospec_bic_asr32 12
#define HR_ospec_bic_asr32 1
#define K_ospec_bic_asr32 2
#define OPS_ospec_bic_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_asr32 4
#define F_ospec_bic_ror64 f_alu_reg_sh, bic, x, rorv, _, _
#define R_ospec_bic_ror64 12
#define HR_ospec_bic_ror64 1
#define K_ospec_bic_ror64 2
#define OPS_ospec_bic_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_ror64 4
#define F_ospec_bic_ror32 f_alu_reg_sh, bic, w, rorv, _, _
#define R_ospec_bic_ror32 12
#define HR_ospec_bic_ror32 1
#define K_ospec_bic_ror32 2
#define OPS_ospec_bic_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_bic_ror32 4
#define F_ospec_orn_lsl64 f_alu_reg_sh, orn, x, lslv, _, _
#define R_ospec_orn_lsl64 12
#define HR_ospec_orn_lsl64 1
#define K_ospec_orn_lsl64 2
#define OPS_ospec_orn_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_lsl64 4
#define F_ospec_orn_lsl32 f_alu_reg_sh, orn, w, lslv, _, _
#define R_ospec_orn_lsl32 12
#define HR_ospec_orn_lsl32 1
#define K_ospec_orn_lsl32 2
#define OPS_ospec_orn_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_lsl32 4
#define F_ospec_orn_lsr64 f_alu_reg_sh, orn, x, lsrv, _, _
#define R_ospec_orn_lsr64 12
#define HR_ospec_orn_lsr64 1
#define K_ospec_orn_lsr64 2
#define OPS_ospec_orn_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_lsr64 4
#define F_ospec_orn_lsr32 f_alu_reg_sh, orn, w, lsrv, _, _
#define R_ospec_orn_lsr32 12
#define HR_ospec_orn_lsr32 1
#define K_ospec_orn_lsr32 2
#define OPS_ospec_orn_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_lsr32 4
#define F_ospec_orn_asr64 f_alu_reg_sh, orn, x, asrv, _, _
#define R_ospec_orn_asr64 12
#define HR_ospec_orn_asr64 1
#define K_ospec_orn_asr64 2
#define OPS_ospec_orn_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_asr64 4
#define F_ospec_orn_asr32 f_alu_reg_sh, orn, w, asrv, _, _
#define R_ospec_orn_asr32 12
#define HR_ospec_orn_asr32 1
#define K_ospec_orn_asr32 2
#define OPS_ospec_orn_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_asr32 4
#define F_ospec_orn_ror64 f_alu_reg_sh, orn, x, rorv, _, _
#define R_ospec_orn_ror64 12
#define HR_ospec_orn_ror64 1
#define K_ospec_orn_ror64 2
#define OPS_ospec_orn_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_ror64 4
#define F_ospec_orn_ror32 f_alu_reg_sh, orn, w, rorv, _, _
#define R_ospec_orn_ror32 12
#define HR_ospec_orn_ror32 1
#define K_ospec_orn_ror32 2
#define OPS_ospec_orn_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_orn_ror32 4
#define F_ospec_eon_lsl64 f_alu_reg_sh, eon, x, lslv, _, _
#define R_ospec_eon_lsl64 12
#define HR_ospec_eon_lsl64 1
#define K_ospec_eon_lsl64 2
#define OPS_ospec_eon_lsl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_lsl64 4
#define F_ospec_eon_lsl32 f_alu_reg_sh, eon, w, lslv, _, _
#define R_ospec_eon_lsl32 12
#define HR_ospec_eon_lsl32 1
#define K_ospec_eon_lsl32 2
#define OPS_ospec_eon_lsl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_lsl32 4
#define F_ospec_eon_lsr64 f_alu_reg_sh, eon, x, lsrv, _, _
#define R_ospec_eon_lsr64 12
#define HR_ospec_eon_lsr64 1
#define K_ospec_eon_lsr64 2
#define OPS_ospec_eon_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_lsr64 4
#define F_ospec_eon_lsr32 f_alu_reg_sh, eon, w, lsrv, _, _
#define R_ospec_eon_lsr32 12
#define HR_ospec_eon_lsr32 1
#define K_ospec_eon_lsr32 2
#define OPS_ospec_eon_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_lsr32 4
#define F_ospec_eon_asr64 f_alu_reg_sh, eon, x, asrv, _, _
#define R_ospec_eon_asr64 12
#define HR_ospec_eon_asr64 1
#define K_ospec_eon_asr64 2
#define OPS_ospec_eon_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_asr64 4
#define F_ospec_eon_asr32 f_alu_reg_sh, eon, w, asrv, _, _
#define R_ospec_eon_asr32 12
#define HR_ospec_eon_asr32 1
#define K_ospec_eon_asr32 2
#define OPS_ospec_eon_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_asr32 4
#define F_ospec_eon_ror64 f_alu_reg_sh, eon, x, rorv, _, _
#define R_ospec_eon_ror64 12
#define HR_ospec_eon_ror64 1
#define K_ospec_eon_ror64 2
#define OPS_ospec_eon_ror64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_ror64 4
#define F_ospec_eon_ror32 f_alu_reg_sh, eon, w, rorv, _, _
#define R_ospec_eon_ror32 12
#define HR_ospec_eon_ror32 1
#define K_ospec_eon_ror32 2
#define OPS_ospec_eon_ror32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_eon_ror32 4
#define F_ospec_addr_lsr64 f_alu_reg_sh, add, x, lsrv, _, _
#define R_ospec_addr_lsr64 12
#define HR_ospec_addr_lsr64 1
#define K_ospec_addr_lsr64 2
#define OPS_ospec_addr_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_lsr64 4
#define F_ospec_addr_lsr32 f_alu_reg_sh, add, w, lsrv, _, _
#define R_ospec_addr_lsr32 12
#define HR_ospec_addr_lsr32 1
#define K_ospec_addr_lsr32 2
#define OPS_ospec_addr_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_lsr32 4
#define F_ospec_addr_asr64 f_alu_reg_sh, add, x, asrv, _, _
#define R_ospec_addr_asr64 12
#define HR_ospec_addr_asr64 1
#define K_ospec_addr_asr64 2
#define OPS_ospec_addr_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_asr64 4
#define F_ospec_addr_asr32 f_alu_reg_sh, add, w, asrv, _, _
#define R_ospec_addr_asr32 12
#define HR_ospec_addr_asr32 1
#define K_ospec_addr_asr32 2
#define OPS_ospec_addr_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_addr_asr32 4
#define F_ospec_add_uxtw64 f_alu_ext, add, x, uxtw, _, _
#define R_ospec_add_uxtw64 12
#define HR_ospec_add_uxtw64 1
#define K_ospec_add_uxtw64 2
#define OPS_ospec_add_uxtw64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_uxtw64 4
#define F_ospec_add_sxtw64 f_alu_ext, add, x, sxtw, _, _
#define R_ospec_add_sxtw64 12
#define HR_ospec_add_sxtw64 1
#define K_ospec_add_sxtw64 2
#define OPS_ospec_add_sxtw64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_sxtw64 4
#define F_ospec_add_uxtb64 f_alu_ext, add, x, uxtb, _, _
#define R_ospec_add_uxtb64 12
#define HR_ospec_add_uxtb64 1
#define K_ospec_add_uxtb64 2
#define OPS_ospec_add_uxtb64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_uxtb64 4
#define F_ospec_add_uxth64 f_alu_ext, add, x, uxth, _, _
#define R_ospec_add_uxth64 12
#define HR_ospec_add_uxth64 1
#define K_ospec_add_uxth64 2
#define OPS_ospec_add_uxth64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_uxth64 4
#define F_ospec_add_sxtb64 f_alu_ext, add, x, sxtb, _, _
#define R_ospec_add_sxtb64 12
#define HR_ospec_add_sxtb64 1
#define K_ospec_add_sxtb64 2
#define OPS_ospec_add_sxtb64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_sxtb64 4
#define F_ospec_add_sxth64 f_alu_ext, add, x, sxth, _, _
#define R_ospec_add_sxth64 12
#define HR_ospec_add_sxth64 1
#define K_ospec_add_sxth64 2
#define OPS_ospec_add_sxth64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_sxth64 4
#define F_ospec_add_uxtb32 f_alu_ext, add, w, uxtb, _, _
#define R_ospec_add_uxtb32 12
#define HR_ospec_add_uxtb32 1
#define K_ospec_add_uxtb32 2
#define OPS_ospec_add_uxtb32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_uxtb32 4
#define F_ospec_add_uxth32 f_alu_ext, add, w, uxth, _, _
#define R_ospec_add_uxth32 12
#define HR_ospec_add_uxth32 1
#define K_ospec_add_uxth32 2
#define OPS_ospec_add_uxth32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_uxth32 4
#define F_ospec_add_sxtb32 f_alu_ext, add, w, sxtb, _, _
#define R_ospec_add_sxtb32 12
#define HR_ospec_add_sxtb32 1
#define K_ospec_add_sxtb32 2
#define OPS_ospec_add_sxtb32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_sxtb32 4
#define F_ospec_add_sxth32 f_alu_ext, add, w, sxth, _, _
#define R_ospec_add_sxth32 12
#define HR_ospec_add_sxth32 1
#define K_ospec_add_sxth32 2
#define OPS_ospec_add_sxth32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_add_sxth32 4
#define F_ospec_subr_lsr64 f_alu_reg_sh, sub, x, lsrv, _, _
#define R_ospec_subr_lsr64 12
#define HR_ospec_subr_lsr64 1
#define K_ospec_subr_lsr64 2
#define OPS_ospec_subr_lsr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_lsr64 4
#define F_ospec_subr_lsr32 f_alu_reg_sh, sub, w, lsrv, _, _
#define R_ospec_subr_lsr32 12
#define HR_ospec_subr_lsr32 1
#define K_ospec_subr_lsr32 2
#define OPS_ospec_subr_lsr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_lsr32 4
#define F_ospec_subr_asr64 f_alu_reg_sh, sub, x, asrv, _, _
#define R_ospec_subr_asr64 12
#define HR_ospec_subr_asr64 1
#define K_ospec_subr_asr64 2
#define OPS_ospec_subr_asr64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_asr64 4
#define F_ospec_subr_asr32 f_alu_reg_sh, sub, w, asrv, _, _
#define R_ospec_subr_asr32 12
#define HR_ospec_subr_asr32 1
#define K_ospec_subr_asr32 2
#define OPS_ospec_subr_asr32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_subr_asr32 4
#define F_ospec_sub_uxtw64 f_alu_ext, sub, x, uxtw, _, _
#define R_ospec_sub_uxtw64 12
#define HR_ospec_sub_uxtw64 1
#define K_ospec_sub_uxtw64 2
#define OPS_ospec_sub_uxtw64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_uxtw64 4
#define F_ospec_sub_sxtw64 f_alu_ext, sub, x, sxtw, _, _
#define R_ospec_sub_sxtw64 12
#define HR_ospec_sub_sxtw64 1
#define K_ospec_sub_sxtw64 2
#define OPS_ospec_sub_sxtw64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_sxtw64 4
#define F_ospec_sub_uxtb64 f_alu_ext, sub, x, uxtb, _, _
#define R_ospec_sub_uxtb64 12
#define HR_ospec_sub_uxtb64 1
#define K_ospec_sub_uxtb64 2
#define OPS_ospec_sub_uxtb64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_uxtb64 4
#define F_ospec_sub_uxth64 f_alu_ext, sub, x, uxth, _, _
#define R_ospec_sub_uxth64 12
#define HR_ospec_sub_uxth64 1
#define K_ospec_sub_uxth64 2
#define OPS_ospec_sub_uxth64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_uxth64 4
#define F_ospec_sub_sxtb64 f_alu_ext, sub, x, sxtb, _, _
#define R_ospec_sub_sxtb64 12
#define HR_ospec_sub_sxtb64 1
#define K_ospec_sub_sxtb64 2
#define OPS_ospec_sub_sxtb64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_sxtb64 4
#define F_ospec_sub_sxth64 f_alu_ext, sub, x, sxth, _, _
#define R_ospec_sub_sxth64 12
#define HR_ospec_sub_sxth64 1
#define K_ospec_sub_sxth64 2
#define OPS_ospec_sub_sxth64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_sxth64 4
#define F_ospec_sub_uxtb32 f_alu_ext, sub, w, uxtb, _, _
#define R_ospec_sub_uxtb32 12
#define HR_ospec_sub_uxtb32 1
#define K_ospec_sub_uxtb32 2
#define OPS_ospec_sub_uxtb32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_uxtb32 4
#define F_ospec_sub_uxth32 f_alu_ext, sub, w, uxth, _, _
#define R_ospec_sub_uxth32 12
#define HR_ospec_sub_uxth32 1
#define K_ospec_sub_uxth32 2
#define OPS_ospec_sub_uxth32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_uxth32 4
#define F_ospec_sub_sxtb32 f_alu_ext, sub, w, sxtb, _, _
#define R_ospec_sub_sxtb32 12
#define HR_ospec_sub_sxtb32 1
#define K_ospec_sub_sxtb32 2
#define OPS_ospec_sub_sxtb32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_sxtb32 4
#define F_ospec_sub_sxth32 f_alu_ext, sub, w, sxth, _, _
#define R_ospec_sub_sxth32 12
#define HR_ospec_sub_sxth32 1
#define K_ospec_sub_sxth32 2
#define OPS_ospec_sub_sxth32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sub_sxth32 4
#define F_ospec_adcz64 f_adc_z, adc, x, 0, 0, _
#define R_ospec_adcz64 12
#define HR_ospec_adcz64 1
#define K_ospec_adcz64 1
#define OPS_ospec_adcz64 {1, PAIR_OP_SLOT}
#define NP_ospec_adcz64 2
#define F_ospec_adcz64_nf f_adc_z, adc, x, 0, 1, _
#define R_ospec_adcz64_nf 12
#define HR_ospec_adcz64_nf 1
#define K_ospec_adcz64_nf 1
#define OPS_ospec_adcz64_nf {1, PAIR_OP_SLOT}
#define NP_ospec_adcz64_nf 2
#define F_ospec_adcz32 f_adc_z, adc, w, 0, 0, _
#define R_ospec_adcz32 12
#define HR_ospec_adcz32 1
#define K_ospec_adcz32 1
#define OPS_ospec_adcz32 {1, PAIR_OP_SLOT}
#define NP_ospec_adcz32 2
#define F_ospec_adcz32_nf f_adc_z, adc, w, 0, 1, _
#define R_ospec_adcz32_nf 12
#define HR_ospec_adcz32_nf 1
#define K_ospec_adcz32_nf 1
#define OPS_ospec_adcz32_nf {1, PAIR_OP_SLOT}
#define NP_ospec_adcz32_nf 2
#define F_ospec_adcsz64 f_adc_z, adcs, x, 1, 0, _
#define R_ospec_adcsz64 12
#define HR_ospec_adcsz64 1
#define K_ospec_adcsz64 1
#define OPS_ospec_adcsz64 {1, PAIR_OP_SLOT}
#define NP_ospec_adcsz64 2
#define F_ospec_adcsz64_nf f_adc_z, adcs, x, 1, 1, _
#define R_ospec_adcsz64_nf 12
#define HR_ospec_adcsz64_nf 1
#define K_ospec_adcsz64_nf 1
#define OPS_ospec_adcsz64_nf {1, PAIR_OP_SLOT}
#define NP_ospec_adcsz64_nf 2
#define F_ospec_adcsz32 f_adc_z, adcs, w, 1, 0, _
#define R_ospec_adcsz32 12
#define HR_ospec_adcsz32 1
#define K_ospec_adcsz32 1
#define OPS_ospec_adcsz32 {1, PAIR_OP_SLOT}
#define NP_ospec_adcsz32 2
#define F_ospec_adcsz32_nf f_adc_z, adcs, w, 1, 1, _
#define R_ospec_adcsz32_nf 12
#define HR_ospec_adcsz32_nf 1
#define K_ospec_adcsz32_nf 1
#define OPS_ospec_adcsz32_nf {1, PAIR_OP_SLOT}
#define NP_ospec_adcsz32_nf 2
#define F_ospec_sbcz64 f_adc_z, sbc, x, 0, 0, _
#define R_ospec_sbcz64 12
#define HR_ospec_sbcz64 1
#define K_ospec_sbcz64 1
#define OPS_ospec_sbcz64 {1, PAIR_OP_SLOT}
#define NP_ospec_sbcz64 2
#define F_ospec_sbcz64_nf f_adc_z, sbc, x, 0, 1, _
#define R_ospec_sbcz64_nf 12
#define HR_ospec_sbcz64_nf 1
#define K_ospec_sbcz64_nf 1
#define OPS_ospec_sbcz64_nf {1, PAIR_OP_SLOT}
#define NP_ospec_sbcz64_nf 2
#define F_ospec_sbcz32 f_adc_z, sbc, w, 0, 0, _
#define R_ospec_sbcz32 12
#define HR_ospec_sbcz32 1
#define K_ospec_sbcz32 1
#define OPS_ospec_sbcz32 {1, PAIR_OP_SLOT}
#define NP_ospec_sbcz32 2
#define F_ospec_sbcz32_nf f_adc_z, sbc, w, 0, 1, _
#define R_ospec_sbcz32_nf 12
#define HR_ospec_sbcz32_nf 1
#define K_ospec_sbcz32_nf 1
#define OPS_ospec_sbcz32_nf {1, PAIR_OP_SLOT}
#define NP_ospec_sbcz32_nf 2
#define F_ospec_sbcsz64 f_adc_z, sbcs, x, 1, 0, _
#define R_ospec_sbcsz64 12
#define HR_ospec_sbcsz64 1
#define K_ospec_sbcsz64 1
#define OPS_ospec_sbcsz64 {1, PAIR_OP_SLOT}
#define NP_ospec_sbcsz64 2
#define F_ospec_sbcsz64_nf f_adc_z, sbcs, x, 1, 1, _
#define R_ospec_sbcsz64_nf 12
#define HR_ospec_sbcsz64_nf 1
#define K_ospec_sbcsz64_nf 1
#define OPS_ospec_sbcsz64_nf {1, PAIR_OP_SLOT}
#define NP_ospec_sbcsz64_nf 2
#define F_ospec_sbcsz32 f_adc_z, sbcs, w, 1, 0, _
#define R_ospec_sbcsz32 12
#define HR_ospec_sbcsz32 1
#define K_ospec_sbcsz32 1
#define OPS_ospec_sbcsz32 {1, PAIR_OP_SLOT}
#define NP_ospec_sbcsz32 2
#define F_ospec_sbcsz32_nf f_adc_z, sbcs, w, 1, 1, _
#define R_ospec_sbcsz32_nf 12
#define HR_ospec_sbcsz32_nf 1
#define K_ospec_sbcsz32_nf 1
#define OPS_ospec_sbcsz32_nf {1, PAIR_OP_SLOT}
#define NP_ospec_sbcsz32_nf 2
#define F_ospec_udiv64 f_alu_reg, udiv, x, 0, _, _
#define R_ospec_udiv64 12
#define HR_ospec_udiv64 1
#define K_ospec_udiv64 2
#define OPS_ospec_udiv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_udiv64 3
#define F_ospec_udiv32 f_alu_reg, udiv, w, 0, _, _
#define R_ospec_udiv32 12
#define HR_ospec_udiv32 1
#define K_ospec_udiv32 2
#define OPS_ospec_udiv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_udiv32 3
#define F_ospec_sdiv64 f_alu_reg, sdiv, x, 0, _, _
#define R_ospec_sdiv64 12
#define HR_ospec_sdiv64 1
#define K_ospec_sdiv64 2
#define OPS_ospec_sdiv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sdiv64 3
#define F_ospec_sdiv32 f_alu_reg, sdiv, w, 0, _, _
#define R_ospec_sdiv32 12
#define HR_ospec_sdiv32 1
#define K_ospec_sdiv32 2
#define OPS_ospec_sdiv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_sdiv32 3
#define F_ospec_lslv64 f_alu_reg, lslv, x, 0, _, _
#define R_ospec_lslv64 12
#define HR_ospec_lslv64 1
#define K_ospec_lslv64 2
#define OPS_ospec_lslv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_lslv64 3
#define F_ospec_lslv32 f_alu_reg, lslv, w, 0, _, _
#define R_ospec_lslv32 12
#define HR_ospec_lslv32 1
#define K_ospec_lslv32 2
#define OPS_ospec_lslv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_lslv32 3
#define F_ospec_lsrv64 f_alu_reg, lsrv, x, 0, _, _
#define R_ospec_lsrv64 12
#define HR_ospec_lsrv64 1
#define K_ospec_lsrv64 2
#define OPS_ospec_lsrv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_lsrv64 3
#define F_ospec_lsrv32 f_alu_reg, lsrv, w, 0, _, _
#define R_ospec_lsrv32 12
#define HR_ospec_lsrv32 1
#define K_ospec_lsrv32 2
#define OPS_ospec_lsrv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_lsrv32 3
#define F_ospec_asrv64 f_alu_reg, asrv, x, 0, _, _
#define R_ospec_asrv64 12
#define HR_ospec_asrv64 1
#define K_ospec_asrv64 2
#define OPS_ospec_asrv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_asrv64 3
#define F_ospec_asrv32 f_alu_reg, asrv, w, 0, _, _
#define R_ospec_asrv32 12
#define HR_ospec_asrv32 1
#define K_ospec_asrv32 2
#define OPS_ospec_asrv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_asrv32 3
#define F_ospec_rorv64 f_alu_reg, rorv, x, 0, _, _
#define R_ospec_rorv64 12
#define HR_ospec_rorv64 1
#define K_ospec_rorv64 2
#define OPS_ospec_rorv64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_rorv64 3
#define F_ospec_rorv32 f_alu_reg, rorv, w, 0, _, _
#define R_ospec_rorv32 12
#define HR_ospec_rorv32 1
#define K_ospec_rorv32 2
#define OPS_ospec_rorv32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_rorv32 3
#define F_ospec_rbit64 f_alu1, rbit, x, _, _, _
#define R_ospec_rbit64 12
#define HR_ospec_rbit64 1
#define K_ospec_rbit64 1
#define OPS_ospec_rbit64 {1, PAIR_OP_SLOT}
#define NP_ospec_rbit64 2
#define F_ospec_rbit32 f_alu1, rbit, w, _, _, _
#define R_ospec_rbit32 12
#define HR_ospec_rbit32 1
#define K_ospec_rbit32 1
#define OPS_ospec_rbit32 {1, PAIR_OP_SLOT}
#define NP_ospec_rbit32 2
#define F_ospec_rev16_64 f_alu1, rev16, x, _, _, _
#define R_ospec_rev16_64 12
#define HR_ospec_rev16_64 1
#define K_ospec_rev16_64 1
#define OPS_ospec_rev16_64 {1, PAIR_OP_SLOT}
#define NP_ospec_rev16_64 2
#define F_ospec_rev16_32 f_alu1, rev16, w, _, _, _
#define R_ospec_rev16_32 12
#define HR_ospec_rev16_32 1
#define K_ospec_rev16_32 1
#define OPS_ospec_rev16_32 {1, PAIR_OP_SLOT}
#define NP_ospec_rev16_32 2
#define F_ospec_rev64 f_alu1, rev, x, _, _, _
#define R_ospec_rev64 12
#define HR_ospec_rev64 1
#define K_ospec_rev64 1
#define OPS_ospec_rev64 {1, PAIR_OP_SLOT}
#define NP_ospec_rev64 2
#define F_ospec_rev32 f_alu1, rev, w, _, _, _
#define R_ospec_rev32 12
#define HR_ospec_rev32 1
#define K_ospec_rev32 1
#define OPS_ospec_rev32 {1, PAIR_OP_SLOT}
#define NP_ospec_rev32 2
#define F_ospec_clz64 f_alu1, clz, x, _, _, _
#define R_ospec_clz64 12
#define HR_ospec_clz64 1
#define K_ospec_clz64 1
#define OPS_ospec_clz64 {1, PAIR_OP_SLOT}
#define NP_ospec_clz64 2
#define F_ospec_clz32 f_alu1, clz, w, _, _, _
#define R_ospec_clz32 12
#define HR_ospec_clz32 1
#define K_ospec_clz32 1
#define OPS_ospec_clz32 {1, PAIR_OP_SLOT}
#define NP_ospec_clz32 2
#define F_ospec_cls64 f_alu1, cls, x, _, _, _
#define R_ospec_cls64 12
#define HR_ospec_cls64 1
#define K_ospec_cls64 1
#define OPS_ospec_cls64 {1, PAIR_OP_SLOT}
#define NP_ospec_cls64 2
#define F_ospec_cls32 f_alu1, cls, w, _, _, _
#define R_ospec_cls32 12
#define HR_ospec_cls32 1
#define K_ospec_cls32 1
#define OPS_ospec_cls32 {1, PAIR_OP_SLOT}
#define NP_ospec_cls32 2
#define F_ospec_rev32_64 f_alu1, rev32, x, _, _, _
#define R_ospec_rev32_64 12
#define HR_ospec_rev32_64 1
#define K_ospec_rev32_64 1
#define OPS_ospec_rev32_64 {1, PAIR_OP_SLOT}
#define NP_ospec_rev32_64 2
#define F_ospec_csel_eq64 f_csel, csel, x, eq, 0, _
#define R_ospec_csel_eq64 12
#define HR_ospec_csel_eq64 1
#define K_ospec_csel_eq64 2
#define OPS_ospec_csel_eq64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_eq64 3
#define F_ospec_csel_eq64_nf f_csel, csel, x, eq, 1, _
#define R_ospec_csel_eq64_nf 12
#define HR_ospec_csel_eq64_nf 1
#define K_ospec_csel_eq64_nf 2
#define OPS_ospec_csel_eq64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_eq64_nf 3
#define F_ospec_csel_eq32 f_csel, csel, w, eq, 0, _
#define R_ospec_csel_eq32 12
#define HR_ospec_csel_eq32 1
#define K_ospec_csel_eq32 2
#define OPS_ospec_csel_eq32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_eq32 3
#define F_ospec_csel_eq32_nf f_csel, csel, w, eq, 1, _
#define R_ospec_csel_eq32_nf 12
#define HR_ospec_csel_eq32_nf 1
#define K_ospec_csel_eq32_nf 2
#define OPS_ospec_csel_eq32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_eq32_nf 3
#define F_ospec_csinc_eq64 f_csel, csinc, x, eq, 0, _
#define R_ospec_csinc_eq64 12
#define HR_ospec_csinc_eq64 1
#define K_ospec_csinc_eq64 2
#define OPS_ospec_csinc_eq64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_eq64 3
#define F_ospec_csinc_eq64_nf f_csel, csinc, x, eq, 1, _
#define R_ospec_csinc_eq64_nf 12
#define HR_ospec_csinc_eq64_nf 1
#define K_ospec_csinc_eq64_nf 2
#define OPS_ospec_csinc_eq64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_eq64_nf 3
#define F_ospec_csinc_eq32 f_csel, csinc, w, eq, 0, _
#define R_ospec_csinc_eq32 12
#define HR_ospec_csinc_eq32 1
#define K_ospec_csinc_eq32 2
#define OPS_ospec_csinc_eq32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_eq32 3
#define F_ospec_csinc_eq32_nf f_csel, csinc, w, eq, 1, _
#define R_ospec_csinc_eq32_nf 12
#define HR_ospec_csinc_eq32_nf 1
#define K_ospec_csinc_eq32_nf 2
#define OPS_ospec_csinc_eq32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_eq32_nf 3
#define F_ospec_csinv_eq64 f_csel, csinv, x, eq, 0, _
#define R_ospec_csinv_eq64 12
#define HR_ospec_csinv_eq64 1
#define K_ospec_csinv_eq64 2
#define OPS_ospec_csinv_eq64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_eq64 3
#define F_ospec_csinv_eq64_nf f_csel, csinv, x, eq, 1, _
#define R_ospec_csinv_eq64_nf 12
#define HR_ospec_csinv_eq64_nf 1
#define K_ospec_csinv_eq64_nf 2
#define OPS_ospec_csinv_eq64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_eq64_nf 3
#define F_ospec_csinv_eq32 f_csel, csinv, w, eq, 0, _
#define R_ospec_csinv_eq32 12
#define HR_ospec_csinv_eq32 1
#define K_ospec_csinv_eq32 2
#define OPS_ospec_csinv_eq32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_eq32 3
#define F_ospec_csinv_eq32_nf f_csel, csinv, w, eq, 1, _
#define R_ospec_csinv_eq32_nf 12
#define HR_ospec_csinv_eq32_nf 1
#define K_ospec_csinv_eq32_nf 2
#define OPS_ospec_csinv_eq32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_eq32_nf 3
#define F_ospec_csneg_eq64 f_csel, csneg, x, eq, 0, _
#define R_ospec_csneg_eq64 12
#define HR_ospec_csneg_eq64 1
#define K_ospec_csneg_eq64 2
#define OPS_ospec_csneg_eq64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_eq64 3
#define F_ospec_csneg_eq64_nf f_csel, csneg, x, eq, 1, _
#define R_ospec_csneg_eq64_nf 12
#define HR_ospec_csneg_eq64_nf 1
#define K_ospec_csneg_eq64_nf 2
#define OPS_ospec_csneg_eq64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_eq64_nf 3
#define F_ospec_csneg_eq32 f_csel, csneg, w, eq, 0, _
#define R_ospec_csneg_eq32 12
#define HR_ospec_csneg_eq32 1
#define K_ospec_csneg_eq32 2
#define OPS_ospec_csneg_eq32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_eq32 3
#define F_ospec_csneg_eq32_nf f_csel, csneg, w, eq, 1, _
#define R_ospec_csneg_eq32_nf 12
#define HR_ospec_csneg_eq32_nf 1
#define K_ospec_csneg_eq32_nf 2
#define OPS_ospec_csneg_eq32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_eq32_nf 3
#define F_ospec_ccmpr_eq64 f_ccmp, x, eq, 0, 0, _
#define R_ospec_ccmpr_eq64 _
#define HR_ospec_ccmpr_eq64 0
#define K_ospec_ccmpr_eq64 2
#define OPS_ospec_ccmpr_eq64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_eq64 3
#define F_ospec_ccmpr_eq64_nf f_ccmp, x, eq, 0, 1, _
#define R_ospec_ccmpr_eq64_nf _
#define HR_ospec_ccmpr_eq64_nf 0
#define K_ospec_ccmpr_eq64_nf 2
#define OPS_ospec_ccmpr_eq64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_eq64_nf 3
#define F_ospec_ccmpr_eq32 f_ccmp, w, eq, 0, 0, _
#define R_ospec_ccmpr_eq32 _
#define HR_ospec_ccmpr_eq32 0
#define K_ospec_ccmpr_eq32 2
#define OPS_ospec_ccmpr_eq32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_eq32 3
#define F_ospec_ccmpr_eq32_nf f_ccmp, w, eq, 0, 1, _
#define R_ospec_ccmpr_eq32_nf _
#define HR_ospec_ccmpr_eq32_nf 0
#define K_ospec_ccmpr_eq32_nf 2
#define OPS_ospec_ccmpr_eq32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_eq32_nf 3
#define F_ospec_ccmpi_eq64 f_ccmp, x, eq, 1, 0, _
#define R_ospec_ccmpi_eq64 _
#define HR_ospec_ccmpi_eq64 0
#define K_ospec_ccmpi_eq64 1
#define OPS_ospec_ccmpi_eq64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_eq64 3
#define F_ospec_ccmpi_eq64_nf f_ccmp, x, eq, 1, 1, _
#define R_ospec_ccmpi_eq64_nf _
#define HR_ospec_ccmpi_eq64_nf 0
#define K_ospec_ccmpi_eq64_nf 1
#define OPS_ospec_ccmpi_eq64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_eq64_nf 3
#define F_ospec_ccmpi_eq32 f_ccmp, w, eq, 1, 0, _
#define R_ospec_ccmpi_eq32 _
#define HR_ospec_ccmpi_eq32 0
#define K_ospec_ccmpi_eq32 1
#define OPS_ospec_ccmpi_eq32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_eq32 3
#define F_ospec_ccmpi_eq32_nf f_ccmp, w, eq, 1, 1, _
#define R_ospec_ccmpi_eq32_nf _
#define HR_ospec_ccmpi_eq32_nf 0
#define K_ospec_ccmpi_eq32_nf 1
#define OPS_ospec_ccmpi_eq32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_eq32_nf 3
#define F_ospec_csel_ne64 f_csel, csel, x, ne, 0, _
#define R_ospec_csel_ne64 12
#define HR_ospec_csel_ne64 1
#define K_ospec_csel_ne64 2
#define OPS_ospec_csel_ne64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ne64 3
#define F_ospec_csel_ne64_nf f_csel, csel, x, ne, 1, _
#define R_ospec_csel_ne64_nf 12
#define HR_ospec_csel_ne64_nf 1
#define K_ospec_csel_ne64_nf 2
#define OPS_ospec_csel_ne64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ne64_nf 3
#define F_ospec_csel_ne32 f_csel, csel, w, ne, 0, _
#define R_ospec_csel_ne32 12
#define HR_ospec_csel_ne32 1
#define K_ospec_csel_ne32 2
#define OPS_ospec_csel_ne32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ne32 3
#define F_ospec_csel_ne32_nf f_csel, csel, w, ne, 1, _
#define R_ospec_csel_ne32_nf 12
#define HR_ospec_csel_ne32_nf 1
#define K_ospec_csel_ne32_nf 2
#define OPS_ospec_csel_ne32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ne32_nf 3
#define F_ospec_csinc_ne64 f_csel, csinc, x, ne, 0, _
#define R_ospec_csinc_ne64 12
#define HR_ospec_csinc_ne64 1
#define K_ospec_csinc_ne64 2
#define OPS_ospec_csinc_ne64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ne64 3
#define F_ospec_csinc_ne64_nf f_csel, csinc, x, ne, 1, _
#define R_ospec_csinc_ne64_nf 12
#define HR_ospec_csinc_ne64_nf 1
#define K_ospec_csinc_ne64_nf 2
#define OPS_ospec_csinc_ne64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ne64_nf 3
#define F_ospec_csinc_ne32 f_csel, csinc, w, ne, 0, _
#define R_ospec_csinc_ne32 12
#define HR_ospec_csinc_ne32 1
#define K_ospec_csinc_ne32 2
#define OPS_ospec_csinc_ne32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ne32 3
#define F_ospec_csinc_ne32_nf f_csel, csinc, w, ne, 1, _
#define R_ospec_csinc_ne32_nf 12
#define HR_ospec_csinc_ne32_nf 1
#define K_ospec_csinc_ne32_nf 2
#define OPS_ospec_csinc_ne32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ne32_nf 3
#define F_ospec_csinv_ne64 f_csel, csinv, x, ne, 0, _
#define R_ospec_csinv_ne64 12
#define HR_ospec_csinv_ne64 1
#define K_ospec_csinv_ne64 2
#define OPS_ospec_csinv_ne64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ne64 3
#define F_ospec_csinv_ne64_nf f_csel, csinv, x, ne, 1, _
#define R_ospec_csinv_ne64_nf 12
#define HR_ospec_csinv_ne64_nf 1
#define K_ospec_csinv_ne64_nf 2
#define OPS_ospec_csinv_ne64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ne64_nf 3
#define F_ospec_csinv_ne32 f_csel, csinv, w, ne, 0, _
#define R_ospec_csinv_ne32 12
#define HR_ospec_csinv_ne32 1
#define K_ospec_csinv_ne32 2
#define OPS_ospec_csinv_ne32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ne32 3
#define F_ospec_csinv_ne32_nf f_csel, csinv, w, ne, 1, _
#define R_ospec_csinv_ne32_nf 12
#define HR_ospec_csinv_ne32_nf 1
#define K_ospec_csinv_ne32_nf 2
#define OPS_ospec_csinv_ne32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ne32_nf 3
#define F_ospec_csneg_ne64 f_csel, csneg, x, ne, 0, _
#define R_ospec_csneg_ne64 12
#define HR_ospec_csneg_ne64 1
#define K_ospec_csneg_ne64 2
#define OPS_ospec_csneg_ne64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ne64 3
#define F_ospec_csneg_ne64_nf f_csel, csneg, x, ne, 1, _
#define R_ospec_csneg_ne64_nf 12
#define HR_ospec_csneg_ne64_nf 1
#define K_ospec_csneg_ne64_nf 2
#define OPS_ospec_csneg_ne64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ne64_nf 3
#define F_ospec_csneg_ne32 f_csel, csneg, w, ne, 0, _
#define R_ospec_csneg_ne32 12
#define HR_ospec_csneg_ne32 1
#define K_ospec_csneg_ne32 2
#define OPS_ospec_csneg_ne32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ne32 3
#define F_ospec_csneg_ne32_nf f_csel, csneg, w, ne, 1, _
#define R_ospec_csneg_ne32_nf 12
#define HR_ospec_csneg_ne32_nf 1
#define K_ospec_csneg_ne32_nf 2
#define OPS_ospec_csneg_ne32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ne32_nf 3
#define F_ospec_ccmpr_ne64 f_ccmp, x, ne, 0, 0, _
#define R_ospec_ccmpr_ne64 _
#define HR_ospec_ccmpr_ne64 0
#define K_ospec_ccmpr_ne64 2
#define OPS_ospec_ccmpr_ne64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ne64 3
#define F_ospec_ccmpr_ne64_nf f_ccmp, x, ne, 0, 1, _
#define R_ospec_ccmpr_ne64_nf _
#define HR_ospec_ccmpr_ne64_nf 0
#define K_ospec_ccmpr_ne64_nf 2
#define OPS_ospec_ccmpr_ne64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ne64_nf 3
#define F_ospec_ccmpr_ne32 f_ccmp, w, ne, 0, 0, _
#define R_ospec_ccmpr_ne32 _
#define HR_ospec_ccmpr_ne32 0
#define K_ospec_ccmpr_ne32 2
#define OPS_ospec_ccmpr_ne32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ne32 3
#define F_ospec_ccmpr_ne32_nf f_ccmp, w, ne, 0, 1, _
#define R_ospec_ccmpr_ne32_nf _
#define HR_ospec_ccmpr_ne32_nf 0
#define K_ospec_ccmpr_ne32_nf 2
#define OPS_ospec_ccmpr_ne32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ne32_nf 3
#define F_ospec_ccmpi_ne64 f_ccmp, x, ne, 1, 0, _
#define R_ospec_ccmpi_ne64 _
#define HR_ospec_ccmpi_ne64 0
#define K_ospec_ccmpi_ne64 1
#define OPS_ospec_ccmpi_ne64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ne64 3
#define F_ospec_ccmpi_ne64_nf f_ccmp, x, ne, 1, 1, _
#define R_ospec_ccmpi_ne64_nf _
#define HR_ospec_ccmpi_ne64_nf 0
#define K_ospec_ccmpi_ne64_nf 1
#define OPS_ospec_ccmpi_ne64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ne64_nf 3
#define F_ospec_ccmpi_ne32 f_ccmp, w, ne, 1, 0, _
#define R_ospec_ccmpi_ne32 _
#define HR_ospec_ccmpi_ne32 0
#define K_ospec_ccmpi_ne32 1
#define OPS_ospec_ccmpi_ne32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ne32 3
#define F_ospec_ccmpi_ne32_nf f_ccmp, w, ne, 1, 1, _
#define R_ospec_ccmpi_ne32_nf _
#define HR_ospec_ccmpi_ne32_nf 0
#define K_ospec_ccmpi_ne32_nf 1
#define OPS_ospec_ccmpi_ne32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ne32_nf 3
#define F_ospec_csel_cs64 f_csel, csel, x, cs, 0, _
#define R_ospec_csel_cs64 12
#define HR_ospec_csel_cs64 1
#define K_ospec_csel_cs64 2
#define OPS_ospec_csel_cs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cs64 3
#define F_ospec_csel_cs64_nf f_csel, csel, x, cs, 1, _
#define R_ospec_csel_cs64_nf 12
#define HR_ospec_csel_cs64_nf 1
#define K_ospec_csel_cs64_nf 2
#define OPS_ospec_csel_cs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cs64_nf 3
#define F_ospec_csel_cs32 f_csel, csel, w, cs, 0, _
#define R_ospec_csel_cs32 12
#define HR_ospec_csel_cs32 1
#define K_ospec_csel_cs32 2
#define OPS_ospec_csel_cs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cs32 3
#define F_ospec_csel_cs32_nf f_csel, csel, w, cs, 1, _
#define R_ospec_csel_cs32_nf 12
#define HR_ospec_csel_cs32_nf 1
#define K_ospec_csel_cs32_nf 2
#define OPS_ospec_csel_cs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cs32_nf 3
#define F_ospec_csinc_cs64 f_csel, csinc, x, cs, 0, _
#define R_ospec_csinc_cs64 12
#define HR_ospec_csinc_cs64 1
#define K_ospec_csinc_cs64 2
#define OPS_ospec_csinc_cs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cs64 3
#define F_ospec_csinc_cs64_nf f_csel, csinc, x, cs, 1, _
#define R_ospec_csinc_cs64_nf 12
#define HR_ospec_csinc_cs64_nf 1
#define K_ospec_csinc_cs64_nf 2
#define OPS_ospec_csinc_cs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cs64_nf 3
#define F_ospec_csinc_cs32 f_csel, csinc, w, cs, 0, _
#define R_ospec_csinc_cs32 12
#define HR_ospec_csinc_cs32 1
#define K_ospec_csinc_cs32 2
#define OPS_ospec_csinc_cs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cs32 3
#define F_ospec_csinc_cs32_nf f_csel, csinc, w, cs, 1, _
#define R_ospec_csinc_cs32_nf 12
#define HR_ospec_csinc_cs32_nf 1
#define K_ospec_csinc_cs32_nf 2
#define OPS_ospec_csinc_cs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cs32_nf 3
#define F_ospec_csinv_cs64 f_csel, csinv, x, cs, 0, _
#define R_ospec_csinv_cs64 12
#define HR_ospec_csinv_cs64 1
#define K_ospec_csinv_cs64 2
#define OPS_ospec_csinv_cs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cs64 3
#define F_ospec_csinv_cs64_nf f_csel, csinv, x, cs, 1, _
#define R_ospec_csinv_cs64_nf 12
#define HR_ospec_csinv_cs64_nf 1
#define K_ospec_csinv_cs64_nf 2
#define OPS_ospec_csinv_cs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cs64_nf 3
#define F_ospec_csinv_cs32 f_csel, csinv, w, cs, 0, _
#define R_ospec_csinv_cs32 12
#define HR_ospec_csinv_cs32 1
#define K_ospec_csinv_cs32 2
#define OPS_ospec_csinv_cs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cs32 3
#define F_ospec_csinv_cs32_nf f_csel, csinv, w, cs, 1, _
#define R_ospec_csinv_cs32_nf 12
#define HR_ospec_csinv_cs32_nf 1
#define K_ospec_csinv_cs32_nf 2
#define OPS_ospec_csinv_cs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cs32_nf 3
#define F_ospec_csneg_cs64 f_csel, csneg, x, cs, 0, _
#define R_ospec_csneg_cs64 12
#define HR_ospec_csneg_cs64 1
#define K_ospec_csneg_cs64 2
#define OPS_ospec_csneg_cs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cs64 3
#define F_ospec_csneg_cs64_nf f_csel, csneg, x, cs, 1, _
#define R_ospec_csneg_cs64_nf 12
#define HR_ospec_csneg_cs64_nf 1
#define K_ospec_csneg_cs64_nf 2
#define OPS_ospec_csneg_cs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cs64_nf 3
#define F_ospec_csneg_cs32 f_csel, csneg, w, cs, 0, _
#define R_ospec_csneg_cs32 12
#define HR_ospec_csneg_cs32 1
#define K_ospec_csneg_cs32 2
#define OPS_ospec_csneg_cs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cs32 3
#define F_ospec_csneg_cs32_nf f_csel, csneg, w, cs, 1, _
#define R_ospec_csneg_cs32_nf 12
#define HR_ospec_csneg_cs32_nf 1
#define K_ospec_csneg_cs32_nf 2
#define OPS_ospec_csneg_cs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cs32_nf 3
#define F_ospec_ccmpr_cs64 f_ccmp, x, cs, 0, 0, _
#define R_ospec_ccmpr_cs64 _
#define HR_ospec_ccmpr_cs64 0
#define K_ospec_ccmpr_cs64 2
#define OPS_ospec_ccmpr_cs64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cs64 3
#define F_ospec_ccmpr_cs64_nf f_ccmp, x, cs, 0, 1, _
#define R_ospec_ccmpr_cs64_nf _
#define HR_ospec_ccmpr_cs64_nf 0
#define K_ospec_ccmpr_cs64_nf 2
#define OPS_ospec_ccmpr_cs64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cs64_nf 3
#define F_ospec_ccmpr_cs32 f_ccmp, w, cs, 0, 0, _
#define R_ospec_ccmpr_cs32 _
#define HR_ospec_ccmpr_cs32 0
#define K_ospec_ccmpr_cs32 2
#define OPS_ospec_ccmpr_cs32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cs32 3
#define F_ospec_ccmpr_cs32_nf f_ccmp, w, cs, 0, 1, _
#define R_ospec_ccmpr_cs32_nf _
#define HR_ospec_ccmpr_cs32_nf 0
#define K_ospec_ccmpr_cs32_nf 2
#define OPS_ospec_ccmpr_cs32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cs32_nf 3
#define F_ospec_ccmpi_cs64 f_ccmp, x, cs, 1, 0, _
#define R_ospec_ccmpi_cs64 _
#define HR_ospec_ccmpi_cs64 0
#define K_ospec_ccmpi_cs64 1
#define OPS_ospec_ccmpi_cs64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cs64 3
#define F_ospec_ccmpi_cs64_nf f_ccmp, x, cs, 1, 1, _
#define R_ospec_ccmpi_cs64_nf _
#define HR_ospec_ccmpi_cs64_nf 0
#define K_ospec_ccmpi_cs64_nf 1
#define OPS_ospec_ccmpi_cs64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cs64_nf 3
#define F_ospec_ccmpi_cs32 f_ccmp, w, cs, 1, 0, _
#define R_ospec_ccmpi_cs32 _
#define HR_ospec_ccmpi_cs32 0
#define K_ospec_ccmpi_cs32 1
#define OPS_ospec_ccmpi_cs32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cs32 3
#define F_ospec_ccmpi_cs32_nf f_ccmp, w, cs, 1, 1, _
#define R_ospec_ccmpi_cs32_nf _
#define HR_ospec_ccmpi_cs32_nf 0
#define K_ospec_ccmpi_cs32_nf 1
#define OPS_ospec_ccmpi_cs32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cs32_nf 3
#define F_ospec_csel_cc64 f_csel, csel, x, cc, 0, _
#define R_ospec_csel_cc64 12
#define HR_ospec_csel_cc64 1
#define K_ospec_csel_cc64 2
#define OPS_ospec_csel_cc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cc64 3
#define F_ospec_csel_cc64_nf f_csel, csel, x, cc, 1, _
#define R_ospec_csel_cc64_nf 12
#define HR_ospec_csel_cc64_nf 1
#define K_ospec_csel_cc64_nf 2
#define OPS_ospec_csel_cc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cc64_nf 3
#define F_ospec_csel_cc32 f_csel, csel, w, cc, 0, _
#define R_ospec_csel_cc32 12
#define HR_ospec_csel_cc32 1
#define K_ospec_csel_cc32 2
#define OPS_ospec_csel_cc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cc32 3
#define F_ospec_csel_cc32_nf f_csel, csel, w, cc, 1, _
#define R_ospec_csel_cc32_nf 12
#define HR_ospec_csel_cc32_nf 1
#define K_ospec_csel_cc32_nf 2
#define OPS_ospec_csel_cc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_cc32_nf 3
#define F_ospec_csinc_cc64 f_csel, csinc, x, cc, 0, _
#define R_ospec_csinc_cc64 12
#define HR_ospec_csinc_cc64 1
#define K_ospec_csinc_cc64 2
#define OPS_ospec_csinc_cc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cc64 3
#define F_ospec_csinc_cc64_nf f_csel, csinc, x, cc, 1, _
#define R_ospec_csinc_cc64_nf 12
#define HR_ospec_csinc_cc64_nf 1
#define K_ospec_csinc_cc64_nf 2
#define OPS_ospec_csinc_cc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cc64_nf 3
#define F_ospec_csinc_cc32 f_csel, csinc, w, cc, 0, _
#define R_ospec_csinc_cc32 12
#define HR_ospec_csinc_cc32 1
#define K_ospec_csinc_cc32 2
#define OPS_ospec_csinc_cc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cc32 3
#define F_ospec_csinc_cc32_nf f_csel, csinc, w, cc, 1, _
#define R_ospec_csinc_cc32_nf 12
#define HR_ospec_csinc_cc32_nf 1
#define K_ospec_csinc_cc32_nf 2
#define OPS_ospec_csinc_cc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_cc32_nf 3
#define F_ospec_csinv_cc64 f_csel, csinv, x, cc, 0, _
#define R_ospec_csinv_cc64 12
#define HR_ospec_csinv_cc64 1
#define K_ospec_csinv_cc64 2
#define OPS_ospec_csinv_cc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cc64 3
#define F_ospec_csinv_cc64_nf f_csel, csinv, x, cc, 1, _
#define R_ospec_csinv_cc64_nf 12
#define HR_ospec_csinv_cc64_nf 1
#define K_ospec_csinv_cc64_nf 2
#define OPS_ospec_csinv_cc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cc64_nf 3
#define F_ospec_csinv_cc32 f_csel, csinv, w, cc, 0, _
#define R_ospec_csinv_cc32 12
#define HR_ospec_csinv_cc32 1
#define K_ospec_csinv_cc32 2
#define OPS_ospec_csinv_cc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cc32 3
#define F_ospec_csinv_cc32_nf f_csel, csinv, w, cc, 1, _
#define R_ospec_csinv_cc32_nf 12
#define HR_ospec_csinv_cc32_nf 1
#define K_ospec_csinv_cc32_nf 2
#define OPS_ospec_csinv_cc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_cc32_nf 3
#define F_ospec_csneg_cc64 f_csel, csneg, x, cc, 0, _
#define R_ospec_csneg_cc64 12
#define HR_ospec_csneg_cc64 1
#define K_ospec_csneg_cc64 2
#define OPS_ospec_csneg_cc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cc64 3
#define F_ospec_csneg_cc64_nf f_csel, csneg, x, cc, 1, _
#define R_ospec_csneg_cc64_nf 12
#define HR_ospec_csneg_cc64_nf 1
#define K_ospec_csneg_cc64_nf 2
#define OPS_ospec_csneg_cc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cc64_nf 3
#define F_ospec_csneg_cc32 f_csel, csneg, w, cc, 0, _
#define R_ospec_csneg_cc32 12
#define HR_ospec_csneg_cc32 1
#define K_ospec_csneg_cc32 2
#define OPS_ospec_csneg_cc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cc32 3
#define F_ospec_csneg_cc32_nf f_csel, csneg, w, cc, 1, _
#define R_ospec_csneg_cc32_nf 12
#define HR_ospec_csneg_cc32_nf 1
#define K_ospec_csneg_cc32_nf 2
#define OPS_ospec_csneg_cc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_cc32_nf 3
#define F_ospec_ccmpr_cc64 f_ccmp, x, cc, 0, 0, _
#define R_ospec_ccmpr_cc64 _
#define HR_ospec_ccmpr_cc64 0
#define K_ospec_ccmpr_cc64 2
#define OPS_ospec_ccmpr_cc64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cc64 3
#define F_ospec_ccmpr_cc64_nf f_ccmp, x, cc, 0, 1, _
#define R_ospec_ccmpr_cc64_nf _
#define HR_ospec_ccmpr_cc64_nf 0
#define K_ospec_ccmpr_cc64_nf 2
#define OPS_ospec_ccmpr_cc64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cc64_nf 3
#define F_ospec_ccmpr_cc32 f_ccmp, w, cc, 0, 0, _
#define R_ospec_ccmpr_cc32 _
#define HR_ospec_ccmpr_cc32 0
#define K_ospec_ccmpr_cc32 2
#define OPS_ospec_ccmpr_cc32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cc32 3
#define F_ospec_ccmpr_cc32_nf f_ccmp, w, cc, 0, 1, _
#define R_ospec_ccmpr_cc32_nf _
#define HR_ospec_ccmpr_cc32_nf 0
#define K_ospec_ccmpr_cc32_nf 2
#define OPS_ospec_ccmpr_cc32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_cc32_nf 3
#define F_ospec_ccmpi_cc64 f_ccmp, x, cc, 1, 0, _
#define R_ospec_ccmpi_cc64 _
#define HR_ospec_ccmpi_cc64 0
#define K_ospec_ccmpi_cc64 1
#define OPS_ospec_ccmpi_cc64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cc64 3
#define F_ospec_ccmpi_cc64_nf f_ccmp, x, cc, 1, 1, _
#define R_ospec_ccmpi_cc64_nf _
#define HR_ospec_ccmpi_cc64_nf 0
#define K_ospec_ccmpi_cc64_nf 1
#define OPS_ospec_ccmpi_cc64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cc64_nf 3
#define F_ospec_ccmpi_cc32 f_ccmp, w, cc, 1, 0, _
#define R_ospec_ccmpi_cc32 _
#define HR_ospec_ccmpi_cc32 0
#define K_ospec_ccmpi_cc32 1
#define OPS_ospec_ccmpi_cc32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cc32 3
#define F_ospec_ccmpi_cc32_nf f_ccmp, w, cc, 1, 1, _
#define R_ospec_ccmpi_cc32_nf _
#define HR_ospec_ccmpi_cc32_nf 0
#define K_ospec_ccmpi_cc32_nf 1
#define OPS_ospec_ccmpi_cc32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_cc32_nf 3
#define F_ospec_csel_mi64 f_csel, csel, x, mi, 0, _
#define R_ospec_csel_mi64 12
#define HR_ospec_csel_mi64 1
#define K_ospec_csel_mi64 2
#define OPS_ospec_csel_mi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_mi64 3
#define F_ospec_csel_mi64_nf f_csel, csel, x, mi, 1, _
#define R_ospec_csel_mi64_nf 12
#define HR_ospec_csel_mi64_nf 1
#define K_ospec_csel_mi64_nf 2
#define OPS_ospec_csel_mi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_mi64_nf 3
#define F_ospec_csel_mi32 f_csel, csel, w, mi, 0, _
#define R_ospec_csel_mi32 12
#define HR_ospec_csel_mi32 1
#define K_ospec_csel_mi32 2
#define OPS_ospec_csel_mi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_mi32 3
#define F_ospec_csel_mi32_nf f_csel, csel, w, mi, 1, _
#define R_ospec_csel_mi32_nf 12
#define HR_ospec_csel_mi32_nf 1
#define K_ospec_csel_mi32_nf 2
#define OPS_ospec_csel_mi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_mi32_nf 3
#define F_ospec_csinc_mi64 f_csel, csinc, x, mi, 0, _
#define R_ospec_csinc_mi64 12
#define HR_ospec_csinc_mi64 1
#define K_ospec_csinc_mi64 2
#define OPS_ospec_csinc_mi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_mi64 3
#define F_ospec_csinc_mi64_nf f_csel, csinc, x, mi, 1, _
#define R_ospec_csinc_mi64_nf 12
#define HR_ospec_csinc_mi64_nf 1
#define K_ospec_csinc_mi64_nf 2
#define OPS_ospec_csinc_mi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_mi64_nf 3
#define F_ospec_csinc_mi32 f_csel, csinc, w, mi, 0, _
#define R_ospec_csinc_mi32 12
#define HR_ospec_csinc_mi32 1
#define K_ospec_csinc_mi32 2
#define OPS_ospec_csinc_mi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_mi32 3
#define F_ospec_csinc_mi32_nf f_csel, csinc, w, mi, 1, _
#define R_ospec_csinc_mi32_nf 12
#define HR_ospec_csinc_mi32_nf 1
#define K_ospec_csinc_mi32_nf 2
#define OPS_ospec_csinc_mi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_mi32_nf 3
#define F_ospec_csinv_mi64 f_csel, csinv, x, mi, 0, _
#define R_ospec_csinv_mi64 12
#define HR_ospec_csinv_mi64 1
#define K_ospec_csinv_mi64 2
#define OPS_ospec_csinv_mi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_mi64 3
#define F_ospec_csinv_mi64_nf f_csel, csinv, x, mi, 1, _
#define R_ospec_csinv_mi64_nf 12
#define HR_ospec_csinv_mi64_nf 1
#define K_ospec_csinv_mi64_nf 2
#define OPS_ospec_csinv_mi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_mi64_nf 3
#define F_ospec_csinv_mi32 f_csel, csinv, w, mi, 0, _
#define R_ospec_csinv_mi32 12
#define HR_ospec_csinv_mi32 1
#define K_ospec_csinv_mi32 2
#define OPS_ospec_csinv_mi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_mi32 3
#define F_ospec_csinv_mi32_nf f_csel, csinv, w, mi, 1, _
#define R_ospec_csinv_mi32_nf 12
#define HR_ospec_csinv_mi32_nf 1
#define K_ospec_csinv_mi32_nf 2
#define OPS_ospec_csinv_mi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_mi32_nf 3
#define F_ospec_csneg_mi64 f_csel, csneg, x, mi, 0, _
#define R_ospec_csneg_mi64 12
#define HR_ospec_csneg_mi64 1
#define K_ospec_csneg_mi64 2
#define OPS_ospec_csneg_mi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_mi64 3
#define F_ospec_csneg_mi64_nf f_csel, csneg, x, mi, 1, _
#define R_ospec_csneg_mi64_nf 12
#define HR_ospec_csneg_mi64_nf 1
#define K_ospec_csneg_mi64_nf 2
#define OPS_ospec_csneg_mi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_mi64_nf 3
#define F_ospec_csneg_mi32 f_csel, csneg, w, mi, 0, _
#define R_ospec_csneg_mi32 12
#define HR_ospec_csneg_mi32 1
#define K_ospec_csneg_mi32 2
#define OPS_ospec_csneg_mi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_mi32 3
#define F_ospec_csneg_mi32_nf f_csel, csneg, w, mi, 1, _
#define R_ospec_csneg_mi32_nf 12
#define HR_ospec_csneg_mi32_nf 1
#define K_ospec_csneg_mi32_nf 2
#define OPS_ospec_csneg_mi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_mi32_nf 3
#define F_ospec_ccmpr_mi64 f_ccmp, x, mi, 0, 0, _
#define R_ospec_ccmpr_mi64 _
#define HR_ospec_ccmpr_mi64 0
#define K_ospec_ccmpr_mi64 2
#define OPS_ospec_ccmpr_mi64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_mi64 3
#define F_ospec_ccmpr_mi64_nf f_ccmp, x, mi, 0, 1, _
#define R_ospec_ccmpr_mi64_nf _
#define HR_ospec_ccmpr_mi64_nf 0
#define K_ospec_ccmpr_mi64_nf 2
#define OPS_ospec_ccmpr_mi64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_mi64_nf 3
#define F_ospec_ccmpr_mi32 f_ccmp, w, mi, 0, 0, _
#define R_ospec_ccmpr_mi32 _
#define HR_ospec_ccmpr_mi32 0
#define K_ospec_ccmpr_mi32 2
#define OPS_ospec_ccmpr_mi32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_mi32 3
#define F_ospec_ccmpr_mi32_nf f_ccmp, w, mi, 0, 1, _
#define R_ospec_ccmpr_mi32_nf _
#define HR_ospec_ccmpr_mi32_nf 0
#define K_ospec_ccmpr_mi32_nf 2
#define OPS_ospec_ccmpr_mi32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_mi32_nf 3
#define F_ospec_ccmpi_mi64 f_ccmp, x, mi, 1, 0, _
#define R_ospec_ccmpi_mi64 _
#define HR_ospec_ccmpi_mi64 0
#define K_ospec_ccmpi_mi64 1
#define OPS_ospec_ccmpi_mi64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_mi64 3
#define F_ospec_ccmpi_mi64_nf f_ccmp, x, mi, 1, 1, _
#define R_ospec_ccmpi_mi64_nf _
#define HR_ospec_ccmpi_mi64_nf 0
#define K_ospec_ccmpi_mi64_nf 1
#define OPS_ospec_ccmpi_mi64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_mi64_nf 3
#define F_ospec_ccmpi_mi32 f_ccmp, w, mi, 1, 0, _
#define R_ospec_ccmpi_mi32 _
#define HR_ospec_ccmpi_mi32 0
#define K_ospec_ccmpi_mi32 1
#define OPS_ospec_ccmpi_mi32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_mi32 3
#define F_ospec_ccmpi_mi32_nf f_ccmp, w, mi, 1, 1, _
#define R_ospec_ccmpi_mi32_nf _
#define HR_ospec_ccmpi_mi32_nf 0
#define K_ospec_ccmpi_mi32_nf 1
#define OPS_ospec_ccmpi_mi32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_mi32_nf 3
#define F_ospec_csel_pl64 f_csel, csel, x, pl, 0, _
#define R_ospec_csel_pl64 12
#define HR_ospec_csel_pl64 1
#define K_ospec_csel_pl64 2
#define OPS_ospec_csel_pl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_pl64 3
#define F_ospec_csel_pl64_nf f_csel, csel, x, pl, 1, _
#define R_ospec_csel_pl64_nf 12
#define HR_ospec_csel_pl64_nf 1
#define K_ospec_csel_pl64_nf 2
#define OPS_ospec_csel_pl64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_pl64_nf 3
#define F_ospec_csel_pl32 f_csel, csel, w, pl, 0, _
#define R_ospec_csel_pl32 12
#define HR_ospec_csel_pl32 1
#define K_ospec_csel_pl32 2
#define OPS_ospec_csel_pl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_pl32 3
#define F_ospec_csel_pl32_nf f_csel, csel, w, pl, 1, _
#define R_ospec_csel_pl32_nf 12
#define HR_ospec_csel_pl32_nf 1
#define K_ospec_csel_pl32_nf 2
#define OPS_ospec_csel_pl32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_pl32_nf 3
#define F_ospec_csinc_pl64 f_csel, csinc, x, pl, 0, _
#define R_ospec_csinc_pl64 12
#define HR_ospec_csinc_pl64 1
#define K_ospec_csinc_pl64 2
#define OPS_ospec_csinc_pl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_pl64 3
#define F_ospec_csinc_pl64_nf f_csel, csinc, x, pl, 1, _
#define R_ospec_csinc_pl64_nf 12
#define HR_ospec_csinc_pl64_nf 1
#define K_ospec_csinc_pl64_nf 2
#define OPS_ospec_csinc_pl64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_pl64_nf 3
#define F_ospec_csinc_pl32 f_csel, csinc, w, pl, 0, _
#define R_ospec_csinc_pl32 12
#define HR_ospec_csinc_pl32 1
#define K_ospec_csinc_pl32 2
#define OPS_ospec_csinc_pl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_pl32 3
#define F_ospec_csinc_pl32_nf f_csel, csinc, w, pl, 1, _
#define R_ospec_csinc_pl32_nf 12
#define HR_ospec_csinc_pl32_nf 1
#define K_ospec_csinc_pl32_nf 2
#define OPS_ospec_csinc_pl32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_pl32_nf 3
#define F_ospec_csinv_pl64 f_csel, csinv, x, pl, 0, _
#define R_ospec_csinv_pl64 12
#define HR_ospec_csinv_pl64 1
#define K_ospec_csinv_pl64 2
#define OPS_ospec_csinv_pl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_pl64 3
#define F_ospec_csinv_pl64_nf f_csel, csinv, x, pl, 1, _
#define R_ospec_csinv_pl64_nf 12
#define HR_ospec_csinv_pl64_nf 1
#define K_ospec_csinv_pl64_nf 2
#define OPS_ospec_csinv_pl64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_pl64_nf 3
#define F_ospec_csinv_pl32 f_csel, csinv, w, pl, 0, _
#define R_ospec_csinv_pl32 12
#define HR_ospec_csinv_pl32 1
#define K_ospec_csinv_pl32 2
#define OPS_ospec_csinv_pl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_pl32 3
#define F_ospec_csinv_pl32_nf f_csel, csinv, w, pl, 1, _
#define R_ospec_csinv_pl32_nf 12
#define HR_ospec_csinv_pl32_nf 1
#define K_ospec_csinv_pl32_nf 2
#define OPS_ospec_csinv_pl32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_pl32_nf 3
#define F_ospec_csneg_pl64 f_csel, csneg, x, pl, 0, _
#define R_ospec_csneg_pl64 12
#define HR_ospec_csneg_pl64 1
#define K_ospec_csneg_pl64 2
#define OPS_ospec_csneg_pl64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_pl64 3
#define F_ospec_csneg_pl64_nf f_csel, csneg, x, pl, 1, _
#define R_ospec_csneg_pl64_nf 12
#define HR_ospec_csneg_pl64_nf 1
#define K_ospec_csneg_pl64_nf 2
#define OPS_ospec_csneg_pl64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_pl64_nf 3
#define F_ospec_csneg_pl32 f_csel, csneg, w, pl, 0, _
#define R_ospec_csneg_pl32 12
#define HR_ospec_csneg_pl32 1
#define K_ospec_csneg_pl32 2
#define OPS_ospec_csneg_pl32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_pl32 3
#define F_ospec_csneg_pl32_nf f_csel, csneg, w, pl, 1, _
#define R_ospec_csneg_pl32_nf 12
#define HR_ospec_csneg_pl32_nf 1
#define K_ospec_csneg_pl32_nf 2
#define OPS_ospec_csneg_pl32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_pl32_nf 3
#define F_ospec_ccmpr_pl64 f_ccmp, x, pl, 0, 0, _
#define R_ospec_ccmpr_pl64 _
#define HR_ospec_ccmpr_pl64 0
#define K_ospec_ccmpr_pl64 2
#define OPS_ospec_ccmpr_pl64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_pl64 3
#define F_ospec_ccmpr_pl64_nf f_ccmp, x, pl, 0, 1, _
#define R_ospec_ccmpr_pl64_nf _
#define HR_ospec_ccmpr_pl64_nf 0
#define K_ospec_ccmpr_pl64_nf 2
#define OPS_ospec_ccmpr_pl64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_pl64_nf 3
#define F_ospec_ccmpr_pl32 f_ccmp, w, pl, 0, 0, _
#define R_ospec_ccmpr_pl32 _
#define HR_ospec_ccmpr_pl32 0
#define K_ospec_ccmpr_pl32 2
#define OPS_ospec_ccmpr_pl32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_pl32 3
#define F_ospec_ccmpr_pl32_nf f_ccmp, w, pl, 0, 1, _
#define R_ospec_ccmpr_pl32_nf _
#define HR_ospec_ccmpr_pl32_nf 0
#define K_ospec_ccmpr_pl32_nf 2
#define OPS_ospec_ccmpr_pl32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_pl32_nf 3
#define F_ospec_ccmpi_pl64 f_ccmp, x, pl, 1, 0, _
#define R_ospec_ccmpi_pl64 _
#define HR_ospec_ccmpi_pl64 0
#define K_ospec_ccmpi_pl64 1
#define OPS_ospec_ccmpi_pl64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_pl64 3
#define F_ospec_ccmpi_pl64_nf f_ccmp, x, pl, 1, 1, _
#define R_ospec_ccmpi_pl64_nf _
#define HR_ospec_ccmpi_pl64_nf 0
#define K_ospec_ccmpi_pl64_nf 1
#define OPS_ospec_ccmpi_pl64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_pl64_nf 3
#define F_ospec_ccmpi_pl32 f_ccmp, w, pl, 1, 0, _
#define R_ospec_ccmpi_pl32 _
#define HR_ospec_ccmpi_pl32 0
#define K_ospec_ccmpi_pl32 1
#define OPS_ospec_ccmpi_pl32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_pl32 3
#define F_ospec_ccmpi_pl32_nf f_ccmp, w, pl, 1, 1, _
#define R_ospec_ccmpi_pl32_nf _
#define HR_ospec_ccmpi_pl32_nf 0
#define K_ospec_ccmpi_pl32_nf 1
#define OPS_ospec_ccmpi_pl32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_pl32_nf 3
#define F_ospec_csel_vs64 f_csel, csel, x, vs, 0, _
#define R_ospec_csel_vs64 12
#define HR_ospec_csel_vs64 1
#define K_ospec_csel_vs64 2
#define OPS_ospec_csel_vs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vs64 3
#define F_ospec_csel_vs64_nf f_csel, csel, x, vs, 1, _
#define R_ospec_csel_vs64_nf 12
#define HR_ospec_csel_vs64_nf 1
#define K_ospec_csel_vs64_nf 2
#define OPS_ospec_csel_vs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vs64_nf 3
#define F_ospec_csel_vs32 f_csel, csel, w, vs, 0, _
#define R_ospec_csel_vs32 12
#define HR_ospec_csel_vs32 1
#define K_ospec_csel_vs32 2
#define OPS_ospec_csel_vs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vs32 3
#define F_ospec_csel_vs32_nf f_csel, csel, w, vs, 1, _
#define R_ospec_csel_vs32_nf 12
#define HR_ospec_csel_vs32_nf 1
#define K_ospec_csel_vs32_nf 2
#define OPS_ospec_csel_vs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vs32_nf 3
#define F_ospec_csinc_vs64 f_csel, csinc, x, vs, 0, _
#define R_ospec_csinc_vs64 12
#define HR_ospec_csinc_vs64 1
#define K_ospec_csinc_vs64 2
#define OPS_ospec_csinc_vs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vs64 3
#define F_ospec_csinc_vs64_nf f_csel, csinc, x, vs, 1, _
#define R_ospec_csinc_vs64_nf 12
#define HR_ospec_csinc_vs64_nf 1
#define K_ospec_csinc_vs64_nf 2
#define OPS_ospec_csinc_vs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vs64_nf 3
#define F_ospec_csinc_vs32 f_csel, csinc, w, vs, 0, _
#define R_ospec_csinc_vs32 12
#define HR_ospec_csinc_vs32 1
#define K_ospec_csinc_vs32 2
#define OPS_ospec_csinc_vs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vs32 3
#define F_ospec_csinc_vs32_nf f_csel, csinc, w, vs, 1, _
#define R_ospec_csinc_vs32_nf 12
#define HR_ospec_csinc_vs32_nf 1
#define K_ospec_csinc_vs32_nf 2
#define OPS_ospec_csinc_vs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vs32_nf 3
#define F_ospec_csinv_vs64 f_csel, csinv, x, vs, 0, _
#define R_ospec_csinv_vs64 12
#define HR_ospec_csinv_vs64 1
#define K_ospec_csinv_vs64 2
#define OPS_ospec_csinv_vs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vs64 3
#define F_ospec_csinv_vs64_nf f_csel, csinv, x, vs, 1, _
#define R_ospec_csinv_vs64_nf 12
#define HR_ospec_csinv_vs64_nf 1
#define K_ospec_csinv_vs64_nf 2
#define OPS_ospec_csinv_vs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vs64_nf 3
#define F_ospec_csinv_vs32 f_csel, csinv, w, vs, 0, _
#define R_ospec_csinv_vs32 12
#define HR_ospec_csinv_vs32 1
#define K_ospec_csinv_vs32 2
#define OPS_ospec_csinv_vs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vs32 3
#define F_ospec_csinv_vs32_nf f_csel, csinv, w, vs, 1, _
#define R_ospec_csinv_vs32_nf 12
#define HR_ospec_csinv_vs32_nf 1
#define K_ospec_csinv_vs32_nf 2
#define OPS_ospec_csinv_vs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vs32_nf 3
#define F_ospec_csneg_vs64 f_csel, csneg, x, vs, 0, _
#define R_ospec_csneg_vs64 12
#define HR_ospec_csneg_vs64 1
#define K_ospec_csneg_vs64 2
#define OPS_ospec_csneg_vs64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vs64 3
#define F_ospec_csneg_vs64_nf f_csel, csneg, x, vs, 1, _
#define R_ospec_csneg_vs64_nf 12
#define HR_ospec_csneg_vs64_nf 1
#define K_ospec_csneg_vs64_nf 2
#define OPS_ospec_csneg_vs64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vs64_nf 3
#define F_ospec_csneg_vs32 f_csel, csneg, w, vs, 0, _
#define R_ospec_csneg_vs32 12
#define HR_ospec_csneg_vs32 1
#define K_ospec_csneg_vs32 2
#define OPS_ospec_csneg_vs32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vs32 3
#define F_ospec_csneg_vs32_nf f_csel, csneg, w, vs, 1, _
#define R_ospec_csneg_vs32_nf 12
#define HR_ospec_csneg_vs32_nf 1
#define K_ospec_csneg_vs32_nf 2
#define OPS_ospec_csneg_vs32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vs32_nf 3
#define F_ospec_ccmpr_vs64 f_ccmp, x, vs, 0, 0, _
#define R_ospec_ccmpr_vs64 _
#define HR_ospec_ccmpr_vs64 0
#define K_ospec_ccmpr_vs64 2
#define OPS_ospec_ccmpr_vs64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vs64 3
#define F_ospec_ccmpr_vs64_nf f_ccmp, x, vs, 0, 1, _
#define R_ospec_ccmpr_vs64_nf _
#define HR_ospec_ccmpr_vs64_nf 0
#define K_ospec_ccmpr_vs64_nf 2
#define OPS_ospec_ccmpr_vs64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vs64_nf 3
#define F_ospec_ccmpr_vs32 f_ccmp, w, vs, 0, 0, _
#define R_ospec_ccmpr_vs32 _
#define HR_ospec_ccmpr_vs32 0
#define K_ospec_ccmpr_vs32 2
#define OPS_ospec_ccmpr_vs32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vs32 3
#define F_ospec_ccmpr_vs32_nf f_ccmp, w, vs, 0, 1, _
#define R_ospec_ccmpr_vs32_nf _
#define HR_ospec_ccmpr_vs32_nf 0
#define K_ospec_ccmpr_vs32_nf 2
#define OPS_ospec_ccmpr_vs32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vs32_nf 3
#define F_ospec_ccmpi_vs64 f_ccmp, x, vs, 1, 0, _
#define R_ospec_ccmpi_vs64 _
#define HR_ospec_ccmpi_vs64 0
#define K_ospec_ccmpi_vs64 1
#define OPS_ospec_ccmpi_vs64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vs64 3
#define F_ospec_ccmpi_vs64_nf f_ccmp, x, vs, 1, 1, _
#define R_ospec_ccmpi_vs64_nf _
#define HR_ospec_ccmpi_vs64_nf 0
#define K_ospec_ccmpi_vs64_nf 1
#define OPS_ospec_ccmpi_vs64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vs64_nf 3
#define F_ospec_ccmpi_vs32 f_ccmp, w, vs, 1, 0, _
#define R_ospec_ccmpi_vs32 _
#define HR_ospec_ccmpi_vs32 0
#define K_ospec_ccmpi_vs32 1
#define OPS_ospec_ccmpi_vs32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vs32 3
#define F_ospec_ccmpi_vs32_nf f_ccmp, w, vs, 1, 1, _
#define R_ospec_ccmpi_vs32_nf _
#define HR_ospec_ccmpi_vs32_nf 0
#define K_ospec_ccmpi_vs32_nf 1
#define OPS_ospec_ccmpi_vs32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vs32_nf 3
#define F_ospec_csel_vc64 f_csel, csel, x, vc, 0, _
#define R_ospec_csel_vc64 12
#define HR_ospec_csel_vc64 1
#define K_ospec_csel_vc64 2
#define OPS_ospec_csel_vc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vc64 3
#define F_ospec_csel_vc64_nf f_csel, csel, x, vc, 1, _
#define R_ospec_csel_vc64_nf 12
#define HR_ospec_csel_vc64_nf 1
#define K_ospec_csel_vc64_nf 2
#define OPS_ospec_csel_vc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vc64_nf 3
#define F_ospec_csel_vc32 f_csel, csel, w, vc, 0, _
#define R_ospec_csel_vc32 12
#define HR_ospec_csel_vc32 1
#define K_ospec_csel_vc32 2
#define OPS_ospec_csel_vc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vc32 3
#define F_ospec_csel_vc32_nf f_csel, csel, w, vc, 1, _
#define R_ospec_csel_vc32_nf 12
#define HR_ospec_csel_vc32_nf 1
#define K_ospec_csel_vc32_nf 2
#define OPS_ospec_csel_vc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_vc32_nf 3
#define F_ospec_csinc_vc64 f_csel, csinc, x, vc, 0, _
#define R_ospec_csinc_vc64 12
#define HR_ospec_csinc_vc64 1
#define K_ospec_csinc_vc64 2
#define OPS_ospec_csinc_vc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vc64 3
#define F_ospec_csinc_vc64_nf f_csel, csinc, x, vc, 1, _
#define R_ospec_csinc_vc64_nf 12
#define HR_ospec_csinc_vc64_nf 1
#define K_ospec_csinc_vc64_nf 2
#define OPS_ospec_csinc_vc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vc64_nf 3
#define F_ospec_csinc_vc32 f_csel, csinc, w, vc, 0, _
#define R_ospec_csinc_vc32 12
#define HR_ospec_csinc_vc32 1
#define K_ospec_csinc_vc32 2
#define OPS_ospec_csinc_vc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vc32 3
#define F_ospec_csinc_vc32_nf f_csel, csinc, w, vc, 1, _
#define R_ospec_csinc_vc32_nf 12
#define HR_ospec_csinc_vc32_nf 1
#define K_ospec_csinc_vc32_nf 2
#define OPS_ospec_csinc_vc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_vc32_nf 3
#define F_ospec_csinv_vc64 f_csel, csinv, x, vc, 0, _
#define R_ospec_csinv_vc64 12
#define HR_ospec_csinv_vc64 1
#define K_ospec_csinv_vc64 2
#define OPS_ospec_csinv_vc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vc64 3
#define F_ospec_csinv_vc64_nf f_csel, csinv, x, vc, 1, _
#define R_ospec_csinv_vc64_nf 12
#define HR_ospec_csinv_vc64_nf 1
#define K_ospec_csinv_vc64_nf 2
#define OPS_ospec_csinv_vc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vc64_nf 3
#define F_ospec_csinv_vc32 f_csel, csinv, w, vc, 0, _
#define R_ospec_csinv_vc32 12
#define HR_ospec_csinv_vc32 1
#define K_ospec_csinv_vc32 2
#define OPS_ospec_csinv_vc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vc32 3
#define F_ospec_csinv_vc32_nf f_csel, csinv, w, vc, 1, _
#define R_ospec_csinv_vc32_nf 12
#define HR_ospec_csinv_vc32_nf 1
#define K_ospec_csinv_vc32_nf 2
#define OPS_ospec_csinv_vc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_vc32_nf 3
#define F_ospec_csneg_vc64 f_csel, csneg, x, vc, 0, _
#define R_ospec_csneg_vc64 12
#define HR_ospec_csneg_vc64 1
#define K_ospec_csneg_vc64 2
#define OPS_ospec_csneg_vc64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vc64 3
#define F_ospec_csneg_vc64_nf f_csel, csneg, x, vc, 1, _
#define R_ospec_csneg_vc64_nf 12
#define HR_ospec_csneg_vc64_nf 1
#define K_ospec_csneg_vc64_nf 2
#define OPS_ospec_csneg_vc64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vc64_nf 3
#define F_ospec_csneg_vc32 f_csel, csneg, w, vc, 0, _
#define R_ospec_csneg_vc32 12
#define HR_ospec_csneg_vc32 1
#define K_ospec_csneg_vc32 2
#define OPS_ospec_csneg_vc32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vc32 3
#define F_ospec_csneg_vc32_nf f_csel, csneg, w, vc, 1, _
#define R_ospec_csneg_vc32_nf 12
#define HR_ospec_csneg_vc32_nf 1
#define K_ospec_csneg_vc32_nf 2
#define OPS_ospec_csneg_vc32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_vc32_nf 3
#define F_ospec_ccmpr_vc64 f_ccmp, x, vc, 0, 0, _
#define R_ospec_ccmpr_vc64 _
#define HR_ospec_ccmpr_vc64 0
#define K_ospec_ccmpr_vc64 2
#define OPS_ospec_ccmpr_vc64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vc64 3
#define F_ospec_ccmpr_vc64_nf f_ccmp, x, vc, 0, 1, _
#define R_ospec_ccmpr_vc64_nf _
#define HR_ospec_ccmpr_vc64_nf 0
#define K_ospec_ccmpr_vc64_nf 2
#define OPS_ospec_ccmpr_vc64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vc64_nf 3
#define F_ospec_ccmpr_vc32 f_ccmp, w, vc, 0, 0, _
#define R_ospec_ccmpr_vc32 _
#define HR_ospec_ccmpr_vc32 0
#define K_ospec_ccmpr_vc32 2
#define OPS_ospec_ccmpr_vc32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vc32 3
#define F_ospec_ccmpr_vc32_nf f_ccmp, w, vc, 0, 1, _
#define R_ospec_ccmpr_vc32_nf _
#define HR_ospec_ccmpr_vc32_nf 0
#define K_ospec_ccmpr_vc32_nf 2
#define OPS_ospec_ccmpr_vc32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_vc32_nf 3
#define F_ospec_ccmpi_vc64 f_ccmp, x, vc, 1, 0, _
#define R_ospec_ccmpi_vc64 _
#define HR_ospec_ccmpi_vc64 0
#define K_ospec_ccmpi_vc64 1
#define OPS_ospec_ccmpi_vc64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vc64 3
#define F_ospec_ccmpi_vc64_nf f_ccmp, x, vc, 1, 1, _
#define R_ospec_ccmpi_vc64_nf _
#define HR_ospec_ccmpi_vc64_nf 0
#define K_ospec_ccmpi_vc64_nf 1
#define OPS_ospec_ccmpi_vc64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vc64_nf 3
#define F_ospec_ccmpi_vc32 f_ccmp, w, vc, 1, 0, _
#define R_ospec_ccmpi_vc32 _
#define HR_ospec_ccmpi_vc32 0
#define K_ospec_ccmpi_vc32 1
#define OPS_ospec_ccmpi_vc32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vc32 3
#define F_ospec_ccmpi_vc32_nf f_ccmp, w, vc, 1, 1, _
#define R_ospec_ccmpi_vc32_nf _
#define HR_ospec_ccmpi_vc32_nf 0
#define K_ospec_ccmpi_vc32_nf 1
#define OPS_ospec_ccmpi_vc32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_vc32_nf 3
#define F_ospec_csel_hi64 f_csel, csel, x, hi, 0, _
#define R_ospec_csel_hi64 12
#define HR_ospec_csel_hi64 1
#define K_ospec_csel_hi64 2
#define OPS_ospec_csel_hi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_hi64 3
#define F_ospec_csel_hi64_nf f_csel, csel, x, hi, 1, _
#define R_ospec_csel_hi64_nf 12
#define HR_ospec_csel_hi64_nf 1
#define K_ospec_csel_hi64_nf 2
#define OPS_ospec_csel_hi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_hi64_nf 3
#define F_ospec_csel_hi32 f_csel, csel, w, hi, 0, _
#define R_ospec_csel_hi32 12
#define HR_ospec_csel_hi32 1
#define K_ospec_csel_hi32 2
#define OPS_ospec_csel_hi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_hi32 3
#define F_ospec_csel_hi32_nf f_csel, csel, w, hi, 1, _
#define R_ospec_csel_hi32_nf 12
#define HR_ospec_csel_hi32_nf 1
#define K_ospec_csel_hi32_nf 2
#define OPS_ospec_csel_hi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_hi32_nf 3
#define F_ospec_csinc_hi64 f_csel, csinc, x, hi, 0, _
#define R_ospec_csinc_hi64 12
#define HR_ospec_csinc_hi64 1
#define K_ospec_csinc_hi64 2
#define OPS_ospec_csinc_hi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_hi64 3
#define F_ospec_csinc_hi64_nf f_csel, csinc, x, hi, 1, _
#define R_ospec_csinc_hi64_nf 12
#define HR_ospec_csinc_hi64_nf 1
#define K_ospec_csinc_hi64_nf 2
#define OPS_ospec_csinc_hi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_hi64_nf 3
#define F_ospec_csinc_hi32 f_csel, csinc, w, hi, 0, _
#define R_ospec_csinc_hi32 12
#define HR_ospec_csinc_hi32 1
#define K_ospec_csinc_hi32 2
#define OPS_ospec_csinc_hi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_hi32 3
#define F_ospec_csinc_hi32_nf f_csel, csinc, w, hi, 1, _
#define R_ospec_csinc_hi32_nf 12
#define HR_ospec_csinc_hi32_nf 1
#define K_ospec_csinc_hi32_nf 2
#define OPS_ospec_csinc_hi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_hi32_nf 3
#define F_ospec_csinv_hi64 f_csel, csinv, x, hi, 0, _
#define R_ospec_csinv_hi64 12
#define HR_ospec_csinv_hi64 1
#define K_ospec_csinv_hi64 2
#define OPS_ospec_csinv_hi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_hi64 3
#define F_ospec_csinv_hi64_nf f_csel, csinv, x, hi, 1, _
#define R_ospec_csinv_hi64_nf 12
#define HR_ospec_csinv_hi64_nf 1
#define K_ospec_csinv_hi64_nf 2
#define OPS_ospec_csinv_hi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_hi64_nf 3
#define F_ospec_csinv_hi32 f_csel, csinv, w, hi, 0, _
#define R_ospec_csinv_hi32 12
#define HR_ospec_csinv_hi32 1
#define K_ospec_csinv_hi32 2
#define OPS_ospec_csinv_hi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_hi32 3
#define F_ospec_csinv_hi32_nf f_csel, csinv, w, hi, 1, _
#define R_ospec_csinv_hi32_nf 12
#define HR_ospec_csinv_hi32_nf 1
#define K_ospec_csinv_hi32_nf 2
#define OPS_ospec_csinv_hi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_hi32_nf 3
#define F_ospec_csneg_hi64 f_csel, csneg, x, hi, 0, _
#define R_ospec_csneg_hi64 12
#define HR_ospec_csneg_hi64 1
#define K_ospec_csneg_hi64 2
#define OPS_ospec_csneg_hi64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_hi64 3
#define F_ospec_csneg_hi64_nf f_csel, csneg, x, hi, 1, _
#define R_ospec_csneg_hi64_nf 12
#define HR_ospec_csneg_hi64_nf 1
#define K_ospec_csneg_hi64_nf 2
#define OPS_ospec_csneg_hi64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_hi64_nf 3
#define F_ospec_csneg_hi32 f_csel, csneg, w, hi, 0, _
#define R_ospec_csneg_hi32 12
#define HR_ospec_csneg_hi32 1
#define K_ospec_csneg_hi32 2
#define OPS_ospec_csneg_hi32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_hi32 3
#define F_ospec_csneg_hi32_nf f_csel, csneg, w, hi, 1, _
#define R_ospec_csneg_hi32_nf 12
#define HR_ospec_csneg_hi32_nf 1
#define K_ospec_csneg_hi32_nf 2
#define OPS_ospec_csneg_hi32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_hi32_nf 3
#define F_ospec_ccmpr_hi64 f_ccmp, x, hi, 0, 0, _
#define R_ospec_ccmpr_hi64 _
#define HR_ospec_ccmpr_hi64 0
#define K_ospec_ccmpr_hi64 2
#define OPS_ospec_ccmpr_hi64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_hi64 3
#define F_ospec_ccmpr_hi64_nf f_ccmp, x, hi, 0, 1, _
#define R_ospec_ccmpr_hi64_nf _
#define HR_ospec_ccmpr_hi64_nf 0
#define K_ospec_ccmpr_hi64_nf 2
#define OPS_ospec_ccmpr_hi64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_hi64_nf 3
#define F_ospec_ccmpr_hi32 f_ccmp, w, hi, 0, 0, _
#define R_ospec_ccmpr_hi32 _
#define HR_ospec_ccmpr_hi32 0
#define K_ospec_ccmpr_hi32 2
#define OPS_ospec_ccmpr_hi32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_hi32 3
#define F_ospec_ccmpr_hi32_nf f_ccmp, w, hi, 0, 1, _
#define R_ospec_ccmpr_hi32_nf _
#define HR_ospec_ccmpr_hi32_nf 0
#define K_ospec_ccmpr_hi32_nf 2
#define OPS_ospec_ccmpr_hi32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_hi32_nf 3
#define F_ospec_ccmpi_hi64 f_ccmp, x, hi, 1, 0, _
#define R_ospec_ccmpi_hi64 _
#define HR_ospec_ccmpi_hi64 0
#define K_ospec_ccmpi_hi64 1
#define OPS_ospec_ccmpi_hi64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_hi64 3
#define F_ospec_ccmpi_hi64_nf f_ccmp, x, hi, 1, 1, _
#define R_ospec_ccmpi_hi64_nf _
#define HR_ospec_ccmpi_hi64_nf 0
#define K_ospec_ccmpi_hi64_nf 1
#define OPS_ospec_ccmpi_hi64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_hi64_nf 3
#define F_ospec_ccmpi_hi32 f_ccmp, w, hi, 1, 0, _
#define R_ospec_ccmpi_hi32 _
#define HR_ospec_ccmpi_hi32 0
#define K_ospec_ccmpi_hi32 1
#define OPS_ospec_ccmpi_hi32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_hi32 3
#define F_ospec_ccmpi_hi32_nf f_ccmp, w, hi, 1, 1, _
#define R_ospec_ccmpi_hi32_nf _
#define HR_ospec_ccmpi_hi32_nf 0
#define K_ospec_ccmpi_hi32_nf 1
#define OPS_ospec_ccmpi_hi32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_hi32_nf 3
#define F_ospec_csel_ls64 f_csel, csel, x, ls, 0, _
#define R_ospec_csel_ls64 12
#define HR_ospec_csel_ls64 1
#define K_ospec_csel_ls64 2
#define OPS_ospec_csel_ls64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ls64 3
#define F_ospec_csel_ls64_nf f_csel, csel, x, ls, 1, _
#define R_ospec_csel_ls64_nf 12
#define HR_ospec_csel_ls64_nf 1
#define K_ospec_csel_ls64_nf 2
#define OPS_ospec_csel_ls64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ls64_nf 3
#define F_ospec_csel_ls32 f_csel, csel, w, ls, 0, _
#define R_ospec_csel_ls32 12
#define HR_ospec_csel_ls32 1
#define K_ospec_csel_ls32 2
#define OPS_ospec_csel_ls32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ls32 3
#define F_ospec_csel_ls32_nf f_csel, csel, w, ls, 1, _
#define R_ospec_csel_ls32_nf 12
#define HR_ospec_csel_ls32_nf 1
#define K_ospec_csel_ls32_nf 2
#define OPS_ospec_csel_ls32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ls32_nf 3
#define F_ospec_csinc_ls64 f_csel, csinc, x, ls, 0, _
#define R_ospec_csinc_ls64 12
#define HR_ospec_csinc_ls64 1
#define K_ospec_csinc_ls64 2
#define OPS_ospec_csinc_ls64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ls64 3
#define F_ospec_csinc_ls64_nf f_csel, csinc, x, ls, 1, _
#define R_ospec_csinc_ls64_nf 12
#define HR_ospec_csinc_ls64_nf 1
#define K_ospec_csinc_ls64_nf 2
#define OPS_ospec_csinc_ls64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ls64_nf 3
#define F_ospec_csinc_ls32 f_csel, csinc, w, ls, 0, _
#define R_ospec_csinc_ls32 12
#define HR_ospec_csinc_ls32 1
#define K_ospec_csinc_ls32 2
#define OPS_ospec_csinc_ls32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ls32 3
#define F_ospec_csinc_ls32_nf f_csel, csinc, w, ls, 1, _
#define R_ospec_csinc_ls32_nf 12
#define HR_ospec_csinc_ls32_nf 1
#define K_ospec_csinc_ls32_nf 2
#define OPS_ospec_csinc_ls32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ls32_nf 3
#define F_ospec_csinv_ls64 f_csel, csinv, x, ls, 0, _
#define R_ospec_csinv_ls64 12
#define HR_ospec_csinv_ls64 1
#define K_ospec_csinv_ls64 2
#define OPS_ospec_csinv_ls64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ls64 3
#define F_ospec_csinv_ls64_nf f_csel, csinv, x, ls, 1, _
#define R_ospec_csinv_ls64_nf 12
#define HR_ospec_csinv_ls64_nf 1
#define K_ospec_csinv_ls64_nf 2
#define OPS_ospec_csinv_ls64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ls64_nf 3
#define F_ospec_csinv_ls32 f_csel, csinv, w, ls, 0, _
#define R_ospec_csinv_ls32 12
#define HR_ospec_csinv_ls32 1
#define K_ospec_csinv_ls32 2
#define OPS_ospec_csinv_ls32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ls32 3
#define F_ospec_csinv_ls32_nf f_csel, csinv, w, ls, 1, _
#define R_ospec_csinv_ls32_nf 12
#define HR_ospec_csinv_ls32_nf 1
#define K_ospec_csinv_ls32_nf 2
#define OPS_ospec_csinv_ls32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ls32_nf 3
#define F_ospec_csneg_ls64 f_csel, csneg, x, ls, 0, _
#define R_ospec_csneg_ls64 12
#define HR_ospec_csneg_ls64 1
#define K_ospec_csneg_ls64 2
#define OPS_ospec_csneg_ls64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ls64 3
#define F_ospec_csneg_ls64_nf f_csel, csneg, x, ls, 1, _
#define R_ospec_csneg_ls64_nf 12
#define HR_ospec_csneg_ls64_nf 1
#define K_ospec_csneg_ls64_nf 2
#define OPS_ospec_csneg_ls64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ls64_nf 3
#define F_ospec_csneg_ls32 f_csel, csneg, w, ls, 0, _
#define R_ospec_csneg_ls32 12
#define HR_ospec_csneg_ls32 1
#define K_ospec_csneg_ls32 2
#define OPS_ospec_csneg_ls32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ls32 3
#define F_ospec_csneg_ls32_nf f_csel, csneg, w, ls, 1, _
#define R_ospec_csneg_ls32_nf 12
#define HR_ospec_csneg_ls32_nf 1
#define K_ospec_csneg_ls32_nf 2
#define OPS_ospec_csneg_ls32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ls32_nf 3
#define F_ospec_ccmpr_ls64 f_ccmp, x, ls, 0, 0, _
#define R_ospec_ccmpr_ls64 _
#define HR_ospec_ccmpr_ls64 0
#define K_ospec_ccmpr_ls64 2
#define OPS_ospec_ccmpr_ls64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ls64 3
#define F_ospec_ccmpr_ls64_nf f_ccmp, x, ls, 0, 1, _
#define R_ospec_ccmpr_ls64_nf _
#define HR_ospec_ccmpr_ls64_nf 0
#define K_ospec_ccmpr_ls64_nf 2
#define OPS_ospec_ccmpr_ls64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ls64_nf 3
#define F_ospec_ccmpr_ls32 f_ccmp, w, ls, 0, 0, _
#define R_ospec_ccmpr_ls32 _
#define HR_ospec_ccmpr_ls32 0
#define K_ospec_ccmpr_ls32 2
#define OPS_ospec_ccmpr_ls32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ls32 3
#define F_ospec_ccmpr_ls32_nf f_ccmp, w, ls, 0, 1, _
#define R_ospec_ccmpr_ls32_nf _
#define HR_ospec_ccmpr_ls32_nf 0
#define K_ospec_ccmpr_ls32_nf 2
#define OPS_ospec_ccmpr_ls32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ls32_nf 3
#define F_ospec_ccmpi_ls64 f_ccmp, x, ls, 1, 0, _
#define R_ospec_ccmpi_ls64 _
#define HR_ospec_ccmpi_ls64 0
#define K_ospec_ccmpi_ls64 1
#define OPS_ospec_ccmpi_ls64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ls64 3
#define F_ospec_ccmpi_ls64_nf f_ccmp, x, ls, 1, 1, _
#define R_ospec_ccmpi_ls64_nf _
#define HR_ospec_ccmpi_ls64_nf 0
#define K_ospec_ccmpi_ls64_nf 1
#define OPS_ospec_ccmpi_ls64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ls64_nf 3
#define F_ospec_ccmpi_ls32 f_ccmp, w, ls, 1, 0, _
#define R_ospec_ccmpi_ls32 _
#define HR_ospec_ccmpi_ls32 0
#define K_ospec_ccmpi_ls32 1
#define OPS_ospec_ccmpi_ls32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ls32 3
#define F_ospec_ccmpi_ls32_nf f_ccmp, w, ls, 1, 1, _
#define R_ospec_ccmpi_ls32_nf _
#define HR_ospec_ccmpi_ls32_nf 0
#define K_ospec_ccmpi_ls32_nf 1
#define OPS_ospec_ccmpi_ls32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ls32_nf 3
#define F_ospec_csel_ge64 f_csel, csel, x, ge, 0, _
#define R_ospec_csel_ge64 12
#define HR_ospec_csel_ge64 1
#define K_ospec_csel_ge64 2
#define OPS_ospec_csel_ge64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ge64 3
#define F_ospec_csel_ge64_nf f_csel, csel, x, ge, 1, _
#define R_ospec_csel_ge64_nf 12
#define HR_ospec_csel_ge64_nf 1
#define K_ospec_csel_ge64_nf 2
#define OPS_ospec_csel_ge64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ge64_nf 3
#define F_ospec_csel_ge32 f_csel, csel, w, ge, 0, _
#define R_ospec_csel_ge32 12
#define HR_ospec_csel_ge32 1
#define K_ospec_csel_ge32 2
#define OPS_ospec_csel_ge32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ge32 3
#define F_ospec_csel_ge32_nf f_csel, csel, w, ge, 1, _
#define R_ospec_csel_ge32_nf 12
#define HR_ospec_csel_ge32_nf 1
#define K_ospec_csel_ge32_nf 2
#define OPS_ospec_csel_ge32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_ge32_nf 3
#define F_ospec_csinc_ge64 f_csel, csinc, x, ge, 0, _
#define R_ospec_csinc_ge64 12
#define HR_ospec_csinc_ge64 1
#define K_ospec_csinc_ge64 2
#define OPS_ospec_csinc_ge64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ge64 3
#define F_ospec_csinc_ge64_nf f_csel, csinc, x, ge, 1, _
#define R_ospec_csinc_ge64_nf 12
#define HR_ospec_csinc_ge64_nf 1
#define K_ospec_csinc_ge64_nf 2
#define OPS_ospec_csinc_ge64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ge64_nf 3
#define F_ospec_csinc_ge32 f_csel, csinc, w, ge, 0, _
#define R_ospec_csinc_ge32 12
#define HR_ospec_csinc_ge32 1
#define K_ospec_csinc_ge32 2
#define OPS_ospec_csinc_ge32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ge32 3
#define F_ospec_csinc_ge32_nf f_csel, csinc, w, ge, 1, _
#define R_ospec_csinc_ge32_nf 12
#define HR_ospec_csinc_ge32_nf 1
#define K_ospec_csinc_ge32_nf 2
#define OPS_ospec_csinc_ge32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_ge32_nf 3
#define F_ospec_csinv_ge64 f_csel, csinv, x, ge, 0, _
#define R_ospec_csinv_ge64 12
#define HR_ospec_csinv_ge64 1
#define K_ospec_csinv_ge64 2
#define OPS_ospec_csinv_ge64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ge64 3
#define F_ospec_csinv_ge64_nf f_csel, csinv, x, ge, 1, _
#define R_ospec_csinv_ge64_nf 12
#define HR_ospec_csinv_ge64_nf 1
#define K_ospec_csinv_ge64_nf 2
#define OPS_ospec_csinv_ge64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ge64_nf 3
#define F_ospec_csinv_ge32 f_csel, csinv, w, ge, 0, _
#define R_ospec_csinv_ge32 12
#define HR_ospec_csinv_ge32 1
#define K_ospec_csinv_ge32 2
#define OPS_ospec_csinv_ge32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ge32 3
#define F_ospec_csinv_ge32_nf f_csel, csinv, w, ge, 1, _
#define R_ospec_csinv_ge32_nf 12
#define HR_ospec_csinv_ge32_nf 1
#define K_ospec_csinv_ge32_nf 2
#define OPS_ospec_csinv_ge32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_ge32_nf 3
#define F_ospec_csneg_ge64 f_csel, csneg, x, ge, 0, _
#define R_ospec_csneg_ge64 12
#define HR_ospec_csneg_ge64 1
#define K_ospec_csneg_ge64 2
#define OPS_ospec_csneg_ge64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ge64 3
#define F_ospec_csneg_ge64_nf f_csel, csneg, x, ge, 1, _
#define R_ospec_csneg_ge64_nf 12
#define HR_ospec_csneg_ge64_nf 1
#define K_ospec_csneg_ge64_nf 2
#define OPS_ospec_csneg_ge64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ge64_nf 3
#define F_ospec_csneg_ge32 f_csel, csneg, w, ge, 0, _
#define R_ospec_csneg_ge32 12
#define HR_ospec_csneg_ge32 1
#define K_ospec_csneg_ge32 2
#define OPS_ospec_csneg_ge32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ge32 3
#define F_ospec_csneg_ge32_nf f_csel, csneg, w, ge, 1, _
#define R_ospec_csneg_ge32_nf 12
#define HR_ospec_csneg_ge32_nf 1
#define K_ospec_csneg_ge32_nf 2
#define OPS_ospec_csneg_ge32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_ge32_nf 3
#define F_ospec_ccmpr_ge64 f_ccmp, x, ge, 0, 0, _
#define R_ospec_ccmpr_ge64 _
#define HR_ospec_ccmpr_ge64 0
#define K_ospec_ccmpr_ge64 2
#define OPS_ospec_ccmpr_ge64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ge64 3
#define F_ospec_ccmpr_ge64_nf f_ccmp, x, ge, 0, 1, _
#define R_ospec_ccmpr_ge64_nf _
#define HR_ospec_ccmpr_ge64_nf 0
#define K_ospec_ccmpr_ge64_nf 2
#define OPS_ospec_ccmpr_ge64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ge64_nf 3
#define F_ospec_ccmpr_ge32 f_ccmp, w, ge, 0, 0, _
#define R_ospec_ccmpr_ge32 _
#define HR_ospec_ccmpr_ge32 0
#define K_ospec_ccmpr_ge32 2
#define OPS_ospec_ccmpr_ge32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ge32 3
#define F_ospec_ccmpr_ge32_nf f_ccmp, w, ge, 0, 1, _
#define R_ospec_ccmpr_ge32_nf _
#define HR_ospec_ccmpr_ge32_nf 0
#define K_ospec_ccmpr_ge32_nf 2
#define OPS_ospec_ccmpr_ge32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_ge32_nf 3
#define F_ospec_ccmpi_ge64 f_ccmp, x, ge, 1, 0, _
#define R_ospec_ccmpi_ge64 _
#define HR_ospec_ccmpi_ge64 0
#define K_ospec_ccmpi_ge64 1
#define OPS_ospec_ccmpi_ge64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ge64 3
#define F_ospec_ccmpi_ge64_nf f_ccmp, x, ge, 1, 1, _
#define R_ospec_ccmpi_ge64_nf _
#define HR_ospec_ccmpi_ge64_nf 0
#define K_ospec_ccmpi_ge64_nf 1
#define OPS_ospec_ccmpi_ge64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ge64_nf 3
#define F_ospec_ccmpi_ge32 f_ccmp, w, ge, 1, 0, _
#define R_ospec_ccmpi_ge32 _
#define HR_ospec_ccmpi_ge32 0
#define K_ospec_ccmpi_ge32 1
#define OPS_ospec_ccmpi_ge32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ge32 3
#define F_ospec_ccmpi_ge32_nf f_ccmp, w, ge, 1, 1, _
#define R_ospec_ccmpi_ge32_nf _
#define HR_ospec_ccmpi_ge32_nf 0
#define K_ospec_ccmpi_ge32_nf 1
#define OPS_ospec_ccmpi_ge32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_ge32_nf 3
#define F_ospec_csel_lt64 f_csel, csel, x, lt, 0, _
#define R_ospec_csel_lt64 12
#define HR_ospec_csel_lt64 1
#define K_ospec_csel_lt64 2
#define OPS_ospec_csel_lt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_lt64 3
#define F_ospec_csel_lt64_nf f_csel, csel, x, lt, 1, _
#define R_ospec_csel_lt64_nf 12
#define HR_ospec_csel_lt64_nf 1
#define K_ospec_csel_lt64_nf 2
#define OPS_ospec_csel_lt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_lt64_nf 3
#define F_ospec_csel_lt32 f_csel, csel, w, lt, 0, _
#define R_ospec_csel_lt32 12
#define HR_ospec_csel_lt32 1
#define K_ospec_csel_lt32 2
#define OPS_ospec_csel_lt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_lt32 3
#define F_ospec_csel_lt32_nf f_csel, csel, w, lt, 1, _
#define R_ospec_csel_lt32_nf 12
#define HR_ospec_csel_lt32_nf 1
#define K_ospec_csel_lt32_nf 2
#define OPS_ospec_csel_lt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_lt32_nf 3
#define F_ospec_csinc_lt64 f_csel, csinc, x, lt, 0, _
#define R_ospec_csinc_lt64 12
#define HR_ospec_csinc_lt64 1
#define K_ospec_csinc_lt64 2
#define OPS_ospec_csinc_lt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_lt64 3
#define F_ospec_csinc_lt64_nf f_csel, csinc, x, lt, 1, _
#define R_ospec_csinc_lt64_nf 12
#define HR_ospec_csinc_lt64_nf 1
#define K_ospec_csinc_lt64_nf 2
#define OPS_ospec_csinc_lt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_lt64_nf 3
#define F_ospec_csinc_lt32 f_csel, csinc, w, lt, 0, _
#define R_ospec_csinc_lt32 12
#define HR_ospec_csinc_lt32 1
#define K_ospec_csinc_lt32 2
#define OPS_ospec_csinc_lt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_lt32 3
#define F_ospec_csinc_lt32_nf f_csel, csinc, w, lt, 1, _
#define R_ospec_csinc_lt32_nf 12
#define HR_ospec_csinc_lt32_nf 1
#define K_ospec_csinc_lt32_nf 2
#define OPS_ospec_csinc_lt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_lt32_nf 3
#define F_ospec_csinv_lt64 f_csel, csinv, x, lt, 0, _
#define R_ospec_csinv_lt64 12
#define HR_ospec_csinv_lt64 1
#define K_ospec_csinv_lt64 2
#define OPS_ospec_csinv_lt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_lt64 3
#define F_ospec_csinv_lt64_nf f_csel, csinv, x, lt, 1, _
#define R_ospec_csinv_lt64_nf 12
#define HR_ospec_csinv_lt64_nf 1
#define K_ospec_csinv_lt64_nf 2
#define OPS_ospec_csinv_lt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_lt64_nf 3
#define F_ospec_csinv_lt32 f_csel, csinv, w, lt, 0, _
#define R_ospec_csinv_lt32 12
#define HR_ospec_csinv_lt32 1
#define K_ospec_csinv_lt32 2
#define OPS_ospec_csinv_lt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_lt32 3
#define F_ospec_csinv_lt32_nf f_csel, csinv, w, lt, 1, _
#define R_ospec_csinv_lt32_nf 12
#define HR_ospec_csinv_lt32_nf 1
#define K_ospec_csinv_lt32_nf 2
#define OPS_ospec_csinv_lt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_lt32_nf 3
#define F_ospec_csneg_lt64 f_csel, csneg, x, lt, 0, _
#define R_ospec_csneg_lt64 12
#define HR_ospec_csneg_lt64 1
#define K_ospec_csneg_lt64 2
#define OPS_ospec_csneg_lt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_lt64 3
#define F_ospec_csneg_lt64_nf f_csel, csneg, x, lt, 1, _
#define R_ospec_csneg_lt64_nf 12
#define HR_ospec_csneg_lt64_nf 1
#define K_ospec_csneg_lt64_nf 2
#define OPS_ospec_csneg_lt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_lt64_nf 3
#define F_ospec_csneg_lt32 f_csel, csneg, w, lt, 0, _
#define R_ospec_csneg_lt32 12
#define HR_ospec_csneg_lt32 1
#define K_ospec_csneg_lt32 2
#define OPS_ospec_csneg_lt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_lt32 3
#define F_ospec_csneg_lt32_nf f_csel, csneg, w, lt, 1, _
#define R_ospec_csneg_lt32_nf 12
#define HR_ospec_csneg_lt32_nf 1
#define K_ospec_csneg_lt32_nf 2
#define OPS_ospec_csneg_lt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_lt32_nf 3
#define F_ospec_ccmpr_lt64 f_ccmp, x, lt, 0, 0, _
#define R_ospec_ccmpr_lt64 _
#define HR_ospec_ccmpr_lt64 0
#define K_ospec_ccmpr_lt64 2
#define OPS_ospec_ccmpr_lt64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_lt64 3
#define F_ospec_ccmpr_lt64_nf f_ccmp, x, lt, 0, 1, _
#define R_ospec_ccmpr_lt64_nf _
#define HR_ospec_ccmpr_lt64_nf 0
#define K_ospec_ccmpr_lt64_nf 2
#define OPS_ospec_ccmpr_lt64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_lt64_nf 3
#define F_ospec_ccmpr_lt32 f_ccmp, w, lt, 0, 0, _
#define R_ospec_ccmpr_lt32 _
#define HR_ospec_ccmpr_lt32 0
#define K_ospec_ccmpr_lt32 2
#define OPS_ospec_ccmpr_lt32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_lt32 3
#define F_ospec_ccmpr_lt32_nf f_ccmp, w, lt, 0, 1, _
#define R_ospec_ccmpr_lt32_nf _
#define HR_ospec_ccmpr_lt32_nf 0
#define K_ospec_ccmpr_lt32_nf 2
#define OPS_ospec_ccmpr_lt32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_lt32_nf 3
#define F_ospec_ccmpi_lt64 f_ccmp, x, lt, 1, 0, _
#define R_ospec_ccmpi_lt64 _
#define HR_ospec_ccmpi_lt64 0
#define K_ospec_ccmpi_lt64 1
#define OPS_ospec_ccmpi_lt64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_lt64 3
#define F_ospec_ccmpi_lt64_nf f_ccmp, x, lt, 1, 1, _
#define R_ospec_ccmpi_lt64_nf _
#define HR_ospec_ccmpi_lt64_nf 0
#define K_ospec_ccmpi_lt64_nf 1
#define OPS_ospec_ccmpi_lt64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_lt64_nf 3
#define F_ospec_ccmpi_lt32 f_ccmp, w, lt, 1, 0, _
#define R_ospec_ccmpi_lt32 _
#define HR_ospec_ccmpi_lt32 0
#define K_ospec_ccmpi_lt32 1
#define OPS_ospec_ccmpi_lt32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_lt32 3
#define F_ospec_ccmpi_lt32_nf f_ccmp, w, lt, 1, 1, _
#define R_ospec_ccmpi_lt32_nf _
#define HR_ospec_ccmpi_lt32_nf 0
#define K_ospec_ccmpi_lt32_nf 1
#define OPS_ospec_ccmpi_lt32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_lt32_nf 3
#define F_ospec_csel_gt64 f_csel, csel, x, gt, 0, _
#define R_ospec_csel_gt64 12
#define HR_ospec_csel_gt64 1
#define K_ospec_csel_gt64 2
#define OPS_ospec_csel_gt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_gt64 3
#define F_ospec_csel_gt64_nf f_csel, csel, x, gt, 1, _
#define R_ospec_csel_gt64_nf 12
#define HR_ospec_csel_gt64_nf 1
#define K_ospec_csel_gt64_nf 2
#define OPS_ospec_csel_gt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_gt64_nf 3
#define F_ospec_csel_gt32 f_csel, csel, w, gt, 0, _
#define R_ospec_csel_gt32 12
#define HR_ospec_csel_gt32 1
#define K_ospec_csel_gt32 2
#define OPS_ospec_csel_gt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_gt32 3
#define F_ospec_csel_gt32_nf f_csel, csel, w, gt, 1, _
#define R_ospec_csel_gt32_nf 12
#define HR_ospec_csel_gt32_nf 1
#define K_ospec_csel_gt32_nf 2
#define OPS_ospec_csel_gt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_gt32_nf 3
#define F_ospec_csinc_gt64 f_csel, csinc, x, gt, 0, _
#define R_ospec_csinc_gt64 12
#define HR_ospec_csinc_gt64 1
#define K_ospec_csinc_gt64 2
#define OPS_ospec_csinc_gt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_gt64 3
#define F_ospec_csinc_gt64_nf f_csel, csinc, x, gt, 1, _
#define R_ospec_csinc_gt64_nf 12
#define HR_ospec_csinc_gt64_nf 1
#define K_ospec_csinc_gt64_nf 2
#define OPS_ospec_csinc_gt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_gt64_nf 3
#define F_ospec_csinc_gt32 f_csel, csinc, w, gt, 0, _
#define R_ospec_csinc_gt32 12
#define HR_ospec_csinc_gt32 1
#define K_ospec_csinc_gt32 2
#define OPS_ospec_csinc_gt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_gt32 3
#define F_ospec_csinc_gt32_nf f_csel, csinc, w, gt, 1, _
#define R_ospec_csinc_gt32_nf 12
#define HR_ospec_csinc_gt32_nf 1
#define K_ospec_csinc_gt32_nf 2
#define OPS_ospec_csinc_gt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_gt32_nf 3
#define F_ospec_csinv_gt64 f_csel, csinv, x, gt, 0, _
#define R_ospec_csinv_gt64 12
#define HR_ospec_csinv_gt64 1
#define K_ospec_csinv_gt64 2
#define OPS_ospec_csinv_gt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_gt64 3
#define F_ospec_csinv_gt64_nf f_csel, csinv, x, gt, 1, _
#define R_ospec_csinv_gt64_nf 12
#define HR_ospec_csinv_gt64_nf 1
#define K_ospec_csinv_gt64_nf 2
#define OPS_ospec_csinv_gt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_gt64_nf 3
#define F_ospec_csinv_gt32 f_csel, csinv, w, gt, 0, _
#define R_ospec_csinv_gt32 12
#define HR_ospec_csinv_gt32 1
#define K_ospec_csinv_gt32 2
#define OPS_ospec_csinv_gt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_gt32 3
#define F_ospec_csinv_gt32_nf f_csel, csinv, w, gt, 1, _
#define R_ospec_csinv_gt32_nf 12
#define HR_ospec_csinv_gt32_nf 1
#define K_ospec_csinv_gt32_nf 2
#define OPS_ospec_csinv_gt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_gt32_nf 3
#define F_ospec_csneg_gt64 f_csel, csneg, x, gt, 0, _
#define R_ospec_csneg_gt64 12
#define HR_ospec_csneg_gt64 1
#define K_ospec_csneg_gt64 2
#define OPS_ospec_csneg_gt64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_gt64 3
#define F_ospec_csneg_gt64_nf f_csel, csneg, x, gt, 1, _
#define R_ospec_csneg_gt64_nf 12
#define HR_ospec_csneg_gt64_nf 1
#define K_ospec_csneg_gt64_nf 2
#define OPS_ospec_csneg_gt64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_gt64_nf 3
#define F_ospec_csneg_gt32 f_csel, csneg, w, gt, 0, _
#define R_ospec_csneg_gt32 12
#define HR_ospec_csneg_gt32 1
#define K_ospec_csneg_gt32 2
#define OPS_ospec_csneg_gt32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_gt32 3
#define F_ospec_csneg_gt32_nf f_csel, csneg, w, gt, 1, _
#define R_ospec_csneg_gt32_nf 12
#define HR_ospec_csneg_gt32_nf 1
#define K_ospec_csneg_gt32_nf 2
#define OPS_ospec_csneg_gt32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_gt32_nf 3
#define F_ospec_ccmpr_gt64 f_ccmp, x, gt, 0, 0, _
#define R_ospec_ccmpr_gt64 _
#define HR_ospec_ccmpr_gt64 0
#define K_ospec_ccmpr_gt64 2
#define OPS_ospec_ccmpr_gt64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_gt64 3
#define F_ospec_ccmpr_gt64_nf f_ccmp, x, gt, 0, 1, _
#define R_ospec_ccmpr_gt64_nf _
#define HR_ospec_ccmpr_gt64_nf 0
#define K_ospec_ccmpr_gt64_nf 2
#define OPS_ospec_ccmpr_gt64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_gt64_nf 3
#define F_ospec_ccmpr_gt32 f_ccmp, w, gt, 0, 0, _
#define R_ospec_ccmpr_gt32 _
#define HR_ospec_ccmpr_gt32 0
#define K_ospec_ccmpr_gt32 2
#define OPS_ospec_ccmpr_gt32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_gt32 3
#define F_ospec_ccmpr_gt32_nf f_ccmp, w, gt, 0, 1, _
#define R_ospec_ccmpr_gt32_nf _
#define HR_ospec_ccmpr_gt32_nf 0
#define K_ospec_ccmpr_gt32_nf 2
#define OPS_ospec_ccmpr_gt32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_gt32_nf 3
#define F_ospec_ccmpi_gt64 f_ccmp, x, gt, 1, 0, _
#define R_ospec_ccmpi_gt64 _
#define HR_ospec_ccmpi_gt64 0
#define K_ospec_ccmpi_gt64 1
#define OPS_ospec_ccmpi_gt64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_gt64 3
#define F_ospec_ccmpi_gt64_nf f_ccmp, x, gt, 1, 1, _
#define R_ospec_ccmpi_gt64_nf _
#define HR_ospec_ccmpi_gt64_nf 0
#define K_ospec_ccmpi_gt64_nf 1
#define OPS_ospec_ccmpi_gt64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_gt64_nf 3
#define F_ospec_ccmpi_gt32 f_ccmp, w, gt, 1, 0, _
#define R_ospec_ccmpi_gt32 _
#define HR_ospec_ccmpi_gt32 0
#define K_ospec_ccmpi_gt32 1
#define OPS_ospec_ccmpi_gt32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_gt32 3
#define F_ospec_ccmpi_gt32_nf f_ccmp, w, gt, 1, 1, _
#define R_ospec_ccmpi_gt32_nf _
#define HR_ospec_ccmpi_gt32_nf 0
#define K_ospec_ccmpi_gt32_nf 1
#define OPS_ospec_ccmpi_gt32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_gt32_nf 3
#define F_ospec_csel_le64 f_csel, csel, x, le, 0, _
#define R_ospec_csel_le64 12
#define HR_ospec_csel_le64 1
#define K_ospec_csel_le64 2
#define OPS_ospec_csel_le64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_le64 3
#define F_ospec_csel_le64_nf f_csel, csel, x, le, 1, _
#define R_ospec_csel_le64_nf 12
#define HR_ospec_csel_le64_nf 1
#define K_ospec_csel_le64_nf 2
#define OPS_ospec_csel_le64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_le64_nf 3
#define F_ospec_csel_le32 f_csel, csel, w, le, 0, _
#define R_ospec_csel_le32 12
#define HR_ospec_csel_le32 1
#define K_ospec_csel_le32 2
#define OPS_ospec_csel_le32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_le32 3
#define F_ospec_csel_le32_nf f_csel, csel, w, le, 1, _
#define R_ospec_csel_le32_nf 12
#define HR_ospec_csel_le32_nf 1
#define K_ospec_csel_le32_nf 2
#define OPS_ospec_csel_le32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csel_le32_nf 3
#define F_ospec_csinc_le64 f_csel, csinc, x, le, 0, _
#define R_ospec_csinc_le64 12
#define HR_ospec_csinc_le64 1
#define K_ospec_csinc_le64 2
#define OPS_ospec_csinc_le64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_le64 3
#define F_ospec_csinc_le64_nf f_csel, csinc, x, le, 1, _
#define R_ospec_csinc_le64_nf 12
#define HR_ospec_csinc_le64_nf 1
#define K_ospec_csinc_le64_nf 2
#define OPS_ospec_csinc_le64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_le64_nf 3
#define F_ospec_csinc_le32 f_csel, csinc, w, le, 0, _
#define R_ospec_csinc_le32 12
#define HR_ospec_csinc_le32 1
#define K_ospec_csinc_le32 2
#define OPS_ospec_csinc_le32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_le32 3
#define F_ospec_csinc_le32_nf f_csel, csinc, w, le, 1, _
#define R_ospec_csinc_le32_nf 12
#define HR_ospec_csinc_le32_nf 1
#define K_ospec_csinc_le32_nf 2
#define OPS_ospec_csinc_le32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinc_le32_nf 3
#define F_ospec_csinv_le64 f_csel, csinv, x, le, 0, _
#define R_ospec_csinv_le64 12
#define HR_ospec_csinv_le64 1
#define K_ospec_csinv_le64 2
#define OPS_ospec_csinv_le64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_le64 3
#define F_ospec_csinv_le64_nf f_csel, csinv, x, le, 1, _
#define R_ospec_csinv_le64_nf 12
#define HR_ospec_csinv_le64_nf 1
#define K_ospec_csinv_le64_nf 2
#define OPS_ospec_csinv_le64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_le64_nf 3
#define F_ospec_csinv_le32 f_csel, csinv, w, le, 0, _
#define R_ospec_csinv_le32 12
#define HR_ospec_csinv_le32 1
#define K_ospec_csinv_le32 2
#define OPS_ospec_csinv_le32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_le32 3
#define F_ospec_csinv_le32_nf f_csel, csinv, w, le, 1, _
#define R_ospec_csinv_le32_nf 12
#define HR_ospec_csinv_le32_nf 1
#define K_ospec_csinv_le32_nf 2
#define OPS_ospec_csinv_le32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csinv_le32_nf 3
#define F_ospec_csneg_le64 f_csel, csneg, x, le, 0, _
#define R_ospec_csneg_le64 12
#define HR_ospec_csneg_le64 1
#define K_ospec_csneg_le64 2
#define OPS_ospec_csneg_le64 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_le64 3
#define F_ospec_csneg_le64_nf f_csel, csneg, x, le, 1, _
#define R_ospec_csneg_le64_nf 12
#define HR_ospec_csneg_le64_nf 1
#define K_ospec_csneg_le64_nf 2
#define OPS_ospec_csneg_le64_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_le64_nf 3
#define F_ospec_csneg_le32 f_csel, csneg, w, le, 0, _
#define R_ospec_csneg_le32 12
#define HR_ospec_csneg_le32 1
#define K_ospec_csneg_le32 2
#define OPS_ospec_csneg_le32 {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_le32 3
#define F_ospec_csneg_le32_nf f_csel, csneg, w, le, 1, _
#define R_ospec_csneg_le32_nf 12
#define HR_ospec_csneg_le32_nf 1
#define K_ospec_csneg_le32_nf 2
#define OPS_ospec_csneg_le32_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_ospec_csneg_le32_nf 3
#define F_ospec_ccmpr_le64 f_ccmp, x, le, 0, 0, _
#define R_ospec_ccmpr_le64 _
#define HR_ospec_ccmpr_le64 0
#define K_ospec_ccmpr_le64 2
#define OPS_ospec_ccmpr_le64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_le64 3
#define F_ospec_ccmpr_le64_nf f_ccmp, x, le, 0, 1, _
#define R_ospec_ccmpr_le64_nf _
#define HR_ospec_ccmpr_le64_nf 0
#define K_ospec_ccmpr_le64_nf 2
#define OPS_ospec_ccmpr_le64_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_le64_nf 3
#define F_ospec_ccmpr_le32 f_ccmp, w, le, 0, 0, _
#define R_ospec_ccmpr_le32 _
#define HR_ospec_ccmpr_le32 0
#define K_ospec_ccmpr_le32 2
#define OPS_ospec_ccmpr_le32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_le32 3
#define F_ospec_ccmpr_le32_nf f_ccmp, w, le, 0, 1, _
#define R_ospec_ccmpr_le32_nf _
#define HR_ospec_ccmpr_le32_nf 0
#define K_ospec_ccmpr_le32_nf 2
#define OPS_ospec_ccmpr_le32_nf {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_ccmpr_le32_nf 3
#define F_ospec_ccmpi_le64 f_ccmp, x, le, 1, 0, _
#define R_ospec_ccmpi_le64 _
#define HR_ospec_ccmpi_le64 0
#define K_ospec_ccmpi_le64 1
#define OPS_ospec_ccmpi_le64 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_le64 3
#define F_ospec_ccmpi_le64_nf f_ccmp, x, le, 1, 1, _
#define R_ospec_ccmpi_le64_nf _
#define HR_ospec_ccmpi_le64_nf 0
#define K_ospec_ccmpi_le64_nf 1
#define OPS_ospec_ccmpi_le64_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_le64_nf 3
#define F_ospec_ccmpi_le32 f_ccmp, w, le, 1, 0, _
#define R_ospec_ccmpi_le32 _
#define HR_ospec_ccmpi_le32 0
#define K_ospec_ccmpi_le32 1
#define OPS_ospec_ccmpi_le32 {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_le32 3
#define F_ospec_ccmpi_le32_nf f_ccmp, w, le, 1, 1, _
#define R_ospec_ccmpi_le32_nf _
#define HR_ospec_ccmpi_le32_nf 0
#define K_ospec_ccmpi_le32_nf 1
#define OPS_ospec_ccmpi_le32_nf {0, PAIR_OP_SLOT}
#define NP_ospec_ccmpi_le32_nf 3
#define F_ospec_cmpi64 f_cmp_imm, subs, x, _, _, _
#define R_ospec_cmpi64 _
#define HR_ospec_cmpi64 0
#define K_ospec_cmpi64 1
#define OPS_ospec_cmpi64 {0, PAIR_OP_SLOT}
#define NP_ospec_cmpi64 2
#define F_ospec_cmpi32 f_cmp_imm, subs, w, _, _, _
#define R_ospec_cmpi32 _
#define HR_ospec_cmpi32 0
#define K_ospec_cmpi32 1
#define OPS_ospec_cmpi32 {0, PAIR_OP_SLOT}
#define NP_ospec_cmpi32 2
#define F_ospec_cmni64 f_cmp_imm, adds, x, _, _, _
#define R_ospec_cmni64 _
#define HR_ospec_cmni64 0
#define K_ospec_cmni64 1
#define OPS_ospec_cmni64 {0, PAIR_OP_SLOT}
#define NP_ospec_cmni64 2
#define F_ospec_cmni32 f_cmp_imm, adds, w, _, _, _
#define R_ospec_cmni32 _
#define HR_ospec_cmni32 0
#define K_ospec_cmni32 1
#define OPS_ospec_cmni32 {0, PAIR_OP_SLOT}
#define NP_ospec_cmni32 2
#define F_ospec_cmpr64 f_cmp_reg, subs, x, _, _, _
#define R_ospec_cmpr64 _
#define HR_ospec_cmpr64 0
#define K_ospec_cmpr64 2
#define OPS_ospec_cmpr64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_cmpr64 2
#define F_ospec_cmpr32 f_cmp_reg, subs, w, _, _, _
#define R_ospec_cmpr32 _
#define HR_ospec_cmpr32 0
#define K_ospec_cmpr32 2
#define OPS_ospec_cmpr32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_cmpr32 2
#define F_ospec_cmnr64 f_cmp_reg, adds, x, _, _, _
#define R_ospec_cmnr64 _
#define HR_ospec_cmnr64 0
#define K_ospec_cmnr64 2
#define OPS_ospec_cmnr64 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_cmnr64 2
#define F_ospec_cmnr32 f_cmp_reg, adds, w, _, _, _
#define R_ospec_cmnr32 _
#define HR_ospec_cmnr32 0
#define K_ospec_cmnr32 2
#define OPS_ospec_cmnr32 {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_ospec_cmnr32 2
#define F_movk_fast f_movk, _, _, _, _, _
#define R_movk_fast 12
#define HR_movk_fast 1
#define K_movk_fast 1
#define OPS_movk_fast {0, PAIR_OP_SLOT}
#define NP_movk_fast 3
#define F_barrier f_barrier, _, _, _, _, _
#define R_barrier _
#define HR_barrier 0
#define K_barrier 0
#define OPS_barrier {0, PAIR_OP_NONE}
#define NP_barrier 0
#define F_load8_post f_load_wb, 8, ldrb, w17, 0, _
#define R_load8_post 17
#define HR_load8_post 1
#define K_load8_post 1
#define OPS_load8_post {1, PAIR_OP_SLOT}
#define NP_load8_post 4
#define F_load8_pre f_load_wb, 8, ldrb, w17, 1, _
#define R_load8_pre 17
#define HR_load8_pre 1
#define K_load8_pre 1
#define OPS_load8_pre {1, PAIR_OP_SLOT}
#define NP_load8_pre 4
#define F_load16_post f_load_wb, 16, ldrh, w17, 0, _
#define R_load16_post 17
#define HR_load16_post 1
#define K_load16_post 1
#define OPS_load16_post {1, PAIR_OP_SLOT}
#define NP_load16_post 4
#define F_load16_pre f_load_wb, 16, ldrh, w17, 1, _
#define R_load16_pre 17
#define HR_load16_pre 1
#define K_load16_pre 1
#define OPS_load16_pre {1, PAIR_OP_SLOT}
#define NP_load16_pre 4
#define F_load32_post f_load_wb, 32, ldr, w17, 0, _
#define R_load32_post 17
#define HR_load32_post 1
#define K_load32_post 1
#define OPS_load32_post {1, PAIR_OP_SLOT}
#define NP_load32_post 4
#define F_load32_pre f_load_wb, 32, ldr, w17, 1, _
#define R_load32_pre 17
#define HR_load32_pre 1
#define K_load32_pre 1
#define OPS_load32_pre {1, PAIR_OP_SLOT}
#define NP_load32_pre 4
#define F_load64_post f_load_wb, 64, ldr, x17, 0, _
#define R_load64_post 17
#define HR_load64_post 1
#define K_load64_post 1
#define OPS_load64_post {1, PAIR_OP_SLOT}
#define NP_load64_post 4
#define F_load64_pre f_load_wb, 64, ldr, x17, 1, _
#define R_load64_pre 17
#define HR_load64_pre 1
#define K_load64_pre 1
#define OPS_load64_pre {1, PAIR_OP_SLOT}
#define NP_load64_pre 4
#define F_loads8_32_post f_load_wb, 8, ldrsb, w17, 0, _
#define R_loads8_32_post 17
#define HR_loads8_32_post 1
#define K_loads8_32_post 1
#define OPS_loads8_32_post {1, PAIR_OP_SLOT}
#define NP_loads8_32_post 4
#define F_loads8_32_pre f_load_wb, 8, ldrsb, w17, 1, _
#define R_loads8_32_pre 17
#define HR_loads8_32_pre 1
#define K_loads8_32_pre 1
#define OPS_loads8_32_pre {1, PAIR_OP_SLOT}
#define NP_loads8_32_pre 4
#define F_loads8_64_post f_load_wb, 8, ldrsb, x17, 0, _
#define R_loads8_64_post 17
#define HR_loads8_64_post 1
#define K_loads8_64_post 1
#define OPS_loads8_64_post {1, PAIR_OP_SLOT}
#define NP_loads8_64_post 4
#define F_loads8_64_pre f_load_wb, 8, ldrsb, x17, 1, _
#define R_loads8_64_pre 17
#define HR_loads8_64_pre 1
#define K_loads8_64_pre 1
#define OPS_loads8_64_pre {1, PAIR_OP_SLOT}
#define NP_loads8_64_pre 4
#define F_loads16_32_post f_load_wb, 16, ldrsh, w17, 0, _
#define R_loads16_32_post 17
#define HR_loads16_32_post 1
#define K_loads16_32_post 1
#define OPS_loads16_32_post {1, PAIR_OP_SLOT}
#define NP_loads16_32_post 4
#define F_loads16_32_pre f_load_wb, 16, ldrsh, w17, 1, _
#define R_loads16_32_pre 17
#define HR_loads16_32_pre 1
#define K_loads16_32_pre 1
#define OPS_loads16_32_pre {1, PAIR_OP_SLOT}
#define NP_loads16_32_pre 4
#define F_loads16_64_post f_load_wb, 16, ldrsh, x17, 0, _
#define R_loads16_64_post 17
#define HR_loads16_64_post 1
#define K_loads16_64_post 1
#define OPS_loads16_64_post {1, PAIR_OP_SLOT}
#define NP_loads16_64_post 4
#define F_loads16_64_pre f_load_wb, 16, ldrsh, x17, 1, _
#define R_loads16_64_pre 17
#define HR_loads16_64_pre 1
#define K_loads16_64_pre 1
#define OPS_loads16_64_pre {1, PAIR_OP_SLOT}
#define NP_loads16_64_pre 4
#define F_loads32_64_post f_load_wb, 32, ldrsw, x17, 0, _
#define R_loads32_64_post 17
#define HR_loads32_64_post 1
#define K_loads32_64_post 1
#define OPS_loads32_64_post {1, PAIR_OP_SLOT}
#define NP_loads32_64_post 4
#define F_loads32_64_pre f_load_wb, 32, ldrsw, x17, 1, _
#define R_loads32_64_pre 17
#define HR_loads32_64_pre 1
#define K_loads32_64_pre 1
#define OPS_loads32_64_pre {1, PAIR_OP_SLOT}
#define NP_loads32_64_pre 4
#define F_store8_post f_store_wb, 8, strb, w17, 0, _
#define R_store8_post _
#define HR_store8_post 0
#define K_store8_post 2
#define OPS_store8_post {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_post 4
#define F_store8_pre f_store_wb, 8, strb, w17, 1, _
#define R_store8_pre _
#define HR_store8_pre 0
#define K_store8_pre 2
#define OPS_store8_pre {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store8_pre 4
#define F_store16_post f_store_wb, 16, strh, w17, 0, _
#define R_store16_post _
#define HR_store16_post 0
#define K_store16_post 2
#define OPS_store16_post {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_post 4
#define F_store16_pre f_store_wb, 16, strh, w17, 1, _
#define R_store16_pre _
#define HR_store16_pre 0
#define K_store16_pre 2
#define OPS_store16_pre {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store16_pre 4
#define F_store32_post f_store_wb, 32, str, w17, 0, _
#define R_store32_post _
#define HR_store32_post 0
#define K_store32_post 2
#define OPS_store32_post {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_post 4
#define F_store32_pre f_store_wb, 32, str, w17, 1, _
#define R_store32_pre _
#define HR_store32_pre 0
#define K_store32_pre 2
#define OPS_store32_pre {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store32_pre 4
#define F_store64_post f_store_wb, 64, str, x17, 0, _
#define R_store64_post _
#define HR_store64_post 0
#define K_store64_post 2
#define OPS_store64_post {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_post 4
#define F_store64_pre f_store_wb, 64, str, x17, 1, _
#define R_store64_pre _
#define HR_store64_pre 0
#define K_store64_pre 2
#define OPS_store64_pre {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_store64_pre 4
#define F_vload32_rxl f_vload_rx, 32, ldr, s30, 0, _
#define R_vload32_rxl 30
#define HR_vload32_rxl 1
#define K_vload32_rxl 2
#define OPS_vload32_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload32_rxl 5
#define F_vload32_rxs f_vload_rx, 32, ldr, s30, 1, _
#define R_vload32_rxs 30
#define HR_vload32_rxs 1
#define K_vload32_rxs 2
#define OPS_vload32_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload32_rxs 5
#define F_vload32_rxu f_vload_rx, 32, ldr, s30, 2, _
#define R_vload32_rxu 30
#define HR_vload32_rxu 1
#define K_vload32_rxu 2
#define OPS_vload32_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload32_rxu 5
#define F_vload64_rxl f_vload_rx, 64, ldr, d30, 0, _
#define R_vload64_rxl 30
#define HR_vload64_rxl 1
#define K_vload64_rxl 2
#define OPS_vload64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload64_rxl 5
#define F_vload64_rxs f_vload_rx, 64, ldr, d30, 1, _
#define R_vload64_rxs 30
#define HR_vload64_rxs 1
#define K_vload64_rxs 2
#define OPS_vload64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload64_rxs 5
#define F_vload64_rxu f_vload_rx, 64, ldr, d30, 2, _
#define R_vload64_rxu 30
#define HR_vload64_rxu 1
#define K_vload64_rxu 2
#define OPS_vload64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload64_rxu 5
#define F_vload128_rxl f_vload_rx, 128, ldr, q30, 0, _
#define R_vload128_rxl 30
#define HR_vload128_rxl 1
#define K_vload128_rxl 2
#define OPS_vload128_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload128_rxl 5
#define F_vload128_rxs f_vload_rx, 128, ldr, q30, 1, _
#define R_vload128_rxs 30
#define HR_vload128_rxs 1
#define K_vload128_rxs 2
#define OPS_vload128_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload128_rxs 5
#define F_vload128_rxu f_vload_rx, 128, ldr, q30, 2, _
#define R_vload128_rxu 30
#define HR_vload128_rxu 1
#define K_vload128_rxu 2
#define OPS_vload128_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vload128_rxu 5
#define F_vstore32_rxl f_vstore_rx, 32, str, s31, 0, _
#define R_vstore32_rxl _
#define HR_vstore32_rxl 0
#define K_vstore32_rxl 2
#define OPS_vstore32_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore32_rxl 5
#define F_vstore32_rxs f_vstore_rx, 32, str, s31, 1, _
#define R_vstore32_rxs _
#define HR_vstore32_rxs 0
#define K_vstore32_rxs 2
#define OPS_vstore32_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore32_rxs 5
#define F_vstore32_rxu f_vstore_rx, 32, str, s31, 2, _
#define R_vstore32_rxu _
#define HR_vstore32_rxu 0
#define K_vstore32_rxu 2
#define OPS_vstore32_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore32_rxu 5
#define F_vstore64_rxl f_vstore_rx, 64, str, d31, 0, _
#define R_vstore64_rxl _
#define HR_vstore64_rxl 0
#define K_vstore64_rxl 2
#define OPS_vstore64_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore64_rxl 5
#define F_vstore64_rxs f_vstore_rx, 64, str, d31, 1, _
#define R_vstore64_rxs _
#define HR_vstore64_rxs 0
#define K_vstore64_rxs 2
#define OPS_vstore64_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore64_rxs 5
#define F_vstore64_rxu f_vstore_rx, 64, str, d31, 2, _
#define R_vstore64_rxu _
#define HR_vstore64_rxu 0
#define K_vstore64_rxu 2
#define OPS_vstore64_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore64_rxu 5
#define F_vstore128_rxl f_vstore_rx, 128, str, q31, 0, _
#define R_vstore128_rxl _
#define HR_vstore128_rxl 0
#define K_vstore128_rxl 2
#define OPS_vstore128_rxl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore128_rxl 5
#define F_vstore128_rxs f_vstore_rx, 128, str, q31, 1, _
#define R_vstore128_rxs _
#define HR_vstore128_rxs 0
#define K_vstore128_rxs 2
#define OPS_vstore128_rxs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore128_rxs 5
#define F_vstore128_rxu f_vstore_rx, 128, str, q31, 2, _
#define R_vstore128_rxu _
#define HR_vstore128_rxu 0
#define K_vstore128_rxu 2
#define OPS_vstore128_rxu {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_vstore128_rxu 5
#define F_rmw_addi_fast64 f_rmw, 64, add, x, _, _
#define R_rmw_addi_fast64 17
#define HR_rmw_addi_fast64 1
#define K_rmw_addi_fast64 0
#define OPS_rmw_addi_fast64 {0, PAIR_OP_NONE}
#define NP_rmw_addi_fast64 5
#define F_rmw_subi_fast64 f_rmw, 64, sub, x, _, _
#define R_rmw_subi_fast64 17
#define HR_rmw_subi_fast64 1
#define K_rmw_subi_fast64 0
#define OPS_rmw_subi_fast64 {0, PAIR_OP_NONE}
#define NP_rmw_subi_fast64 5
#define F_rmw_addi_fast32 f_rmw, 32, add, w, _, _
#define R_rmw_addi_fast32 17
#define HR_rmw_addi_fast32 1
#define K_rmw_addi_fast32 0
#define OPS_rmw_addi_fast32 {0, PAIR_OP_NONE}
#define NP_rmw_addi_fast32 5
#define F_rmw_subi_fast32 f_rmw, 32, sub, w, _, _
#define R_rmw_subi_fast32 17
#define HR_rmw_subi_fast32 1
#define K_rmw_subi_fast32 0
#define OPS_rmw_subi_fast32 {0, PAIR_OP_NONE}
#define NP_rmw_subi_fast32 5
#define F_vload32_fast f_vload, 32, ldr, s30, _, _
#define R_vload32_fast 30
#define HR_vload32_fast 1
#define K_vload32_fast 1
#define OPS_vload32_fast {1, PAIR_OP_SLOT}
#define NP_vload32_fast 4
#define F_vload64_fast f_vload, 64, ldr, d30, _, _
#define R_vload64_fast 30
#define HR_vload64_fast 1
#define K_vload64_fast 1
#define OPS_vload64_fast {1, PAIR_OP_SLOT}
#define NP_vload64_fast 4
#define F_vload128_fast f_vload, 128, ldr, q30, _, _
#define R_vload128_fast 30
#define HR_vload128_fast 1
#define K_vload128_fast 1
#define OPS_vload128_fast {1, PAIR_OP_SLOT}
#define NP_vload128_fast 4
#define F_vstore32_fast f_vstore, 32, str, s31, _, _
#define R_vstore32_fast _
#define HR_vstore32_fast 0
#define K_vstore32_fast 1
#define OPS_vstore32_fast {1, PAIR_OP_SLOT}
#define NP_vstore32_fast 4
#define F_vstore64_fast f_vstore, 64, str, d31, _, _
#define R_vstore64_fast _
#define HR_vstore64_fast 0
#define K_vstore64_fast 1
#define OPS_vstore64_fast {1, PAIR_OP_SLOT}
#define NP_vstore64_fast 4
#define F_vstore128_fast f_vstore, 128, str, q31, _, _
#define R_vstore128_fast _
#define HR_vstore128_fast 0
#define K_vstore128_fast 1
#define OPS_vstore128_fast {1, PAIR_OP_SLOT}
#define NP_vstore128_fast 4
#define F_fmul_s f_fp2, fmul, s, _, _, _
#define R_fmul_s 30
#define HR_fmul_s 1
#define K_fmul_s 2
#define OPS_fmul_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmul_s 3
#define F_fmul_d f_fp2, fmul, d, _, _, _
#define R_fmul_d 30
#define HR_fmul_d 1
#define K_fmul_d 2
#define OPS_fmul_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmul_d 3
#define F_fdiv_s f_fp2, fdiv, s, _, _, _
#define R_fdiv_s 30
#define HR_fdiv_s 1
#define K_fdiv_s 2
#define OPS_fdiv_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fdiv_s 3
#define F_fdiv_d f_fp2, fdiv, d, _, _, _
#define R_fdiv_d 30
#define HR_fdiv_d 1
#define K_fdiv_d 2
#define OPS_fdiv_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fdiv_d 3
#define F_fadd_s f_fp2, fadd, s, _, _, _
#define R_fadd_s 30
#define HR_fadd_s 1
#define K_fadd_s 2
#define OPS_fadd_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fadd_s 3
#define F_fadd_d f_fp2, fadd, d, _, _, _
#define R_fadd_d 30
#define HR_fadd_d 1
#define K_fadd_d 2
#define OPS_fadd_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fadd_d 3
#define F_fsub_s f_fp2, fsub, s, _, _, _
#define R_fsub_s 30
#define HR_fsub_s 1
#define K_fsub_s 2
#define OPS_fsub_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fsub_s 3
#define F_fsub_d f_fp2, fsub, d, _, _, _
#define R_fsub_d 30
#define HR_fsub_d 1
#define K_fsub_d 2
#define OPS_fsub_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fsub_d 3
#define F_fmax_s f_fp2, fmax, s, _, _, _
#define R_fmax_s 30
#define HR_fmax_s 1
#define K_fmax_s 2
#define OPS_fmax_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmax_s 3
#define F_fmax_d f_fp2, fmax, d, _, _, _
#define R_fmax_d 30
#define HR_fmax_d 1
#define K_fmax_d 2
#define OPS_fmax_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmax_d 3
#define F_fmin_s f_fp2, fmin, s, _, _, _
#define R_fmin_s 30
#define HR_fmin_s 1
#define K_fmin_s 2
#define OPS_fmin_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmin_s 3
#define F_fmin_d f_fp2, fmin, d, _, _, _
#define R_fmin_d 30
#define HR_fmin_d 1
#define K_fmin_d 2
#define OPS_fmin_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmin_d 3
#define F_fmaxnm_s f_fp2, fmaxnm, s, _, _, _
#define R_fmaxnm_s 30
#define HR_fmaxnm_s 1
#define K_fmaxnm_s 2
#define OPS_fmaxnm_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmaxnm_s 3
#define F_fmaxnm_d f_fp2, fmaxnm, d, _, _, _
#define R_fmaxnm_d 30
#define HR_fmaxnm_d 1
#define K_fmaxnm_d 2
#define OPS_fmaxnm_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fmaxnm_d 3
#define F_fminnm_s f_fp2, fminnm, s, _, _, _
#define R_fminnm_s 30
#define HR_fminnm_s 1
#define K_fminnm_s 2
#define OPS_fminnm_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fminnm_s 3
#define F_fminnm_d f_fp2, fminnm, d, _, _, _
#define R_fminnm_d 30
#define HR_fminnm_d 1
#define K_fminnm_d 2
#define OPS_fminnm_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fminnm_d 3
#define F_fnmul_s f_fp2, fnmul, s, _, _, _
#define R_fnmul_s 30
#define HR_fnmul_s 1
#define K_fnmul_s 2
#define OPS_fnmul_s {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fnmul_s 3
#define F_fnmul_d f_fp2, fnmul, d, _, _, _
#define R_fnmul_d 30
#define HR_fnmul_d 1
#define K_fnmul_d 2
#define OPS_fnmul_d {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fnmul_d 3
#define F_fmov_s f_fp1, fmov, s30, s30, _, _
#define R_fmov_s 30
#define HR_fmov_s 1
#define K_fmov_s 1
#define OPS_fmov_s {1, PAIR_OP_SLOT}
#define NP_fmov_s 2
#define F_fmov_d f_fp1, fmov, d30, d30, _, _
#define R_fmov_d 30
#define HR_fmov_d 1
#define K_fmov_d 1
#define OPS_fmov_d {1, PAIR_OP_SLOT}
#define NP_fmov_d 2
#define F_fabs_s f_fp1, fabs, s30, s30, _, _
#define R_fabs_s 30
#define HR_fabs_s 1
#define K_fabs_s 1
#define OPS_fabs_s {1, PAIR_OP_SLOT}
#define NP_fabs_s 2
#define F_fabs_d f_fp1, fabs, d30, d30, _, _
#define R_fabs_d 30
#define HR_fabs_d 1
#define K_fabs_d 1
#define OPS_fabs_d {1, PAIR_OP_SLOT}
#define NP_fabs_d 2
#define F_fneg_s f_fp1, fneg, s30, s30, _, _
#define R_fneg_s 30
#define HR_fneg_s 1
#define K_fneg_s 1
#define OPS_fneg_s {1, PAIR_OP_SLOT}
#define NP_fneg_s 2
#define F_fneg_d f_fp1, fneg, d30, d30, _, _
#define R_fneg_d 30
#define HR_fneg_d 1
#define K_fneg_d 1
#define OPS_fneg_d {1, PAIR_OP_SLOT}
#define NP_fneg_d 2
#define F_fsqrt_s f_fp1, fsqrt, s30, s30, _, _
#define R_fsqrt_s 30
#define HR_fsqrt_s 1
#define K_fsqrt_s 1
#define OPS_fsqrt_s {1, PAIR_OP_SLOT}
#define NP_fsqrt_s 2
#define F_fsqrt_d f_fp1, fsqrt, d30, d30, _, _
#define R_fsqrt_d 30
#define HR_fsqrt_d 1
#define K_fsqrt_d 1
#define OPS_fsqrt_d {1, PAIR_OP_SLOT}
#define NP_fsqrt_d 2
#define F_fcvt_sd f_fp1, fcvt, d30, s30, _, _
#define R_fcvt_sd 30
#define HR_fcvt_sd 1
#define K_fcvt_sd 1
#define OPS_fcvt_sd {1, PAIR_OP_SLOT}
#define NP_fcvt_sd 2
#define F_fcvt_ds f_fp1, fcvt, s30, d30, _, _
#define R_fcvt_ds 30
#define HR_fcvt_ds 1
#define K_fcvt_ds 1
#define OPS_fcvt_ds {1, PAIR_OP_SLOT}
#define NP_fcvt_ds 2
#define F_fcvt_sh f_fp1, fcvt, h30, s30, _, _
#define R_fcvt_sh 30
#define HR_fcvt_sh 1
#define K_fcvt_sh 1
#define OPS_fcvt_sh {1, PAIR_OP_SLOT}
#define NP_fcvt_sh 2
#define F_fcvt_hs f_fp1, fcvt, s30, h30, _, _
#define R_fcvt_hs 30
#define HR_fcvt_hs 1
#define K_fcvt_hs 1
#define OPS_fcvt_hs {1, PAIR_OP_SLOT}
#define NP_fcvt_hs 2
#define F_fcvt_dh f_fp1, fcvt, h30, d30, _, _
#define R_fcvt_dh 30
#define HR_fcvt_dh 1
#define K_fcvt_dh 1
#define OPS_fcvt_dh {1, PAIR_OP_SLOT}
#define NP_fcvt_dh 2
#define F_fcvt_hd f_fp1, fcvt, d30, h30, _, _
#define R_fcvt_hd 30
#define HR_fcvt_hd 1
#define K_fcvt_hd 1
#define OPS_fcvt_hd {1, PAIR_OP_SLOT}
#define NP_fcvt_hd 2
#define F_frintz_s f_fp1, frintz, s30, s30, _, _
#define R_frintz_s 30
#define HR_frintz_s 1
#define K_frintz_s 1
#define OPS_frintz_s {1, PAIR_OP_SLOT}
#define NP_frintz_s 2
#define F_frintz_d f_fp1, frintz, d30, d30, _, _
#define R_frintz_d 30
#define HR_frintz_d 1
#define K_frintz_d 1
#define OPS_frintz_d {1, PAIR_OP_SLOT}
#define NP_frintz_d 2
#define F_frintn_s f_fp1, frintn, s30, s30, _, _
#define R_frintn_s 30
#define HR_frintn_s 1
#define K_frintn_s 1
#define OPS_frintn_s {1, PAIR_OP_SLOT}
#define NP_frintn_s 2
#define F_frintn_d f_fp1, frintn, d30, d30, _, _
#define R_frintn_d 30
#define HR_frintn_d 1
#define K_frintn_d 1
#define OPS_frintn_d {1, PAIR_OP_SLOT}
#define NP_frintn_d 2
#define F_frintm_s f_fp1, frintm, s30, s30, _, _
#define R_frintm_s 30
#define HR_frintm_s 1
#define K_frintm_s 1
#define OPS_frintm_s {1, PAIR_OP_SLOT}
#define NP_frintm_s 2
#define F_frintm_d f_fp1, frintm, d30, d30, _, _
#define R_frintm_d 30
#define HR_frintm_d 1
#define K_frintm_d 1
#define OPS_frintm_d {1, PAIR_OP_SLOT}
#define NP_frintm_d 2
#define F_frintp_s f_fp1, frintp, s30, s30, _, _
#define R_frintp_s 30
#define HR_frintp_s 1
#define K_frintp_s 1
#define OPS_frintp_s {1, PAIR_OP_SLOT}
#define NP_frintp_s 2
#define F_frintp_d f_fp1, frintp, d30, d30, _, _
#define R_frintp_d 30
#define HR_frintp_d 1
#define K_frintp_d 1
#define OPS_frintp_d {1, PAIR_OP_SLOT}
#define NP_frintp_d 2
#define F_frinta_s f_fp1, frinta, s30, s30, _, _
#define R_frinta_s 30
#define HR_frinta_s 1
#define K_frinta_s 1
#define OPS_frinta_s {1, PAIR_OP_SLOT}
#define NP_frinta_s 2
#define F_frinta_d f_fp1, frinta, d30, d30, _, _
#define R_frinta_d 30
#define HR_frinta_d 1
#define K_frinta_d 1
#define OPS_frinta_d {1, PAIR_OP_SLOT}
#define NP_frinta_d 2
#define F_frintx_s f_fp1, frintx, s30, s30, _, _
#define R_frintx_s 30
#define HR_frintx_s 1
#define K_frintx_s 1
#define OPS_frintx_s {1, PAIR_OP_SLOT}
#define NP_frintx_s 2
#define F_frintx_d f_fp1, frintx, d30, d30, _, _
#define R_frintx_d 30
#define HR_frintx_d 1
#define K_frintx_d 1
#define OPS_frintx_d {1, PAIR_OP_SLOT}
#define NP_frintx_d 2
#define F_frinti_s f_fp1, frinti, s30, s30, _, _
#define R_frinti_s 30
#define HR_frinti_s 1
#define K_frinti_s 1
#define OPS_frinti_s {1, PAIR_OP_SLOT}
#define NP_frinti_s 2
#define F_frinti_d f_fp1, frinti, d30, d30, _, _
#define R_frinti_d 30
#define HR_frinti_d 1
#define K_frinti_d 1
#define OPS_frinti_d {1, PAIR_OP_SLOT}
#define NP_frinti_d 2
#define F_fcmp_s f_fcmp, fcmp, s, 0, _, _
#define R_fcmp_s _
#define HR_fcmp_s 0
#define K_fcmp_s 2
#define OPS_fcmp_s {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_fcmp_s 2
#define F_fcmp_d f_fcmp, fcmp, d, 0, _, _
#define R_fcmp_d _
#define HR_fcmp_d 0
#define K_fcmp_d 2
#define OPS_fcmp_d {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_fcmp_d 2
#define F_fcmpz_s f_fcmp, fcmp, s, 1, _, _
#define R_fcmpz_s _
#define HR_fcmpz_s 0
#define K_fcmpz_s 1
#define OPS_fcmpz_s {0, PAIR_OP_SLOT}
#define NP_fcmpz_s 2
#define F_fcmpz_d f_fcmp, fcmp, d, 1, _, _
#define R_fcmpz_d _
#define HR_fcmpz_d 0
#define K_fcmpz_d 1
#define OPS_fcmpz_d {0, PAIR_OP_SLOT}
#define NP_fcmpz_d 2
#define F_fcmpe_s f_fcmp, fcmpe, s, 0, _, _
#define R_fcmpe_s _
#define HR_fcmpe_s 0
#define K_fcmpe_s 2
#define OPS_fcmpe_s {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_fcmpe_s 2
#define F_fcmpe_d f_fcmp, fcmpe, d, 0, _, _
#define R_fcmpe_d _
#define HR_fcmpe_d 0
#define K_fcmpe_d 2
#define OPS_fcmpe_d {0, PAIR_OP_SLOT}, {1, PAIR_OP_SLOT}
#define NP_fcmpe_d 2
#define F_fcmpez_s f_fcmp, fcmpe, s, 1, _, _
#define R_fcmpez_s _
#define HR_fcmpez_s 0
#define K_fcmpez_s 1
#define OPS_fcmpez_s {0, PAIR_OP_SLOT}
#define NP_fcmpez_s 2
#define F_fcmpez_d f_fcmp, fcmpe, d, 1, _, _
#define R_fcmpez_d _
#define HR_fcmpez_d 0
#define K_fcmpez_d 1
#define OPS_fcmpez_d {0, PAIR_OP_SLOT}
#define NP_fcmpez_d 2
#define F_fspec_fcsel_s_eq f_fcsel, s, eq, 0, _, _
#define R_fspec_fcsel_s_eq 30
#define HR_fspec_fcsel_s_eq 1
#define K_fspec_fcsel_s_eq 2
#define OPS_fspec_fcsel_s_eq {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_eq 3
#define F_fspec_fcsel_s_eq_nf f_fcsel, s, eq, 1, _, _
#define R_fspec_fcsel_s_eq_nf 30
#define HR_fspec_fcsel_s_eq_nf 1
#define K_fspec_fcsel_s_eq_nf 2
#define OPS_fspec_fcsel_s_eq_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_eq_nf 3
#define F_fspec_fcsel_d_eq f_fcsel, d, eq, 0, _, _
#define R_fspec_fcsel_d_eq 30
#define HR_fspec_fcsel_d_eq 1
#define K_fspec_fcsel_d_eq 2
#define OPS_fspec_fcsel_d_eq {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_eq 3
#define F_fspec_fcsel_d_eq_nf f_fcsel, d, eq, 1, _, _
#define R_fspec_fcsel_d_eq_nf 30
#define HR_fspec_fcsel_d_eq_nf 1
#define K_fspec_fcsel_d_eq_nf 2
#define OPS_fspec_fcsel_d_eq_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_eq_nf 3
#define F_fspec_fcsel_s_ne f_fcsel, s, ne, 0, _, _
#define R_fspec_fcsel_s_ne 30
#define HR_fspec_fcsel_s_ne 1
#define K_fspec_fcsel_s_ne 2
#define OPS_fspec_fcsel_s_ne {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ne 3
#define F_fspec_fcsel_s_ne_nf f_fcsel, s, ne, 1, _, _
#define R_fspec_fcsel_s_ne_nf 30
#define HR_fspec_fcsel_s_ne_nf 1
#define K_fspec_fcsel_s_ne_nf 2
#define OPS_fspec_fcsel_s_ne_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ne_nf 3
#define F_fspec_fcsel_d_ne f_fcsel, d, ne, 0, _, _
#define R_fspec_fcsel_d_ne 30
#define HR_fspec_fcsel_d_ne 1
#define K_fspec_fcsel_d_ne 2
#define OPS_fspec_fcsel_d_ne {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ne 3
#define F_fspec_fcsel_d_ne_nf f_fcsel, d, ne, 1, _, _
#define R_fspec_fcsel_d_ne_nf 30
#define HR_fspec_fcsel_d_ne_nf 1
#define K_fspec_fcsel_d_ne_nf 2
#define OPS_fspec_fcsel_d_ne_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ne_nf 3
#define F_fspec_fcsel_s_cs f_fcsel, s, cs, 0, _, _
#define R_fspec_fcsel_s_cs 30
#define HR_fspec_fcsel_s_cs 1
#define K_fspec_fcsel_s_cs 2
#define OPS_fspec_fcsel_s_cs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_cs 3
#define F_fspec_fcsel_s_cs_nf f_fcsel, s, cs, 1, _, _
#define R_fspec_fcsel_s_cs_nf 30
#define HR_fspec_fcsel_s_cs_nf 1
#define K_fspec_fcsel_s_cs_nf 2
#define OPS_fspec_fcsel_s_cs_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_cs_nf 3
#define F_fspec_fcsel_d_cs f_fcsel, d, cs, 0, _, _
#define R_fspec_fcsel_d_cs 30
#define HR_fspec_fcsel_d_cs 1
#define K_fspec_fcsel_d_cs 2
#define OPS_fspec_fcsel_d_cs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_cs 3
#define F_fspec_fcsel_d_cs_nf f_fcsel, d, cs, 1, _, _
#define R_fspec_fcsel_d_cs_nf 30
#define HR_fspec_fcsel_d_cs_nf 1
#define K_fspec_fcsel_d_cs_nf 2
#define OPS_fspec_fcsel_d_cs_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_cs_nf 3
#define F_fspec_fcsel_s_cc f_fcsel, s, cc, 0, _, _
#define R_fspec_fcsel_s_cc 30
#define HR_fspec_fcsel_s_cc 1
#define K_fspec_fcsel_s_cc 2
#define OPS_fspec_fcsel_s_cc {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_cc 3
#define F_fspec_fcsel_s_cc_nf f_fcsel, s, cc, 1, _, _
#define R_fspec_fcsel_s_cc_nf 30
#define HR_fspec_fcsel_s_cc_nf 1
#define K_fspec_fcsel_s_cc_nf 2
#define OPS_fspec_fcsel_s_cc_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_cc_nf 3
#define F_fspec_fcsel_d_cc f_fcsel, d, cc, 0, _, _
#define R_fspec_fcsel_d_cc 30
#define HR_fspec_fcsel_d_cc 1
#define K_fspec_fcsel_d_cc 2
#define OPS_fspec_fcsel_d_cc {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_cc 3
#define F_fspec_fcsel_d_cc_nf f_fcsel, d, cc, 1, _, _
#define R_fspec_fcsel_d_cc_nf 30
#define HR_fspec_fcsel_d_cc_nf 1
#define K_fspec_fcsel_d_cc_nf 2
#define OPS_fspec_fcsel_d_cc_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_cc_nf 3
#define F_fspec_fcsel_s_mi f_fcsel, s, mi, 0, _, _
#define R_fspec_fcsel_s_mi 30
#define HR_fspec_fcsel_s_mi 1
#define K_fspec_fcsel_s_mi 2
#define OPS_fspec_fcsel_s_mi {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_mi 3
#define F_fspec_fcsel_s_mi_nf f_fcsel, s, mi, 1, _, _
#define R_fspec_fcsel_s_mi_nf 30
#define HR_fspec_fcsel_s_mi_nf 1
#define K_fspec_fcsel_s_mi_nf 2
#define OPS_fspec_fcsel_s_mi_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_mi_nf 3
#define F_fspec_fcsel_d_mi f_fcsel, d, mi, 0, _, _
#define R_fspec_fcsel_d_mi 30
#define HR_fspec_fcsel_d_mi 1
#define K_fspec_fcsel_d_mi 2
#define OPS_fspec_fcsel_d_mi {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_mi 3
#define F_fspec_fcsel_d_mi_nf f_fcsel, d, mi, 1, _, _
#define R_fspec_fcsel_d_mi_nf 30
#define HR_fspec_fcsel_d_mi_nf 1
#define K_fspec_fcsel_d_mi_nf 2
#define OPS_fspec_fcsel_d_mi_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_mi_nf 3
#define F_fspec_fcsel_s_pl f_fcsel, s, pl, 0, _, _
#define R_fspec_fcsel_s_pl 30
#define HR_fspec_fcsel_s_pl 1
#define K_fspec_fcsel_s_pl 2
#define OPS_fspec_fcsel_s_pl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_pl 3
#define F_fspec_fcsel_s_pl_nf f_fcsel, s, pl, 1, _, _
#define R_fspec_fcsel_s_pl_nf 30
#define HR_fspec_fcsel_s_pl_nf 1
#define K_fspec_fcsel_s_pl_nf 2
#define OPS_fspec_fcsel_s_pl_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_pl_nf 3
#define F_fspec_fcsel_d_pl f_fcsel, d, pl, 0, _, _
#define R_fspec_fcsel_d_pl 30
#define HR_fspec_fcsel_d_pl 1
#define K_fspec_fcsel_d_pl 2
#define OPS_fspec_fcsel_d_pl {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_pl 3
#define F_fspec_fcsel_d_pl_nf f_fcsel, d, pl, 1, _, _
#define R_fspec_fcsel_d_pl_nf 30
#define HR_fspec_fcsel_d_pl_nf 1
#define K_fspec_fcsel_d_pl_nf 2
#define OPS_fspec_fcsel_d_pl_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_pl_nf 3
#define F_fspec_fcsel_s_vs f_fcsel, s, vs, 0, _, _
#define R_fspec_fcsel_s_vs 30
#define HR_fspec_fcsel_s_vs 1
#define K_fspec_fcsel_s_vs 2
#define OPS_fspec_fcsel_s_vs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_vs 3
#define F_fspec_fcsel_s_vs_nf f_fcsel, s, vs, 1, _, _
#define R_fspec_fcsel_s_vs_nf 30
#define HR_fspec_fcsel_s_vs_nf 1
#define K_fspec_fcsel_s_vs_nf 2
#define OPS_fspec_fcsel_s_vs_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_vs_nf 3
#define F_fspec_fcsel_d_vs f_fcsel, d, vs, 0, _, _
#define R_fspec_fcsel_d_vs 30
#define HR_fspec_fcsel_d_vs 1
#define K_fspec_fcsel_d_vs 2
#define OPS_fspec_fcsel_d_vs {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_vs 3
#define F_fspec_fcsel_d_vs_nf f_fcsel, d, vs, 1, _, _
#define R_fspec_fcsel_d_vs_nf 30
#define HR_fspec_fcsel_d_vs_nf 1
#define K_fspec_fcsel_d_vs_nf 2
#define OPS_fspec_fcsel_d_vs_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_vs_nf 3
#define F_fspec_fcsel_s_vc f_fcsel, s, vc, 0, _, _
#define R_fspec_fcsel_s_vc 30
#define HR_fspec_fcsel_s_vc 1
#define K_fspec_fcsel_s_vc 2
#define OPS_fspec_fcsel_s_vc {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_vc 3
#define F_fspec_fcsel_s_vc_nf f_fcsel, s, vc, 1, _, _
#define R_fspec_fcsel_s_vc_nf 30
#define HR_fspec_fcsel_s_vc_nf 1
#define K_fspec_fcsel_s_vc_nf 2
#define OPS_fspec_fcsel_s_vc_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_vc_nf 3
#define F_fspec_fcsel_d_vc f_fcsel, d, vc, 0, _, _
#define R_fspec_fcsel_d_vc 30
#define HR_fspec_fcsel_d_vc 1
#define K_fspec_fcsel_d_vc 2
#define OPS_fspec_fcsel_d_vc {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_vc 3
#define F_fspec_fcsel_d_vc_nf f_fcsel, d, vc, 1, _, _
#define R_fspec_fcsel_d_vc_nf 30
#define HR_fspec_fcsel_d_vc_nf 1
#define K_fspec_fcsel_d_vc_nf 2
#define OPS_fspec_fcsel_d_vc_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_vc_nf 3
#define F_fspec_fcsel_s_hi f_fcsel, s, hi, 0, _, _
#define R_fspec_fcsel_s_hi 30
#define HR_fspec_fcsel_s_hi 1
#define K_fspec_fcsel_s_hi 2
#define OPS_fspec_fcsel_s_hi {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_hi 3
#define F_fspec_fcsel_s_hi_nf f_fcsel, s, hi, 1, _, _
#define R_fspec_fcsel_s_hi_nf 30
#define HR_fspec_fcsel_s_hi_nf 1
#define K_fspec_fcsel_s_hi_nf 2
#define OPS_fspec_fcsel_s_hi_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_hi_nf 3
#define F_fspec_fcsel_d_hi f_fcsel, d, hi, 0, _, _
#define R_fspec_fcsel_d_hi 30
#define HR_fspec_fcsel_d_hi 1
#define K_fspec_fcsel_d_hi 2
#define OPS_fspec_fcsel_d_hi {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_hi 3
#define F_fspec_fcsel_d_hi_nf f_fcsel, d, hi, 1, _, _
#define R_fspec_fcsel_d_hi_nf 30
#define HR_fspec_fcsel_d_hi_nf 1
#define K_fspec_fcsel_d_hi_nf 2
#define OPS_fspec_fcsel_d_hi_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_hi_nf 3
#define F_fspec_fcsel_s_ls f_fcsel, s, ls, 0, _, _
#define R_fspec_fcsel_s_ls 30
#define HR_fspec_fcsel_s_ls 1
#define K_fspec_fcsel_s_ls 2
#define OPS_fspec_fcsel_s_ls {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ls 3
#define F_fspec_fcsel_s_ls_nf f_fcsel, s, ls, 1, _, _
#define R_fspec_fcsel_s_ls_nf 30
#define HR_fspec_fcsel_s_ls_nf 1
#define K_fspec_fcsel_s_ls_nf 2
#define OPS_fspec_fcsel_s_ls_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ls_nf 3
#define F_fspec_fcsel_d_ls f_fcsel, d, ls, 0, _, _
#define R_fspec_fcsel_d_ls 30
#define HR_fspec_fcsel_d_ls 1
#define K_fspec_fcsel_d_ls 2
#define OPS_fspec_fcsel_d_ls {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ls 3
#define F_fspec_fcsel_d_ls_nf f_fcsel, d, ls, 1, _, _
#define R_fspec_fcsel_d_ls_nf 30
#define HR_fspec_fcsel_d_ls_nf 1
#define K_fspec_fcsel_d_ls_nf 2
#define OPS_fspec_fcsel_d_ls_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ls_nf 3
#define F_fspec_fcsel_s_ge f_fcsel, s, ge, 0, _, _
#define R_fspec_fcsel_s_ge 30
#define HR_fspec_fcsel_s_ge 1
#define K_fspec_fcsel_s_ge 2
#define OPS_fspec_fcsel_s_ge {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ge 3
#define F_fspec_fcsel_s_ge_nf f_fcsel, s, ge, 1, _, _
#define R_fspec_fcsel_s_ge_nf 30
#define HR_fspec_fcsel_s_ge_nf 1
#define K_fspec_fcsel_s_ge_nf 2
#define OPS_fspec_fcsel_s_ge_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_ge_nf 3
#define F_fspec_fcsel_d_ge f_fcsel, d, ge, 0, _, _
#define R_fspec_fcsel_d_ge 30
#define HR_fspec_fcsel_d_ge 1
#define K_fspec_fcsel_d_ge 2
#define OPS_fspec_fcsel_d_ge {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ge 3
#define F_fspec_fcsel_d_ge_nf f_fcsel, d, ge, 1, _, _
#define R_fspec_fcsel_d_ge_nf 30
#define HR_fspec_fcsel_d_ge_nf 1
#define K_fspec_fcsel_d_ge_nf 2
#define OPS_fspec_fcsel_d_ge_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_ge_nf 3
#define F_fspec_fcsel_s_lt f_fcsel, s, lt, 0, _, _
#define R_fspec_fcsel_s_lt 30
#define HR_fspec_fcsel_s_lt 1
#define K_fspec_fcsel_s_lt 2
#define OPS_fspec_fcsel_s_lt {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_lt 3
#define F_fspec_fcsel_s_lt_nf f_fcsel, s, lt, 1, _, _
#define R_fspec_fcsel_s_lt_nf 30
#define HR_fspec_fcsel_s_lt_nf 1
#define K_fspec_fcsel_s_lt_nf 2
#define OPS_fspec_fcsel_s_lt_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_lt_nf 3
#define F_fspec_fcsel_d_lt f_fcsel, d, lt, 0, _, _
#define R_fspec_fcsel_d_lt 30
#define HR_fspec_fcsel_d_lt 1
#define K_fspec_fcsel_d_lt 2
#define OPS_fspec_fcsel_d_lt {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_lt 3
#define F_fspec_fcsel_d_lt_nf f_fcsel, d, lt, 1, _, _
#define R_fspec_fcsel_d_lt_nf 30
#define HR_fspec_fcsel_d_lt_nf 1
#define K_fspec_fcsel_d_lt_nf 2
#define OPS_fspec_fcsel_d_lt_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_lt_nf 3
#define F_fspec_fcsel_s_gt f_fcsel, s, gt, 0, _, _
#define R_fspec_fcsel_s_gt 30
#define HR_fspec_fcsel_s_gt 1
#define K_fspec_fcsel_s_gt 2
#define OPS_fspec_fcsel_s_gt {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_gt 3
#define F_fspec_fcsel_s_gt_nf f_fcsel, s, gt, 1, _, _
#define R_fspec_fcsel_s_gt_nf 30
#define HR_fspec_fcsel_s_gt_nf 1
#define K_fspec_fcsel_s_gt_nf 2
#define OPS_fspec_fcsel_s_gt_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_gt_nf 3
#define F_fspec_fcsel_d_gt f_fcsel, d, gt, 0, _, _
#define R_fspec_fcsel_d_gt 30
#define HR_fspec_fcsel_d_gt 1
#define K_fspec_fcsel_d_gt 2
#define OPS_fspec_fcsel_d_gt {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_gt 3
#define F_fspec_fcsel_d_gt_nf f_fcsel, d, gt, 1, _, _
#define R_fspec_fcsel_d_gt_nf 30
#define HR_fspec_fcsel_d_gt_nf 1
#define K_fspec_fcsel_d_gt_nf 2
#define OPS_fspec_fcsel_d_gt_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_gt_nf 3
#define F_fspec_fcsel_s_le f_fcsel, s, le, 0, _, _
#define R_fspec_fcsel_s_le 30
#define HR_fspec_fcsel_s_le 1
#define K_fspec_fcsel_s_le 2
#define OPS_fspec_fcsel_s_le {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_le 3
#define F_fspec_fcsel_s_le_nf f_fcsel, s, le, 1, _, _
#define R_fspec_fcsel_s_le_nf 30
#define HR_fspec_fcsel_s_le_nf 1
#define K_fspec_fcsel_s_le_nf 2
#define OPS_fspec_fcsel_s_le_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_s_le_nf 3
#define F_fspec_fcsel_d_le f_fcsel, d, le, 0, _, _
#define R_fspec_fcsel_d_le 30
#define HR_fspec_fcsel_d_le 1
#define K_fspec_fcsel_d_le 2
#define OPS_fspec_fcsel_d_le {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_le 3
#define F_fspec_fcsel_d_le_nf f_fcsel, d, le, 1, _, _
#define R_fspec_fcsel_d_le_nf 30
#define HR_fspec_fcsel_d_le_nf 1
#define K_fspec_fcsel_d_le_nf 2
#define OPS_fspec_fcsel_d_le_nf {1, PAIR_OP_SLOT}, {2, PAIR_OP_SLOT}
#define NP_fspec_fcsel_d_le_nf 3
#define F_scvtf_ws f_cvt_if, scvtf, s30, w12, _, _
#define R_scvtf_ws 30
#define HR_scvtf_ws 1
#define K_scvtf_ws 1
#define OPS_scvtf_ws {1, PAIR_OP_SLOT}
#define NP_scvtf_ws 2
#define F_scvtf_xs f_cvt_if, scvtf, s30, x12, _, _
#define R_scvtf_xs 30
#define HR_scvtf_xs 1
#define K_scvtf_xs 1
#define OPS_scvtf_xs {1, PAIR_OP_SLOT}
#define NP_scvtf_xs 2
#define F_scvtf_wd f_cvt_if, scvtf, d30, w12, _, _
#define R_scvtf_wd 30
#define HR_scvtf_wd 1
#define K_scvtf_wd 1
#define OPS_scvtf_wd {1, PAIR_OP_SLOT}
#define NP_scvtf_wd 2
#define F_scvtf_xd f_cvt_if, scvtf, d30, x12, _, _
#define R_scvtf_xd 30
#define HR_scvtf_xd 1
#define K_scvtf_xd 1
#define OPS_scvtf_xd {1, PAIR_OP_SLOT}
#define NP_scvtf_xd 2
#define F_ucvtf_ws f_cvt_if, ucvtf, s30, w12, _, _
#define R_ucvtf_ws 30
#define HR_ucvtf_ws 1
#define K_ucvtf_ws 1
#define OPS_ucvtf_ws {1, PAIR_OP_SLOT}
#define NP_ucvtf_ws 2
#define F_ucvtf_xs f_cvt_if, ucvtf, s30, x12, _, _
#define R_ucvtf_xs 30
#define HR_ucvtf_xs 1
#define K_ucvtf_xs 1
#define OPS_ucvtf_xs {1, PAIR_OP_SLOT}
#define NP_ucvtf_xs 2
#define F_ucvtf_wd f_cvt_if, ucvtf, d30, w12, _, _
#define R_ucvtf_wd 30
#define HR_ucvtf_wd 1
#define K_ucvtf_wd 1
#define OPS_ucvtf_wd {1, PAIR_OP_SLOT}
#define NP_ucvtf_wd 2
#define F_ucvtf_xd f_cvt_if, ucvtf, d30, x12, _, _
#define R_ucvtf_xd 30
#define HR_ucvtf_xd 1
#define K_ucvtf_xd 1
#define OPS_ucvtf_xd {1, PAIR_OP_SLOT}
#define NP_ucvtf_xd 2
#define F_fcvtzs_sw f_cvt_fi, fcvtzs, w12, s30, _, _
#define R_fcvtzs_sw 12
#define HR_fcvtzs_sw 1
#define K_fcvtzs_sw 1
#define OPS_fcvtzs_sw {1, PAIR_OP_SLOT}
#define NP_fcvtzs_sw 2
#define F_fcvtzs_sx f_cvt_fi, fcvtzs, x12, s30, _, _
#define R_fcvtzs_sx 12
#define HR_fcvtzs_sx 1
#define K_fcvtzs_sx 1
#define OPS_fcvtzs_sx {1, PAIR_OP_SLOT}
#define NP_fcvtzs_sx 2
#define F_fcvtzs_dw f_cvt_fi, fcvtzs, w12, d30, _, _
#define R_fcvtzs_dw 12
#define HR_fcvtzs_dw 1
#define K_fcvtzs_dw 1
#define OPS_fcvtzs_dw {1, PAIR_OP_SLOT}
#define NP_fcvtzs_dw 2
#define F_fcvtzs_dx f_cvt_fi, fcvtzs, x12, d30, _, _
#define R_fcvtzs_dx 12
#define HR_fcvtzs_dx 1
#define K_fcvtzs_dx 1
#define OPS_fcvtzs_dx {1, PAIR_OP_SLOT}
#define NP_fcvtzs_dx 2
#define F_fcvtzu_sw f_cvt_fi, fcvtzu, w12, s30, _, _
#define R_fcvtzu_sw 12
#define HR_fcvtzu_sw 1
#define K_fcvtzu_sw 1
#define OPS_fcvtzu_sw {1, PAIR_OP_SLOT}
#define NP_fcvtzu_sw 2
#define F_fcvtzu_sx f_cvt_fi, fcvtzu, x12, s30, _, _
#define R_fcvtzu_sx 12
#define HR_fcvtzu_sx 1
#define K_fcvtzu_sx 1
#define OPS_fcvtzu_sx {1, PAIR_OP_SLOT}
#define NP_fcvtzu_sx 2
#define F_fcvtzu_dw f_cvt_fi, fcvtzu, w12, d30, _, _
#define R_fcvtzu_dw 12
#define HR_fcvtzu_dw 1
#define K_fcvtzu_dw 1
#define OPS_fcvtzu_dw {1, PAIR_OP_SLOT}
#define NP_fcvtzu_dw 2
#define F_fcvtzu_dx f_cvt_fi, fcvtzu, x12, d30, _, _
#define R_fcvtzu_dx 12
#define HR_fcvtzu_dx 1
#define K_fcvtzu_dx 1
#define OPS_fcvtzu_dx {1, PAIR_OP_SLOT}
#define NP_fcvtzu_dx 2
#define F_fcvtns_sw f_cvt_fi, fcvtns, w12, s30, _, _
#define R_fcvtns_sw 12
#define HR_fcvtns_sw 1
#define K_fcvtns_sw 1
#define OPS_fcvtns_sw {1, PAIR_OP_SLOT}
#define NP_fcvtns_sw 2
#define F_fcvtns_sx f_cvt_fi, fcvtns, x12, s30, _, _
#define R_fcvtns_sx 12
#define HR_fcvtns_sx 1
#define K_fcvtns_sx 1
#define OPS_fcvtns_sx {1, PAIR_OP_SLOT}
#define NP_fcvtns_sx 2
#define F_fcvtns_dw f_cvt_fi, fcvtns, w12, d30, _, _
#define R_fcvtns_dw 12
#define HR_fcvtns_dw 1
#define K_fcvtns_dw 1
#define OPS_fcvtns_dw {1, PAIR_OP_SLOT}
#define NP_fcvtns_dw 2
#define F_fcvtns_dx f_cvt_fi, fcvtns, x12, d30, _, _
#define R_fcvtns_dx 12
#define HR_fcvtns_dx 1
#define K_fcvtns_dx 1
#define OPS_fcvtns_dx {1, PAIR_OP_SLOT}
#define NP_fcvtns_dx 2
#define F_fcvtms_sw f_cvt_fi, fcvtms, w12, s30, _, _
#define R_fcvtms_sw 12
#define HR_fcvtms_sw 1
#define K_fcvtms_sw 1
#define OPS_fcvtms_sw {1, PAIR_OP_SLOT}
#define NP_fcvtms_sw 2
#define F_fcvtms_sx f_cvt_fi, fcvtms, x12, s30, _, _
#define R_fcvtms_sx 12
#define HR_fcvtms_sx 1
#define K_fcvtms_sx 1
#define OPS_fcvtms_sx {1, PAIR_OP_SLOT}
#define NP_fcvtms_sx 2
#define F_fcvtms_dw f_cvt_fi, fcvtms, w12, d30, _, _
#define R_fcvtms_dw 12
#define HR_fcvtms_dw 1
#define K_fcvtms_dw 1
#define OPS_fcvtms_dw {1, PAIR_OP_SLOT}
#define NP_fcvtms_dw 2
#define F_fcvtms_dx f_cvt_fi, fcvtms, x12, d30, _, _
#define R_fcvtms_dx 12
#define HR_fcvtms_dx 1
#define K_fcvtms_dx 1
#define OPS_fcvtms_dx {1, PAIR_OP_SLOT}
#define NP_fcvtms_dx 2
#define F_fcvtps_sw f_cvt_fi, fcvtps, w12, s30, _, _
#define R_fcvtps_sw 12
#define HR_fcvtps_sw 1
#define K_fcvtps_sw 1
#define OPS_fcvtps_sw {1, PAIR_OP_SLOT}
#define NP_fcvtps_sw 2
#define F_fcvtps_sx f_cvt_fi, fcvtps, x12, s30, _, _
#define R_fcvtps_sx 12
#define HR_fcvtps_sx 1
#define K_fcvtps_sx 1
#define OPS_fcvtps_sx {1, PAIR_OP_SLOT}
#define NP_fcvtps_sx 2
#define F_fcvtps_dw f_cvt_fi, fcvtps, w12, d30, _, _
#define R_fcvtps_dw 12
#define HR_fcvtps_dw 1
#define K_fcvtps_dw 1
#define OPS_fcvtps_dw {1, PAIR_OP_SLOT}
#define NP_fcvtps_dw 2
#define F_fcvtps_dx f_cvt_fi, fcvtps, x12, d30, _, _
#define R_fcvtps_dx 12
#define HR_fcvtps_dx 1
#define K_fcvtps_dx 1
#define OPS_fcvtps_dx {1, PAIR_OP_SLOT}
#define NP_fcvtps_dx 2
#define F_fcvtas_sw f_cvt_fi, fcvtas, w12, s30, _, _
#define R_fcvtas_sw 12
#define HR_fcvtas_sw 1
#define K_fcvtas_sw 1
#define OPS_fcvtas_sw {1, PAIR_OP_SLOT}
#define NP_fcvtas_sw 2
#define F_fcvtas_sx f_cvt_fi, fcvtas, x12, s30, _, _
#define R_fcvtas_sx 12
#define HR_fcvtas_sx 1
#define K_fcvtas_sx 1
#define OPS_fcvtas_sx {1, PAIR_OP_SLOT}
#define NP_fcvtas_sx 2
#define F_fcvtas_dw f_cvt_fi, fcvtas, w12, d30, _, _
#define R_fcvtas_dw 12
#define HR_fcvtas_dw 1
#define K_fcvtas_dw 1
#define OPS_fcvtas_dw {1, PAIR_OP_SLOT}
#define NP_fcvtas_dw 2
#define F_fcvtas_dx f_cvt_fi, fcvtas, x12, d30, _, _
#define R_fcvtas_dx 12
#define HR_fcvtas_dx 1
#define K_fcvtas_dx 1
#define OPS_fcvtas_dx {1, PAIR_OP_SLOT}
#define NP_fcvtas_dx 2
#define F_fcvtnu_sw f_cvt_fi, fcvtnu, w12, s30, _, _
#define R_fcvtnu_sw 12
#define HR_fcvtnu_sw 1
#define K_fcvtnu_sw 1
#define OPS_fcvtnu_sw {1, PAIR_OP_SLOT}
#define NP_fcvtnu_sw 2
#define F_fcvtnu_sx f_cvt_fi, fcvtnu, x12, s30, _, _
#define R_fcvtnu_sx 12
#define HR_fcvtnu_sx 1
#define K_fcvtnu_sx 1
#define OPS_fcvtnu_sx {1, PAIR_OP_SLOT}
#define NP_fcvtnu_sx 2
#define F_fcvtnu_dw f_cvt_fi, fcvtnu, w12, d30, _, _
#define R_fcvtnu_dw 12
#define HR_fcvtnu_dw 1
#define K_fcvtnu_dw 1
#define OPS_fcvtnu_dw {1, PAIR_OP_SLOT}
#define NP_fcvtnu_dw 2
#define F_fcvtnu_dx f_cvt_fi, fcvtnu, x12, d30, _, _
#define R_fcvtnu_dx 12
#define HR_fcvtnu_dx 1
#define K_fcvtnu_dx 1
#define OPS_fcvtnu_dx {1, PAIR_OP_SLOT}
#define NP_fcvtnu_dx 2
#define F_fcvtpu_sw f_cvt_fi, fcvtpu, w12, s30, _, _
#define R_fcvtpu_sw 12
#define HR_fcvtpu_sw 1
#define K_fcvtpu_sw 1
#define OPS_fcvtpu_sw {1, PAIR_OP_SLOT}
#define NP_fcvtpu_sw 2
#define F_fcvtpu_sx f_cvt_fi, fcvtpu, x12, s30, _, _
#define R_fcvtpu_sx 12
#define HR_fcvtpu_sx 1
#define K_fcvtpu_sx 1
#define OPS_fcvtpu_sx {1, PAIR_OP_SLOT}
#define NP_fcvtpu_sx 2
#define F_fcvtpu_dw f_cvt_fi, fcvtpu, w12, d30, _, _
#define R_fcvtpu_dw 12
#define HR_fcvtpu_dw 1
#define K_fcvtpu_dw 1
#define OPS_fcvtpu_dw {1, PAIR_OP_SLOT}
#define NP_fcvtpu_dw 2
#define F_fcvtpu_dx f_cvt_fi, fcvtpu, x12, d30, _, _
#define R_fcvtpu_dx 12
#define HR_fcvtpu_dx 1
#define K_fcvtpu_dx 1
#define OPS_fcvtpu_dx {1, PAIR_OP_SLOT}
#define NP_fcvtpu_dx 2
#define F_fcvtmu_sw f_cvt_fi, fcvtmu, w12, s30, _, _
#define R_fcvtmu_sw 12
#define HR_fcvtmu_sw 1
#define K_fcvtmu_sw 1
#define OPS_fcvtmu_sw {1, PAIR_OP_SLOT}
#define NP_fcvtmu_sw 2
#define F_fcvtmu_sx f_cvt_fi, fcvtmu, x12, s30, _, _
#define R_fcvtmu_sx 12
#define HR_fcvtmu_sx 1
#define K_fcvtmu_sx 1
#define OPS_fcvtmu_sx {1, PAIR_OP_SLOT}
#define NP_fcvtmu_sx 2
#define F_fcvtmu_dw f_cvt_fi, fcvtmu, w12, d30, _, _
#define R_fcvtmu_dw 12
#define HR_fcvtmu_dw 1
#define K_fcvtmu_dw 1
#define OPS_fcvtmu_dw {1, PAIR_OP_SLOT}
#define NP_fcvtmu_dw 2
#define F_fcvtmu_dx f_cvt_fi, fcvtmu, x12, d30, _, _
#define R_fcvtmu_dx 12
#define HR_fcvtmu_dx 1
#define K_fcvtmu_dx 1
#define OPS_fcvtmu_dx {1, PAIR_OP_SLOT}
#define NP_fcvtmu_dx 2
#define F_fcvtau_sw f_cvt_fi, fcvtau, w12, s30, _, _
#define R_fcvtau_sw 12
#define HR_fcvtau_sw 1
#define K_fcvtau_sw 1
#define OPS_fcvtau_sw {1, PAIR_OP_SLOT}
#define NP_fcvtau_sw 2
#define F_fcvtau_sx f_cvt_fi, fcvtau, x12, s30, _, _
#define R_fcvtau_sx 12
#define HR_fcvtau_sx 1
#define K_fcvtau_sx 1
#define OPS_fcvtau_sx {1, PAIR_OP_SLOT}
#define NP_fcvtau_sx 2
#define F_fcvtau_dw f_cvt_fi, fcvtau, w12, d30, _, _
#define R_fcvtau_dw 12
#define HR_fcvtau_dw 1
#define K_fcvtau_dw 1
#define OPS_fcvtau_dw {1, PAIR_OP_SLOT}
#define NP_fcvtau_dw 2
#define F_fcvtau_dx f_cvt_fi, fcvtau, x12, d30, _, _
#define R_fcvtau_dx 12
#define HR_fcvtau_dx 1
#define K_fcvtau_dx 1
#define OPS_fcvtau_dx {1, PAIR_OP_SLOT}
#define NP_fcvtau_dx 2
#define F_fmadd_s f_fp3, fmadd, s, _, _, _
#define R_fmadd_s 30
#define HR_fmadd_s 1
#define K_fmadd_s 2
#define OPS_fmadd_s {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fmadd_s 4
#define F_fmadd_d f_fp3, fmadd, d, _, _, _
#define R_fmadd_d 30
#define HR_fmadd_d 1
#define K_fmadd_d 2
#define OPS_fmadd_d {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fmadd_d 4
#define F_fmsub_s f_fp3, fmsub, s, _, _, _
#define R_fmsub_s 30
#define HR_fmsub_s 1
#define K_fmsub_s 2
#define OPS_fmsub_s {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fmsub_s 4
#define F_fmsub_d f_fp3, fmsub, d, _, _, _
#define R_fmsub_d 30
#define HR_fmsub_d 1
#define K_fmsub_d 2
#define OPS_fmsub_d {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fmsub_d 4
#define F_fnmadd_s f_fp3, fnmadd, s, _, _, _
#define R_fnmadd_s 30
#define HR_fnmadd_s 1
#define K_fnmadd_s 2
#define OPS_fnmadd_s {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fnmadd_s 4
#define F_fnmadd_d f_fp3, fnmadd, d, _, _, _
#define R_fnmadd_d 30
#define HR_fnmadd_d 1
#define K_fnmadd_d 2
#define OPS_fnmadd_d {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fnmadd_d 4
#define F_fnmsub_s f_fp3, fnmsub, s, _, _, _
#define R_fnmsub_s 30
#define HR_fnmsub_s 1
#define K_fnmsub_s 2
#define OPS_fnmsub_s {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fnmsub_s 4
#define F_fnmsub_d f_fp3, fnmsub, d, _, _, _
#define R_fnmsub_d 30
#define HR_fnmsub_d 1
#define K_fnmsub_d 2
#define OPS_fnmsub_d {1, PAIR_OP_SLOT}, {3, PAIR_OP_SLOT}
#define NP_fnmsub_d 4
#define F_fused_subsi64_eq f_fused_opsi, subs, x, eq, _, _
#define R_fused_subsi64_eq _
#define HR_fused_subsi64_eq 0
#define K_fused_subsi64_eq 1
#define OPS_fused_subsi64_eq {0, PAIR_OP_REG8}
#define F_fused_andsi64_eq f_fused_opsi, ands, x, eq, _, _
#define R_fused_andsi64_eq _
#define HR_fused_andsi64_eq 0
#define K_fused_andsi64_eq 1
#define OPS_fused_andsi64_eq {0, PAIR_OP_REG8}
#define F_fused_andsr64_eq f_fused_opsr, ands, x, eq, _, _
#define R_fused_andsr64_eq _
#define HR_fused_andsr64_eq 0
#define K_fused_andsr64_eq 1
#define OPS_fused_andsr64_eq {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_eq f_fused_ldcmpr, 64, x, eq, _, _
#define R_fused_ldcmpr64_eq _
#define HR_fused_ldcmpr64_eq 0
#define K_fused_ldcmpr64_eq 0
#define OPS_fused_ldcmpr64_eq {0, PAIR_OP_NONE}
#define F_fused_subsi64_ne f_fused_opsi, subs, x, ne, _, _
#define R_fused_subsi64_ne _
#define HR_fused_subsi64_ne 0
#define K_fused_subsi64_ne 1
#define OPS_fused_subsi64_ne {0, PAIR_OP_REG8}
#define F_fused_andsi64_ne f_fused_opsi, ands, x, ne, _, _
#define R_fused_andsi64_ne _
#define HR_fused_andsi64_ne 0
#define K_fused_andsi64_ne 1
#define OPS_fused_andsi64_ne {0, PAIR_OP_REG8}
#define F_fused_andsr64_ne f_fused_opsr, ands, x, ne, _, _
#define R_fused_andsr64_ne _
#define HR_fused_andsr64_ne 0
#define K_fused_andsr64_ne 1
#define OPS_fused_andsr64_ne {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_ne f_fused_ldcmpr, 64, x, ne, _, _
#define R_fused_ldcmpr64_ne _
#define HR_fused_ldcmpr64_ne 0
#define K_fused_ldcmpr64_ne 0
#define OPS_fused_ldcmpr64_ne {0, PAIR_OP_NONE}
#define F_fused_subsi64_cs f_fused_opsi, subs, x, cs, _, _
#define R_fused_subsi64_cs _
#define HR_fused_subsi64_cs 0
#define K_fused_subsi64_cs 1
#define OPS_fused_subsi64_cs {0, PAIR_OP_REG8}
#define F_fused_andsi64_cs f_fused_opsi, ands, x, cs, _, _
#define R_fused_andsi64_cs _
#define HR_fused_andsi64_cs 0
#define K_fused_andsi64_cs 1
#define OPS_fused_andsi64_cs {0, PAIR_OP_REG8}
#define F_fused_andsr64_cs f_fused_opsr, ands, x, cs, _, _
#define R_fused_andsr64_cs _
#define HR_fused_andsr64_cs 0
#define K_fused_andsr64_cs 1
#define OPS_fused_andsr64_cs {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_cs f_fused_ldcmpr, 64, x, cs, _, _
#define R_fused_ldcmpr64_cs _
#define HR_fused_ldcmpr64_cs 0
#define K_fused_ldcmpr64_cs 0
#define OPS_fused_ldcmpr64_cs {0, PAIR_OP_NONE}
#define F_fused_subsi64_cc f_fused_opsi, subs, x, cc, _, _
#define R_fused_subsi64_cc _
#define HR_fused_subsi64_cc 0
#define K_fused_subsi64_cc 1
#define OPS_fused_subsi64_cc {0, PAIR_OP_REG8}
#define F_fused_andsi64_cc f_fused_opsi, ands, x, cc, _, _
#define R_fused_andsi64_cc _
#define HR_fused_andsi64_cc 0
#define K_fused_andsi64_cc 1
#define OPS_fused_andsi64_cc {0, PAIR_OP_REG8}
#define F_fused_andsr64_cc f_fused_opsr, ands, x, cc, _, _
#define R_fused_andsr64_cc _
#define HR_fused_andsr64_cc 0
#define K_fused_andsr64_cc 1
#define OPS_fused_andsr64_cc {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_cc f_fused_ldcmpr, 64, x, cc, _, _
#define R_fused_ldcmpr64_cc _
#define HR_fused_ldcmpr64_cc 0
#define K_fused_ldcmpr64_cc 0
#define OPS_fused_ldcmpr64_cc {0, PAIR_OP_NONE}
#define F_fused_subsi64_mi f_fused_opsi, subs, x, mi, _, _
#define R_fused_subsi64_mi _
#define HR_fused_subsi64_mi 0
#define K_fused_subsi64_mi 1
#define OPS_fused_subsi64_mi {0, PAIR_OP_REG8}
#define F_fused_andsi64_mi f_fused_opsi, ands, x, mi, _, _
#define R_fused_andsi64_mi _
#define HR_fused_andsi64_mi 0
#define K_fused_andsi64_mi 1
#define OPS_fused_andsi64_mi {0, PAIR_OP_REG8}
#define F_fused_andsr64_mi f_fused_opsr, ands, x, mi, _, _
#define R_fused_andsr64_mi _
#define HR_fused_andsr64_mi 0
#define K_fused_andsr64_mi 1
#define OPS_fused_andsr64_mi {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_mi f_fused_ldcmpr, 64, x, mi, _, _
#define R_fused_ldcmpr64_mi _
#define HR_fused_ldcmpr64_mi 0
#define K_fused_ldcmpr64_mi 0
#define OPS_fused_ldcmpr64_mi {0, PAIR_OP_NONE}
#define F_fused_subsi64_pl f_fused_opsi, subs, x, pl, _, _
#define R_fused_subsi64_pl _
#define HR_fused_subsi64_pl 0
#define K_fused_subsi64_pl 1
#define OPS_fused_subsi64_pl {0, PAIR_OP_REG8}
#define F_fused_andsi64_pl f_fused_opsi, ands, x, pl, _, _
#define R_fused_andsi64_pl _
#define HR_fused_andsi64_pl 0
#define K_fused_andsi64_pl 1
#define OPS_fused_andsi64_pl {0, PAIR_OP_REG8}
#define F_fused_andsr64_pl f_fused_opsr, ands, x, pl, _, _
#define R_fused_andsr64_pl _
#define HR_fused_andsr64_pl 0
#define K_fused_andsr64_pl 1
#define OPS_fused_andsr64_pl {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_pl f_fused_ldcmpr, 64, x, pl, _, _
#define R_fused_ldcmpr64_pl _
#define HR_fused_ldcmpr64_pl 0
#define K_fused_ldcmpr64_pl 0
#define OPS_fused_ldcmpr64_pl {0, PAIR_OP_NONE}
#define F_fused_subsi64_vs f_fused_opsi, subs, x, vs, _, _
#define R_fused_subsi64_vs _
#define HR_fused_subsi64_vs 0
#define K_fused_subsi64_vs 1
#define OPS_fused_subsi64_vs {0, PAIR_OP_REG8}
#define F_fused_andsi64_vs f_fused_opsi, ands, x, vs, _, _
#define R_fused_andsi64_vs _
#define HR_fused_andsi64_vs 0
#define K_fused_andsi64_vs 1
#define OPS_fused_andsi64_vs {0, PAIR_OP_REG8}
#define F_fused_andsr64_vs f_fused_opsr, ands, x, vs, _, _
#define R_fused_andsr64_vs _
#define HR_fused_andsr64_vs 0
#define K_fused_andsr64_vs 1
#define OPS_fused_andsr64_vs {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_vs f_fused_ldcmpr, 64, x, vs, _, _
#define R_fused_ldcmpr64_vs _
#define HR_fused_ldcmpr64_vs 0
#define K_fused_ldcmpr64_vs 0
#define OPS_fused_ldcmpr64_vs {0, PAIR_OP_NONE}
#define F_fused_subsi64_vc f_fused_opsi, subs, x, vc, _, _
#define R_fused_subsi64_vc _
#define HR_fused_subsi64_vc 0
#define K_fused_subsi64_vc 1
#define OPS_fused_subsi64_vc {0, PAIR_OP_REG8}
#define F_fused_andsi64_vc f_fused_opsi, ands, x, vc, _, _
#define R_fused_andsi64_vc _
#define HR_fused_andsi64_vc 0
#define K_fused_andsi64_vc 1
#define OPS_fused_andsi64_vc {0, PAIR_OP_REG8}
#define F_fused_andsr64_vc f_fused_opsr, ands, x, vc, _, _
#define R_fused_andsr64_vc _
#define HR_fused_andsr64_vc 0
#define K_fused_andsr64_vc 1
#define OPS_fused_andsr64_vc {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_vc f_fused_ldcmpr, 64, x, vc, _, _
#define R_fused_ldcmpr64_vc _
#define HR_fused_ldcmpr64_vc 0
#define K_fused_ldcmpr64_vc 0
#define OPS_fused_ldcmpr64_vc {0, PAIR_OP_NONE}
#define F_fused_subsi64_hi f_fused_opsi, subs, x, hi, _, _
#define R_fused_subsi64_hi _
#define HR_fused_subsi64_hi 0
#define K_fused_subsi64_hi 1
#define OPS_fused_subsi64_hi {0, PAIR_OP_REG8}
#define F_fused_andsi64_hi f_fused_opsi, ands, x, hi, _, _
#define R_fused_andsi64_hi _
#define HR_fused_andsi64_hi 0
#define K_fused_andsi64_hi 1
#define OPS_fused_andsi64_hi {0, PAIR_OP_REG8}
#define F_fused_andsr64_hi f_fused_opsr, ands, x, hi, _, _
#define R_fused_andsr64_hi _
#define HR_fused_andsr64_hi 0
#define K_fused_andsr64_hi 1
#define OPS_fused_andsr64_hi {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_hi f_fused_ldcmpr, 64, x, hi, _, _
#define R_fused_ldcmpr64_hi _
#define HR_fused_ldcmpr64_hi 0
#define K_fused_ldcmpr64_hi 0
#define OPS_fused_ldcmpr64_hi {0, PAIR_OP_NONE}
#define F_fused_subsi64_ls f_fused_opsi, subs, x, ls, _, _
#define R_fused_subsi64_ls _
#define HR_fused_subsi64_ls 0
#define K_fused_subsi64_ls 1
#define OPS_fused_subsi64_ls {0, PAIR_OP_REG8}
#define F_fused_andsi64_ls f_fused_opsi, ands, x, ls, _, _
#define R_fused_andsi64_ls _
#define HR_fused_andsi64_ls 0
#define K_fused_andsi64_ls 1
#define OPS_fused_andsi64_ls {0, PAIR_OP_REG8}
#define F_fused_andsr64_ls f_fused_opsr, ands, x, ls, _, _
#define R_fused_andsr64_ls _
#define HR_fused_andsr64_ls 0
#define K_fused_andsr64_ls 1
#define OPS_fused_andsr64_ls {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_ls f_fused_ldcmpr, 64, x, ls, _, _
#define R_fused_ldcmpr64_ls _
#define HR_fused_ldcmpr64_ls 0
#define K_fused_ldcmpr64_ls 0
#define OPS_fused_ldcmpr64_ls {0, PAIR_OP_NONE}
#define F_fused_subsi64_ge f_fused_opsi, subs, x, ge, _, _
#define R_fused_subsi64_ge _
#define HR_fused_subsi64_ge 0
#define K_fused_subsi64_ge 1
#define OPS_fused_subsi64_ge {0, PAIR_OP_REG8}
#define F_fused_andsi64_ge f_fused_opsi, ands, x, ge, _, _
#define R_fused_andsi64_ge _
#define HR_fused_andsi64_ge 0
#define K_fused_andsi64_ge 1
#define OPS_fused_andsi64_ge {0, PAIR_OP_REG8}
#define F_fused_andsr64_ge f_fused_opsr, ands, x, ge, _, _
#define R_fused_andsr64_ge _
#define HR_fused_andsr64_ge 0
#define K_fused_andsr64_ge 1
#define OPS_fused_andsr64_ge {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_ge f_fused_ldcmpr, 64, x, ge, _, _
#define R_fused_ldcmpr64_ge _
#define HR_fused_ldcmpr64_ge 0
#define K_fused_ldcmpr64_ge 0
#define OPS_fused_ldcmpr64_ge {0, PAIR_OP_NONE}
#define F_fused_subsi64_lt f_fused_opsi, subs, x, lt, _, _
#define R_fused_subsi64_lt _
#define HR_fused_subsi64_lt 0
#define K_fused_subsi64_lt 1
#define OPS_fused_subsi64_lt {0, PAIR_OP_REG8}
#define F_fused_andsi64_lt f_fused_opsi, ands, x, lt, _, _
#define R_fused_andsi64_lt _
#define HR_fused_andsi64_lt 0
#define K_fused_andsi64_lt 1
#define OPS_fused_andsi64_lt {0, PAIR_OP_REG8}
#define F_fused_andsr64_lt f_fused_opsr, ands, x, lt, _, _
#define R_fused_andsr64_lt _
#define HR_fused_andsr64_lt 0
#define K_fused_andsr64_lt 1
#define OPS_fused_andsr64_lt {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_lt f_fused_ldcmpr, 64, x, lt, _, _
#define R_fused_ldcmpr64_lt _
#define HR_fused_ldcmpr64_lt 0
#define K_fused_ldcmpr64_lt 0
#define OPS_fused_ldcmpr64_lt {0, PAIR_OP_NONE}
#define F_fused_subsi64_gt f_fused_opsi, subs, x, gt, _, _
#define R_fused_subsi64_gt _
#define HR_fused_subsi64_gt 0
#define K_fused_subsi64_gt 1
#define OPS_fused_subsi64_gt {0, PAIR_OP_REG8}
#define F_fused_andsi64_gt f_fused_opsi, ands, x, gt, _, _
#define R_fused_andsi64_gt _
#define HR_fused_andsi64_gt 0
#define K_fused_andsi64_gt 1
#define OPS_fused_andsi64_gt {0, PAIR_OP_REG8}
#define F_fused_andsr64_gt f_fused_opsr, ands, x, gt, _, _
#define R_fused_andsr64_gt _
#define HR_fused_andsr64_gt 0
#define K_fused_andsr64_gt 1
#define OPS_fused_andsr64_gt {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_gt f_fused_ldcmpr, 64, x, gt, _, _
#define R_fused_ldcmpr64_gt _
#define HR_fused_ldcmpr64_gt 0
#define K_fused_ldcmpr64_gt 0
#define OPS_fused_ldcmpr64_gt {0, PAIR_OP_NONE}
#define F_fused_subsi64_le f_fused_opsi, subs, x, le, _, _
#define R_fused_subsi64_le _
#define HR_fused_subsi64_le 0
#define K_fused_subsi64_le 1
#define OPS_fused_subsi64_le {0, PAIR_OP_REG8}
#define F_fused_andsi64_le f_fused_opsi, ands, x, le, _, _
#define R_fused_andsi64_le _
#define HR_fused_andsi64_le 0
#define K_fused_andsi64_le 1
#define OPS_fused_andsi64_le {0, PAIR_OP_REG8}
#define F_fused_andsr64_le f_fused_opsr, ands, x, le, _, _
#define R_fused_andsr64_le _
#define HR_fused_andsr64_le 0
#define K_fused_andsr64_le 1
#define OPS_fused_andsr64_le {0, PAIR_OP_REG8}
#define F_fused_ldcmpr64_le f_fused_ldcmpr, 64, x, le, _, _
#define R_fused_ldcmpr64_le _
#define HR_fused_ldcmpr64_le 0
#define K_fused_ldcmpr64_le 0
#define OPS_fused_ldcmpr64_le {0, PAIR_OP_NONE}
#define F_fused_subsi32_eq f_fused_opsi, subs, w, eq, _, _
#define R_fused_subsi32_eq _
#define HR_fused_subsi32_eq 0
#define K_fused_subsi32_eq 1
#define OPS_fused_subsi32_eq {0, PAIR_OP_REG8}
#define F_fused_andsi32_eq f_fused_opsi, ands, w, eq, _, _
#define R_fused_andsi32_eq _
#define HR_fused_andsi32_eq 0
#define K_fused_andsi32_eq 1
#define OPS_fused_andsi32_eq {0, PAIR_OP_REG8}
#define F_fused_andsr32_eq f_fused_opsr, ands, w, eq, _, _
#define R_fused_andsr32_eq _
#define HR_fused_andsr32_eq 0
#define K_fused_andsr32_eq 1
#define OPS_fused_andsr32_eq {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_eq f_fused_ldcmpr, 32, w, eq, _, _
#define R_fused_ldcmpr32_eq _
#define HR_fused_ldcmpr32_eq 0
#define K_fused_ldcmpr32_eq 0
#define OPS_fused_ldcmpr32_eq {0, PAIR_OP_NONE}
#define F_fused_subsi32_ne f_fused_opsi, subs, w, ne, _, _
#define R_fused_subsi32_ne _
#define HR_fused_subsi32_ne 0
#define K_fused_subsi32_ne 1
#define OPS_fused_subsi32_ne {0, PAIR_OP_REG8}
#define F_fused_andsi32_ne f_fused_opsi, ands, w, ne, _, _
#define R_fused_andsi32_ne _
#define HR_fused_andsi32_ne 0
#define K_fused_andsi32_ne 1
#define OPS_fused_andsi32_ne {0, PAIR_OP_REG8}
#define F_fused_andsr32_ne f_fused_opsr, ands, w, ne, _, _
#define R_fused_andsr32_ne _
#define HR_fused_andsr32_ne 0
#define K_fused_andsr32_ne 1
#define OPS_fused_andsr32_ne {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_ne f_fused_ldcmpr, 32, w, ne, _, _
#define R_fused_ldcmpr32_ne _
#define HR_fused_ldcmpr32_ne 0
#define K_fused_ldcmpr32_ne 0
#define OPS_fused_ldcmpr32_ne {0, PAIR_OP_NONE}
#define F_fused_subsi32_cs f_fused_opsi, subs, w, cs, _, _
#define R_fused_subsi32_cs _
#define HR_fused_subsi32_cs 0
#define K_fused_subsi32_cs 1
#define OPS_fused_subsi32_cs {0, PAIR_OP_REG8}
#define F_fused_andsi32_cs f_fused_opsi, ands, w, cs, _, _
#define R_fused_andsi32_cs _
#define HR_fused_andsi32_cs 0
#define K_fused_andsi32_cs 1
#define OPS_fused_andsi32_cs {0, PAIR_OP_REG8}
#define F_fused_andsr32_cs f_fused_opsr, ands, w, cs, _, _
#define R_fused_andsr32_cs _
#define HR_fused_andsr32_cs 0
#define K_fused_andsr32_cs 1
#define OPS_fused_andsr32_cs {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_cs f_fused_ldcmpr, 32, w, cs, _, _
#define R_fused_ldcmpr32_cs _
#define HR_fused_ldcmpr32_cs 0
#define K_fused_ldcmpr32_cs 0
#define OPS_fused_ldcmpr32_cs {0, PAIR_OP_NONE}
#define F_fused_subsi32_cc f_fused_opsi, subs, w, cc, _, _
#define R_fused_subsi32_cc _
#define HR_fused_subsi32_cc 0
#define K_fused_subsi32_cc 1
#define OPS_fused_subsi32_cc {0, PAIR_OP_REG8}
#define F_fused_andsi32_cc f_fused_opsi, ands, w, cc, _, _
#define R_fused_andsi32_cc _
#define HR_fused_andsi32_cc 0
#define K_fused_andsi32_cc 1
#define OPS_fused_andsi32_cc {0, PAIR_OP_REG8}
#define F_fused_andsr32_cc f_fused_opsr, ands, w, cc, _, _
#define R_fused_andsr32_cc _
#define HR_fused_andsr32_cc 0
#define K_fused_andsr32_cc 1
#define OPS_fused_andsr32_cc {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_cc f_fused_ldcmpr, 32, w, cc, _, _
#define R_fused_ldcmpr32_cc _
#define HR_fused_ldcmpr32_cc 0
#define K_fused_ldcmpr32_cc 0
#define OPS_fused_ldcmpr32_cc {0, PAIR_OP_NONE}
#define F_fused_subsi32_mi f_fused_opsi, subs, w, mi, _, _
#define R_fused_subsi32_mi _
#define HR_fused_subsi32_mi 0
#define K_fused_subsi32_mi 1
#define OPS_fused_subsi32_mi {0, PAIR_OP_REG8}
#define F_fused_andsi32_mi f_fused_opsi, ands, w, mi, _, _
#define R_fused_andsi32_mi _
#define HR_fused_andsi32_mi 0
#define K_fused_andsi32_mi 1
#define OPS_fused_andsi32_mi {0, PAIR_OP_REG8}
#define F_fused_andsr32_mi f_fused_opsr, ands, w, mi, _, _
#define R_fused_andsr32_mi _
#define HR_fused_andsr32_mi 0
#define K_fused_andsr32_mi 1
#define OPS_fused_andsr32_mi {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_mi f_fused_ldcmpr, 32, w, mi, _, _
#define R_fused_ldcmpr32_mi _
#define HR_fused_ldcmpr32_mi 0
#define K_fused_ldcmpr32_mi 0
#define OPS_fused_ldcmpr32_mi {0, PAIR_OP_NONE}
#define F_fused_subsi32_pl f_fused_opsi, subs, w, pl, _, _
#define R_fused_subsi32_pl _
#define HR_fused_subsi32_pl 0
#define K_fused_subsi32_pl 1
#define OPS_fused_subsi32_pl {0, PAIR_OP_REG8}
#define F_fused_andsi32_pl f_fused_opsi, ands, w, pl, _, _
#define R_fused_andsi32_pl _
#define HR_fused_andsi32_pl 0
#define K_fused_andsi32_pl 1
#define OPS_fused_andsi32_pl {0, PAIR_OP_REG8}
#define F_fused_andsr32_pl f_fused_opsr, ands, w, pl, _, _
#define R_fused_andsr32_pl _
#define HR_fused_andsr32_pl 0
#define K_fused_andsr32_pl 1
#define OPS_fused_andsr32_pl {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_pl f_fused_ldcmpr, 32, w, pl, _, _
#define R_fused_ldcmpr32_pl _
#define HR_fused_ldcmpr32_pl 0
#define K_fused_ldcmpr32_pl 0
#define OPS_fused_ldcmpr32_pl {0, PAIR_OP_NONE}
#define F_fused_subsi32_vs f_fused_opsi, subs, w, vs, _, _
#define R_fused_subsi32_vs _
#define HR_fused_subsi32_vs 0
#define K_fused_subsi32_vs 1
#define OPS_fused_subsi32_vs {0, PAIR_OP_REG8}
#define F_fused_andsi32_vs f_fused_opsi, ands, w, vs, _, _
#define R_fused_andsi32_vs _
#define HR_fused_andsi32_vs 0
#define K_fused_andsi32_vs 1
#define OPS_fused_andsi32_vs {0, PAIR_OP_REG8}
#define F_fused_andsr32_vs f_fused_opsr, ands, w, vs, _, _
#define R_fused_andsr32_vs _
#define HR_fused_andsr32_vs 0
#define K_fused_andsr32_vs 1
#define OPS_fused_andsr32_vs {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_vs f_fused_ldcmpr, 32, w, vs, _, _
#define R_fused_ldcmpr32_vs _
#define HR_fused_ldcmpr32_vs 0
#define K_fused_ldcmpr32_vs 0
#define OPS_fused_ldcmpr32_vs {0, PAIR_OP_NONE}
#define F_fused_subsi32_vc f_fused_opsi, subs, w, vc, _, _
#define R_fused_subsi32_vc _
#define HR_fused_subsi32_vc 0
#define K_fused_subsi32_vc 1
#define OPS_fused_subsi32_vc {0, PAIR_OP_REG8}
#define F_fused_andsi32_vc f_fused_opsi, ands, w, vc, _, _
#define R_fused_andsi32_vc _
#define HR_fused_andsi32_vc 0
#define K_fused_andsi32_vc 1
#define OPS_fused_andsi32_vc {0, PAIR_OP_REG8}
#define F_fused_andsr32_vc f_fused_opsr, ands, w, vc, _, _
#define R_fused_andsr32_vc _
#define HR_fused_andsr32_vc 0
#define K_fused_andsr32_vc 1
#define OPS_fused_andsr32_vc {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_vc f_fused_ldcmpr, 32, w, vc, _, _
#define R_fused_ldcmpr32_vc _
#define HR_fused_ldcmpr32_vc 0
#define K_fused_ldcmpr32_vc 0
#define OPS_fused_ldcmpr32_vc {0, PAIR_OP_NONE}
#define F_fused_subsi32_hi f_fused_opsi, subs, w, hi, _, _
#define R_fused_subsi32_hi _
#define HR_fused_subsi32_hi 0
#define K_fused_subsi32_hi 1
#define OPS_fused_subsi32_hi {0, PAIR_OP_REG8}
#define F_fused_andsi32_hi f_fused_opsi, ands, w, hi, _, _
#define R_fused_andsi32_hi _
#define HR_fused_andsi32_hi 0
#define K_fused_andsi32_hi 1
#define OPS_fused_andsi32_hi {0, PAIR_OP_REG8}
#define F_fused_andsr32_hi f_fused_opsr, ands, w, hi, _, _
#define R_fused_andsr32_hi _
#define HR_fused_andsr32_hi 0
#define K_fused_andsr32_hi 1
#define OPS_fused_andsr32_hi {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_hi f_fused_ldcmpr, 32, w, hi, _, _
#define R_fused_ldcmpr32_hi _
#define HR_fused_ldcmpr32_hi 0
#define K_fused_ldcmpr32_hi 0
#define OPS_fused_ldcmpr32_hi {0, PAIR_OP_NONE}
#define F_fused_subsi32_ls f_fused_opsi, subs, w, ls, _, _
#define R_fused_subsi32_ls _
#define HR_fused_subsi32_ls 0
#define K_fused_subsi32_ls 1
#define OPS_fused_subsi32_ls {0, PAIR_OP_REG8}
#define F_fused_andsi32_ls f_fused_opsi, ands, w, ls, _, _
#define R_fused_andsi32_ls _
#define HR_fused_andsi32_ls 0
#define K_fused_andsi32_ls 1
#define OPS_fused_andsi32_ls {0, PAIR_OP_REG8}
#define F_fused_andsr32_ls f_fused_opsr, ands, w, ls, _, _
#define R_fused_andsr32_ls _
#define HR_fused_andsr32_ls 0
#define K_fused_andsr32_ls 1
#define OPS_fused_andsr32_ls {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_ls f_fused_ldcmpr, 32, w, ls, _, _
#define R_fused_ldcmpr32_ls _
#define HR_fused_ldcmpr32_ls 0
#define K_fused_ldcmpr32_ls 0
#define OPS_fused_ldcmpr32_ls {0, PAIR_OP_NONE}
#define F_fused_subsi32_ge f_fused_opsi, subs, w, ge, _, _
#define R_fused_subsi32_ge _
#define HR_fused_subsi32_ge 0
#define K_fused_subsi32_ge 1
#define OPS_fused_subsi32_ge {0, PAIR_OP_REG8}
#define F_fused_andsi32_ge f_fused_opsi, ands, w, ge, _, _
#define R_fused_andsi32_ge _
#define HR_fused_andsi32_ge 0
#define K_fused_andsi32_ge 1
#define OPS_fused_andsi32_ge {0, PAIR_OP_REG8}
#define F_fused_andsr32_ge f_fused_opsr, ands, w, ge, _, _
#define R_fused_andsr32_ge _
#define HR_fused_andsr32_ge 0
#define K_fused_andsr32_ge 1
#define OPS_fused_andsr32_ge {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_ge f_fused_ldcmpr, 32, w, ge, _, _
#define R_fused_ldcmpr32_ge _
#define HR_fused_ldcmpr32_ge 0
#define K_fused_ldcmpr32_ge 0
#define OPS_fused_ldcmpr32_ge {0, PAIR_OP_NONE}
#define F_fused_subsi32_lt f_fused_opsi, subs, w, lt, _, _
#define R_fused_subsi32_lt _
#define HR_fused_subsi32_lt 0
#define K_fused_subsi32_lt 1
#define OPS_fused_subsi32_lt {0, PAIR_OP_REG8}
#define F_fused_andsi32_lt f_fused_opsi, ands, w, lt, _, _
#define R_fused_andsi32_lt _
#define HR_fused_andsi32_lt 0
#define K_fused_andsi32_lt 1
#define OPS_fused_andsi32_lt {0, PAIR_OP_REG8}
#define F_fused_andsr32_lt f_fused_opsr, ands, w, lt, _, _
#define R_fused_andsr32_lt _
#define HR_fused_andsr32_lt 0
#define K_fused_andsr32_lt 1
#define OPS_fused_andsr32_lt {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_lt f_fused_ldcmpr, 32, w, lt, _, _
#define R_fused_ldcmpr32_lt _
#define HR_fused_ldcmpr32_lt 0
#define K_fused_ldcmpr32_lt 0
#define OPS_fused_ldcmpr32_lt {0, PAIR_OP_NONE}
#define F_fused_subsi32_gt f_fused_opsi, subs, w, gt, _, _
#define R_fused_subsi32_gt _
#define HR_fused_subsi32_gt 0
#define K_fused_subsi32_gt 1
#define OPS_fused_subsi32_gt {0, PAIR_OP_REG8}
#define F_fused_andsi32_gt f_fused_opsi, ands, w, gt, _, _
#define R_fused_andsi32_gt _
#define HR_fused_andsi32_gt 0
#define K_fused_andsi32_gt 1
#define OPS_fused_andsi32_gt {0, PAIR_OP_REG8}
#define F_fused_andsr32_gt f_fused_opsr, ands, w, gt, _, _
#define R_fused_andsr32_gt _
#define HR_fused_andsr32_gt 0
#define K_fused_andsr32_gt 1
#define OPS_fused_andsr32_gt {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_gt f_fused_ldcmpr, 32, w, gt, _, _
#define R_fused_ldcmpr32_gt _
#define HR_fused_ldcmpr32_gt 0
#define K_fused_ldcmpr32_gt 0
#define OPS_fused_ldcmpr32_gt {0, PAIR_OP_NONE}
#define F_fused_subsi32_le f_fused_opsi, subs, w, le, _, _
#define R_fused_subsi32_le _
#define HR_fused_subsi32_le 0
#define K_fused_subsi32_le 1
#define OPS_fused_subsi32_le {0, PAIR_OP_REG8}
#define F_fused_andsi32_le f_fused_opsi, ands, w, le, _, _
#define R_fused_andsi32_le _
#define HR_fused_andsi32_le 0
#define K_fused_andsi32_le 1
#define OPS_fused_andsi32_le {0, PAIR_OP_REG8}
#define F_fused_andsr32_le f_fused_opsr, ands, w, le, _, _
#define R_fused_andsr32_le _
#define HR_fused_andsr32_le 0
#define K_fused_andsr32_le 1
#define OPS_fused_andsr32_le {0, PAIR_OP_REG8}
#define F_fused_ldcmpr32_le f_fused_ldcmpr, 32, w, le, _, _
#define R_fused_ldcmpr32_le _
#define HR_fused_ldcmpr32_le 0
#define K_fused_ldcmpr32_le 0
#define OPS_fused_ldcmpr32_le {0, PAIR_OP_NONE}
#define F_ldp32_fast f_ldp, 64, 4, w17, w25, _
#define R_ldp32_fast _
#define HR_ldp32_fast 0
#define K_ldp32_fast 1
#define OPS_ldp32_fast {1, PAIR_OP_SLOT}
#define NP_ldp32_fast 4
#define F_stp32_fast f_stp, 64, 4, w17, w25, _
#define R_stp32_fast _
#define HR_stp32_fast 0
#define K_stp32_fast 1
#define OPS_stp32_fast {1, PAIR_OP_SLOT}
#define NP_stp32_fast 4
#define F_ldp32_post f_ldp_wb, 64, 4, w17, w25, 0
#define R_ldp32_post _
#define HR_ldp32_post 0
#define K_ldp32_post 1
#define OPS_ldp32_post {1, PAIR_OP_SLOT}
#define NP_ldp32_post 4
#define F_stp32_post f_stp_wb, 64, 4, w17, w25, 0
#define R_stp32_post _
#define HR_stp32_post 0
#define K_stp32_post 1
#define OPS_stp32_post {1, PAIR_OP_SLOT}
#define NP_stp32_post 4
#define F_ldp32_pre f_ldp_wb, 64, 4, w17, w25, 1
#define R_ldp32_pre _
#define HR_ldp32_pre 0
#define K_ldp32_pre 1
#define OPS_ldp32_pre {1, PAIR_OP_SLOT}
#define NP_ldp32_pre 4
#define F_stp32_pre f_stp_wb, 64, 4, w17, w25, 1
#define R_stp32_pre _
#define HR_stp32_pre 0
#define K_stp32_pre 1
#define OPS_stp32_pre {1, PAIR_OP_SLOT}
#define NP_stp32_pre 4

// ---- generated: the pairs ----
FUSE2(ospec_adcs64, ospec_umulh)
FUSE2(mov_const, load64_fast)
FUSE2(ospec_umulh, ospec_adcs64)
FUSE2(ospec_ror64, ospec_addr64)
FUSE2(load64_fast, load64_fast)
FUSE2(ldp64_fast, ldp64_fast)
FUSE2(ospec_addr64, ospec_ror64)
FUSE2(ospec_mul64, ospec_adcs64)
FUSE2(load64_fast, ospec_addi64)
FUSE2(ospec_addr64, ospec_eorr64)
FUSE2(ospec_eorr32, ospec_addr32)
FUSE2(ospec_addr32, ospec_eorr32)
FUSE2(mov_const, mov_const)
FUSE2(ospec_addr64, ospec_addr64)
FUSE2(ldp64_post, ret_cached)
FUSE2(ospec_adcs64, ospec_mul64)
FUSE2(ospec_eorr64, ospec_ror64)
FUSE2(ospec_addi64, stp64_fast)
FUSE2(vspec_umov64, vspec_umov64)
FUSE2(stp64_fast, vspec_umov64)
FUSE2(ospec_eorr64, ospec_eorr64)
FUSE2(load64_fast, store64_fast)
FUSE2(ospec_eorr64, ospec_addr64)
FUSE2(ospec_addi64, br_cached)
FUSE2(stp64_pre, ospec_addi64)
FUSE2(ospec_andr64, ospec_andr64)
FUSE2(ldp64_fast, ldp64_post)
FUSE2(ospec_ror64, ospec_eorr64)
FUSE2(vspec_umov64, bl)
FUSE2(ospec_adcs64_nf, ospec_adcs64_nf)
FUSE2(ospec_addi64, store64_fast)
FUSE2(load64_fast, vspec_umov64)
FUSE2(vspec_umov64, stp64_fast)
FUSE2(load64_fast, cbz_x)
FUSE2(vspec_umov64, load64_fast)
FUSE2(vspec_umov64, mov_const)
FUSE2(store64_fast, store64_fast)
FUSE2(mov_const, ospec_addi64)
FUSE2(load64_fast, ospec_addr64)
FUSE2(ospec_addsr64, ospec_umulh)
FUSE2(store64_fast, mov_const)
FUSE2(load64_fast, mov_const)
FUSE2(ospec_addi64, load64_fast)
FUSE2(stp64_fast, stp64_fast)
FUSE2(stp64_fast, ospec_addi64)
FUSE2(ospec_adcs64, ospec_adcs64_nf)
FUSE2(ospec_ubfm32, ospec_mul32)
FUSE2(ospec_mul32, fused_cmpr32_ls)
FUSE2(ospec_mul64, ospec_addsr64)
FUSE2(store64_fast, load64_fast)
FUSE2(stp64_fast, mov_const)
FUSE2(store64_fast, vspec_umov64)
FUSE2(vspec_umov64, ospec_addi64)
FUSE2(load64_fast, load32_fast)
FUSE2(load64_fast, stp64_fast)
FUSE2(load64_fast, load8_fast)
FUSE2(load64_fast, cbnz_x)
FUSE2(ospec_addsr64, ospec_mul64)
FUSE2(ospec_ubfm32, ospec_ubfm32)
FUSE2(mov_const, bl)
FUSE2(ospec_addi64, ospec_mul64)
FUSE2(load8_fast, cbnz_w_bk)
FUSE2(load32_fast, mov_const)
FUSE2(vspec_umov32, vspec_umov64)
FUSE2(load32_fast, load64_fast)
FUSE2(ospec_addi64, mov_const)
FUSE2(ospec_addi64, ospec_addi64)
FUSE2(ospec_addi64, fused_cmpi32_hi)
FUSE2(load64_fast, ldp64_fast)
FUSE2(ospec_mul64, ospec_addi64)
FUSE2(ospec_adcs64_nf, cbnz_x_bk)
FUSE2(stp64_fast, vspec_umov32)
FUSE2(ospec_ubfm32, ospec_andi32)
FUSE2(ospec_addi32, ospec_addi64)
FUSE2(vspec_umov64, ldp64_fast)
FUSE2(mov_const, store64_fast)
FUSE2(mov_const, b)
FUSE2(mov_const, bcond_ne)
FUSE2(load64_fast, ospec_ubfm64)
FUSE2(ospec_addi64, b)
FUSE2(load64_fast, ospec_subsr64)
FUSE2(load8_fast, cbz_w)
FUSE2(ospec_ubfm64, ospec_addr32)
FUSE2(vspec_umov64, vspec_umov32)
FUSE2(ospec_subsr64, mov_const)
FUSE2(load64_rxl, ospec_andr64)
FUSE2(ospec_andr64, ospec_orrr64)
FUSE2(ospec_subi32, load64_rxl)
FUSE2(load64_rxl, ospec_subi32)
FUSE2(store64_fast, b)
FUSE2(ospec_addi64, ospec_orrr64)
FUSE2(ospec_orrr64, ospec_andr64)
FUSE2(ospec_orrr64, fused_cmpr32_ne)
FUSE2(ospec_orrr64, ospec_orrr64)
FUSE2(load64_fast, ospec_eorr32)
FUSE2(ospec_andr64, ospec_addi32)
FUSE2(ospec_sbfm64, ospec_orrr64)
FUSE2(ospec_orrr64, ospec_sbfm64)
FUSE2(ospec_eorr32, load64_rxl)
FUSE2(load64_rxl, ospec_eonr32)
FUSE2(ospec_eonr32, load64_rxl)
FUSE2(load32_fast, load32_fast)
FUSE2(load64_fast, ldp64_post)
FUSE2(load8_fast, ospec_addi64)
FUSE2(vspec_umov64, load8_fast)
FUSE2(ospec_mul64, ospec_mul64)
FUSE2(vspec_umov64, cbz_x)
FUSE2(load8_fast, load64_fast)
FUSE2(ospec_addi64, bl)
FUSE2(ospec_addr64, load64_fast)
FUSE2(stp64_pre, mov_const)
FUSE2(mov_const, load32_fast)
FUSE2(ospec_umulh, load64_rxl)
FUSE2(store32_fast, load64_fast)
FUSE2(mov_const, stp64_fast)
FUSE2(store64_fast, bl)
FUSE2(load16_rxu, mov_const)
FUSE2(load16_rxl, fused_cmpr32_hi)
FUSE2(load64_fast, ospec_subr64)
FUSE2(ospec_umulh, ospec_adcz64)
FUSE2(vspec_umov64, store64_fast)
FUSE2(load64_fast, ospec_andi64)
FUSE2(mov_const, load8_fast)
FUSE2(ospec_addi64, vspec_umov64)
FUSE2(load64_rxl, ospec_adcs64)
FUSE2(ldp64_fast, ospec_addi64)
FUSE2(load64_fast, ret_cached)
FUSE2(load32_fast, cbnz_w)
FUSE2(stp64_pre, vspec_umov64)
FUSE2(mov_const, ospec_add_sxth64)
FUSE2(ospec_add_sxth64, br_cached)
FUSE2(load32_fast, vspec_umov64)
FUSE2(ospec_addr64, store64_fast)
FUSE2(store64_fast, ospec_addi64)
FUSE2(load8_fast, cbnz_w)
FUSE2(load16_rxu, fused_cmpr32_hi)
FUSE2(mov_const, vspec_umov64)
FUSE2(load8_fast, fused_cmpi32_eq)
FUSE2(ospec_subr32, ospec_subr_lsr32)
FUSE2(load64_fast, tb_z)
FUSE2(mov_const, ldp64_fast)
FUSE2(load64_fast, store32_fast)
FUSE2(vspec_umov32, stp64_fast)
FUSE2(ospec_addi32, ospec_subr32)
FUSE2(stp64_fast, load64_fast)
FUSE2(ospec_addi64, fused_cmpr64_ne)
FUSE2(load32_fast, cbz_w)
FUSE2(ospec_ubfm64, ospec_addr64)
FUSE2(load8_fast, vspec_umov64)
FUSE2(mov_const, ret_cached)
FUSE2(ospec_addi32, store32_fast)
FUSE2(ospec_subi64, store64_fast)
FUSE2(load64_fast, fused_cmpi32_ne)
FUSE2(vspec_umov64, load32_fast)
FUSE2(store64_fast, load8_fast)
FUSE2(load64_rxs, br_cached)
FUSE2(ospec_andi32, load64_rxs)
FUSE2(ospec_subr32, ospec_ubfm64)
FUSE2(ospec_mul64, ospec_adc64)
FUSE2(vspec_umov64, fused_cmpi32_eq)
FUSE2(store64_fast, ldp64_fast)
FUSE2(ospec_umulh, ospec_mul64)
FUSE2(load64_fast, vspec_umov32)
FUSE2(load64_fast, b)
FUSE2(vspec_umov32, mov_const)
FUSE2(load32_fast, tb_nz)
FUSE2(store64_fast, cbz_x)
FUSE2(ospec_subr32, b)
FUSE2(ldp64_fast, vspec_umov64)
FUSE2(vspec_umov32, ldp64_fast)
FUSE2(vspec_umov64, b)
FUSE2(ospec_adc64, ospec_mul64)
FUSE2(load8_fast, tb_nz)
FUSE2(ospec_addi64, fused_cmpi32_ne)
FUSE2(ospec_addr32, store16_fast)
FUSE2(mov_const, store32_fast)
FUSE2(ospec_subr_lsr32, ospec_addi32)
FUSE2(load8_fast, load8_fast)
FUSE2(stp64_fast, store64_fast)
FUSE2(load8_fast, ospec_andi32)
FUSE2(ospec_subi64, load64_fast)
FUSE2(ldp64_fast, load64_fast)
FUSE2(load64_fast, bl)
FUSE2(ldp64_fast, ospec_adcs64)
FUSE2(load64_fast, blr_cached)
FUSE2(load64_fast, cbz_x_bk)
FUSE2(ospec_addi64, blr_cached)
FUSE2(ospec_addi64, fused_cmpi32_eq)
FUSE2(store64_fast, store32_fast)
FUSE2(load8_fast, ospec_addr32)
FUSE2(load64_fast, tb_nz)
FUSE2(vspec_umov32, load64_fast)
FUSE2(store32_fast, bl)
FUSE2(vspec_umov32, load8_fast)
FUSE2(load64_fast, ospec_subi64)
FUSE2(ldp64_fast, mov_const)
FUSE2(ospec_andi32, mov_const)
FUSE2(ospec_andi32, ospec_ubfm32)
FUSE2(ospec_addr32, cbz_w)
FUSE2(ospec_addsr64, ospec_subr64)
FUSE2(load8_fast, mov_const)
FUSE2(load64_rxl, load64_fast)
FUSE2(load64_fast, load16_fast)
FUSE2(store32_fast, store64_fast)
FUSE2(ospec_adcs64, ldp64_fast)
FUSE2(ospec_addi64, load32_fast)
FUSE2(load64_fast, load16_rxu)
FUSE2(load8_fast, fused_cmpr32_ne)
FUSE2(ospec_addr32, ospec_addr32)
FUSE2(load32_fast, store32_fast)
FUSE2(ospec_addr32, cbnz_w_bk)
FUSE2(ospec_adcz64, ospec_mul64)
FUSE2(load32_fast, ospec_andr32)
FUSE2(load64_fast, ospec_andi32)
FUSE2(store16_rxl, ospec_ubfm64)
FUSE2(vspec_umov64, ospec_addr64)
FUSE2(ospec_madd32, ospec_addr32)
FUSE2(ospec_mul64, ospec_subi64)
FUSE2(ospec_addr_lsl64, load64_fast)
FUSE2(ospec_addi64, ospec_subi64)
FUSE2(ospec_addr64, fused_cmpr64_cs)
FUSE2(ospec_subi32, fused_cmpi32_ls)
FUSE2(ospec_adcs64_nf, ldp64_fast)
FUSE2(ospec_addr32, store16_rxl)
FUSE2(ospec_addi64, fused_cmpr64_eq)
FUSE2(ospec_ubfm64, ospec_addr_lsl64)
FUSE2(load64_fast, cbnz_x_bk)
FUSE2(ospec_andi32, fused_cmpi32_eq)
FUSE2(load8_fast, tb_z)
FUSE2(ospec_mul64, ospec_adcz64)
FUSE2(store64_fast, fused_cmpi32_hi)
FUSE2(load32_fast, ospec_andi32)
FUSE2(load64_rxl, ospec_addsr64)
FUSE2(store64_fast, load32_fast)
FUSE2(ospec_subi64, ospec_mul64)
FUSE2(ospec_adcs64_nf, ospec_adc64_nf)
FUSE2(ospec_adc64_nf, cbnz_x_bk)
FUSE2(ospec_mul64, ospec_andi64)
FUSE2(ospec_andi64, ospec_mul64)
FUSE2(store32_fast, b)
FUSE2(ospec_sbfm64, mov_const)
FUSE2(load32_fast, ospec_addi64)
FUSE2(load8_rxs, vspec_umov64)
FUSE2(store16_fast, ospec_add_uxtw64)
FUSE2(ospec_sbfm32, cbz_w)
FUSE2(vspec_umov32, b)
FUSE2(load64_fast, ospec_ubfm32)
FUSE2(ospec_ubfm64, ospec_addi64)
FUSE2(ospec_addi32, ospec_andr32)
FUSE2(ospec_ubfm64, load16_rxu)
FUSE2(load32_fast, store64_fast)
FUSE2(ospec_subi64, ospec_subi64)
FUSE2(load64_fast, load64_rxl)
FUSE2(ospec_subi32, ospec_andi32)
FUSE2(load64_rxl, cbz_x)
FUSE2(ospec_addr32, bcond_ne)
FUSE2(load8_rxu, load8_rxu)
FUSE2(ospec_addr_lsl32, ospec_addr32)
FUSE2(ospec_addi64, ldp64_fast)
FUSE2(ospec_add_uxtw64, load16_rxu)
FUSE2(ospec_ror64, load64_fast)
FUSE2(vspec_umov32, bl)
FUSE2(ospec_addi64, fused_cmpi64_ne)
FUSE2(store64_fast, ret_cached)
FUSE2(load64_fast, ospec_eorr64)
FUSE2(ospec_andi32, tb_z)
FUSE2(ospec_subr64, ospec_adcs64)
FUSE2(ospec_sbfm32, ospec_addi32)
FUSE2(ospec_subr32, ospec_sbfm32)
FUSE2(ospec_ubfm32, ospec_subsi32)
FUSE2(ospec_subsi32, ospec_subr32)
FUSE2(ospec_andr32, ospec_addr_lsl32)
FUSE2(ospec_addi64, ospec_addr64)
FUSE2(vspec_umov32, vspec_umov32)
FUSE2(ospec_subi64, load32_fast)
FUSE2(ospec_andi64, load64_fast)
FUSE2(load16_fast, load64_fast)
FUSE2(vspec_umov32, ospec_addi64)
FUSE2(ospec_andi32, store32_fast)
FUSE2(ospec_addr64, ospec_addi64)
FUSE2(ldp64_fast, vspec_umov32)
FUSE2(ospec_addi32, fused_cmpr32_eq)
FUSE2(load32_rxl, ospec_addr32)
FUSE2(store32_fast, vspec_umov64)
FUSE2(ospec_addr64, load8_rxl)
FUSE2(vspec_umov64, store32_fast)
FUSE2(load32_fast, stp64_fast)
FUSE2(ospec_addr64, bl)
FUSE2(ospec_mul64, ospec_umulh)
FUSE2(ospec_subr64, fused_cmpi64_hi)
FUSE2(ospec_subr64, store64_fast)
FUSE2(ospec_addr64, load64_rxl)
FUSE2(ospec_addi64, ospec_ubfm32)
FUSE2(load32_fast, tb_z)
FUSE2(mov_const, ospec_orrr32)
FUSE2(store32_fast, mov_const)
FUSE2(load32_fast, ospec_eorr32)
FUSE2(load64_fast, ospec_addi32)
FUSE2(vspec_umov64, blr_cached)
FUSE2(ospec_addr_lsl64, load16_rxl)
FUSE2(load8_fast, fused_cmpi32_ne)
FUSE2(ospec_ror64, ospec_ror64)
FUSE2(ospec_eorr64, load64_fast)
FUSE2(ospec_subr32, ospec_subr32)
FUSE2(ospec_andi32, ospec_orr_lsl32)
FUSE2(load16_fast, ospec_addi64)
FUSE2(ospec_ubfm32, load16_fast)
FUSE2(ospec_andr64, ospec_add_uxth64)
FUSE2(load16_fast, load16_rxs)
FUSE2(load8_rxu, fused_cmpr32_eq)
FUSE2(store32_fast, store32_fast)
FUSE2(ospec_andi32, ospec_andi32)
FUSE2(store32_fast, load32_fast)
FUSE2(ospec_addi64, load8_fast)
FUSE2(ospec_addr64, store64_rxl)
FUSE2(load8_fast, cbz_w_bk)
FUSE2(load32_fast, fused_cmpi32_hi)
FUSE2(load8_fast, ospec_addr_lsl64)
FUSE2(store32_fast, load8_fast)
FUSE2(mov_const, ospec_andi32)
FUSE2(ospec_ubfm32, ospec_orr_lsl32)
FUSE2(mov_const, ospec_andr32)
FUSE2(ospec_orr_lsl32, ospec_ubfm32)
FUSE2(ospec_and_lsl32, ospec_addr32)
FUSE2(stp64_fast, ldp64_fast)
FUSE2(ospec_addi64, load16_fast)
FUSE2(store8_rxl, ospec_addi64)
FUSE2(load16_fast, mov_const)
FUSE2(ospec_addi64, ospec_subr64)
FUSE2(load64_fast, fused_cmpi32_eq)
FUSE2(ldp64_fast, ospec_ubfm32)
FUSE2(ospec_ubfm64, load16_rxl)
FUSE2(load16_rxs, load8_fast)
FUSE2(ospec_add_uxth64, cbnz_w)
FUSE2(loads8_64_fast, tb_z)
FUSE2(loads8_32_fast, ospec_andi32)
FUSE2(ospec_orrr32, b)
FUSE2(mov_const, ospec_ubfm64)
FUSE2(ospec_addr64, load16_rxl)
FUSE2(mov_const, cbz_x)
FUSE2(ospec_adcs64, load64_rxl)
FUSE2(mov_const, ospec_addr64)
FUSE2(ospec_subr32, mov_const)
FUSE2(stp64_fast, load32_fast)
FUSE2(ospec_addr64, cbz_x)
FUSE2(mov_const, vspec_umov32)
FUSE2(ospec_andi32, fused_cmpi32_hi)
FUSE2(mov_const, ospec_subr32)
FUSE2(vspec_umov32, store64_fast)
FUSE2(ospec_addsr64, ospec_adcs64_nf)
FUSE2(ospec_orr_lsl32, tb_z)
FUSE2(ospec_subi32, store32_fast)
FUSE2(ospec_andi32, load64_fast)
FUSE2(ospec_addr64, stp64_fast)
FUSE2(ospec_addr64, vspec_umov64)
FUSE2(ospec_andi32, ospec_orrr32)
FUSE2(vspec_umov64, ldp64_post)
FUSE2(ospec_ubfm64, load64_rxl)
FUSE2(ospec_eorr32, ospec_ubfm64)
FUSE2(store16_fast, ospec_addr_lsl64)
FUSE2(vspec_umov64, cbnz_x_bk)
FUSE2(load8_fast, ospec_subi32)
FUSE2(ospec_addi64, load32_rxl)
FUSE2(ospec_ubfm64, load64_fast)
FUSE2(load16_fast, ospec_ubfm32)
FUSE2(load32_fast, ospec_addr32)
FUSE2(ospec_addr64, mov_const)
FUSE2(ldp64_post, b)
FUSE2(stp64_fast, bl)
FUSE2(ospec_addr_lsl64, load32_fast)
FUSE2(load8_rxl, load8_rxl)
FUSE2(store8_fast, store8_fast)
FUSE2(store32_fast, ospec_addi64)
FUSE2(ospec_sbcs64, ldp64_fast)
FUSE2(ldp64_fast, b)
FUSE2(ldp64_post, mov_const)
FUSE2(load32_fast, fused_cmpi32_eq)
FUSE2(load16_fast, store64_fast)
FUSE2(load64_fast, ospec_sbfm64)
FUSE2(ospec_ubfm64, mov_const)
FUSE2(load64_fast, load16_rxl)
FUSE2(ldp64_fast, store64_fast)
FUSE2(load32_fast, tb_z_bk)
FUSE2(ospec_orrr32, store32_fast)
FUSE2(ospec_sbfm32, b)
FUSE2(ospec_addr32, ospec_sbfm32)
FUSE2(ldp64_fast, ospec_mul64)
FUSE2(ospec_addi64, ospec_ubfm64)
FUSE2(vspec_umov64, ospec_subi64)
FUSE2(load8_fast, load32_rxs)
FUSE2(ospec_ubfm32, ospec_ubfm64)
FUSE2(ospec_andi64, fused_cmpr64_cs)
FUSE2(ospec_ubfm64, load32_rxl)
FUSE2(ospec_andr32, ospec_ubfm64)
FUSE2(ospec_subi64, ospec_ubfm64)
FUSE2(load8_fast, load32_rxl)
FUSE2(load16_fast, fused_cmpr32_hi)
FUSE2(store64_fast, vspec_umov32)
FUSE2(ospec_ubfm64, ospec_subr32)
FUSE2(load16_fast, vspec_umov64)
FUSE2(store32_fast, vspec_umov32)
FUSE2(load16_fast, fused_cmpi32_eq)
FUSE2(ospec_addi64, store32_fast)
FUSE2(store64_fast, ospec_addr64)
FUSE2(ospec_addr64, load8_fast)
FUSE2(ospec_addi64, load64_rxl)
FUSE2(stp64_fast, load8_fast)
FUSE2(load16_fast, ospec_subi32)
FUSE2(ospec_addi64, fused_cmpr64_ls)
FUSE2(ospec_add_uxtw64, store64_fast)
FUSE2(load8_fast, load16_fast)
FUSE2(ospec_addi32, fused_cmpr32_lt)
FUSE2(load64_fast, loads32_64_fast)
FUSE2(ldp64_fast, ospec_addr64)
FUSE2(ospec_andi32, ospec_subi32)
FUSE2(ldp64_fast, ospec_subr64)
FUSE2(ldp64_fast, stp64_fast)
FUSE2(ospec_addsr64, store64_fast)
FUSE2(ospec_ubfm64, stp64_fast)
FUSE2(ospec_addr_lsl64, ospec_addi64)
FUSE2(ldp64_fast, ospec_sbcs64)
FUSE2(vspec_umov32, ospec_andi32)
FUSE2(ospec_andr64, tb_nz)
FUSE2(vspec_umov64, load16_fast)
FUSE2(ospec_addi32, load64_fast)
FUSE2(store8_fast, load64_fast)
FUSE2(ospec_sbfm64, ospec_addr64)
FUSE2(ospec_ubfm32, load64_rxl)
FUSE2(store64_fast, stp64_fast)
FUSE2(ospec_addr_lsl64, ospec_addi32)
FUSE2(load64_rxl, store64_fast)
FUSE2(store32_fast, ldp64_fast)
FUSE2(ospec_andi32, fused_cmpi32_ls)
FUSE2(ospec_addr32, mov_const)
FUSE2(ospec_addi64, ospec_andi64)
FUSE2(ospec_ubfm64, store16_fast)
FUSE2(ospec_andi32, tb_nz)
FUSE2(ospec_bicr64, ospec_bicr64)
FUSE2(load32_fast, fused_cmpi32_ne)
FUSE2(ospec_addr64, ospec_eor_ror64)
FUSE2(ospec_addi32, load32_fast)
FUSE2(store64_rxl, fused_cmpr64_hi)
FUSE2(ospec_andi32, ospec_ubfm64)
FUSE2(ospec_addr32, ospec_addi32)
FUSE2(ospec_addi64, ospec_addr_lsl64)
FUSE2(ospec_ubfm32, ospec_addr_lsl32)
FUSE2(stp64_fast, ospec_ubfm32)
FUSE2(vspec_umov64, ospec_ubfm64)
FUSE2(ospec_addi32, ospec_sbfm64)
FUSE2(store16_fast, load16_rxl)
FUSE2(ospec_mul64, ldp64_post)
FUSE2(store64_fast, ospec_orri64)
FUSE2(load32_fast, ospec_bicr32)
FUSE2(mov_const, store8_fast)
FUSE2(store64_fast, ospec_ubfm32)
FUSE2(ospec_add_sxtw64, ospec_addi64)
FUSE2(ospec_addr_lsl32, ospec_subi64)
FUSE2(ospec_bicr32, ospec_ubfm32)
FUSE2(load8_fast, store32_fast)
FUSE2(vspec_umov64, ospec_andi32)
FUSE2(ldp64_post, ospec_umulh)
FUSE2(stp64_fast, ospec_adcs64)
FUSE2(vspec_umov32, ospec_addi32)
FUSE2(load64_fast, load8_rxs)
FUSE2(load64_fast, cbz_w)
FUSE2(vspec_umov64, fused_cmpr64_eq)
FUSE2(ospec_andi64, ospec_orrr64)
FUSE2(ospec_addi32, vspec_umov32)
FUSE2(ospec_addi64, ospec_addi32)
FUSE2(ospec_addr64, load32_fast)
FUSE2(ospec_addi32, ospec_ubfm64)
FUSE2(ospec_sbcs64, stp64_fast)
FUSE2(ospec_ubfm32, tb_z)
FUSE2(load64_fast, ospec_addr_lsl64)
FUSE2(load16_fast, cbz_w)
FUSE2(ospec_subr_lsr32, ospec_subr32)
FUSE2(ospec_subr64, ospec_sbfm64)
FUSE2(ospec_umulh, stp64_fast)
FUSE2(stp64_fast, ospec_subi64)
FUSE2(ospec_andi64, load32_fast)
FUSE2(vspec_umov64, ospec_subi32)
FUSE2(ospec_andi32, store8_fast)
FUSE2(loads8_32_fast, load32_fast)
FUSE2(store64_fast, loads8_32_fast)
FUSE2(vspec_umov32, load32_fast)
FUSE2(store64_fast, fused_cmpr64_ls)
FUSE2(ospec_ubfm64, ospec_andi32)
FUSE2(ospec_andi32, vspec_umov64)
FUSE2(stp64_fast, ospec_sbcs64)
FUSE2(ospec_umulh, ospec_addsr64)
FUSE2(ospec_subr64, ldp64_fast)
FUSE2(ospec_subr32, fused_cmpr32_hi)
FUSE2(store64_fast, store16_rxl)
FUSE2(ospec_ubfm32, load64_fast)
FUSE2(load32_fast, ospec_addi32)
FUSE2(store16_fast, mov_const)
FUSE2(ospec_addr32, load32_fast)
FUSE2(load16_fast, ospec_andi32)
FUSE2(ospec_andr32, fused_cmpr32_ne)
FUSE2(ospec_ubfm64, vspec_umov32)
FUSE2(ospec_subi64, load8_fast)
FUSE2(vspec_umov32, cbnz_w)
FUSE2(ospec_addi64, tb_nz)
FUSE2(ospec_addr_lsl32, ospec_addr_lsl64)
FUSE2(load64_fast, ospec_ror64)
FUSE2(load32_fast, b)
FUSE2(load64_rxs, cbz_x)
FUSE2(store32_fast, fused_cmpi32_hi)
FUSE2(ospec_subi64, mov_const)
FUSE2(vspec_umov32, ospec_addr64)
FUSE2(ospec_bicr64, ospec_eorr64)
FUSE2(store64_fast, ospec_subi32)
FUSE2(load8_fast, store64_fast)
FUSE2(store64_fast, ospec_subi64)
FUSE2(vspec_umov64, cbnz_w)
FUSE2(ospec_subi64, cbz_w)
FUSE2(load8_rxl, fused_cmpr32_eq)
FUSE2(ospec_addi32, fused_cmpr32_ne)
FUSE2(ospec_addr64, ldp64_fast)
FUSE2(store64_fast, cbnz_x)
FUSE2(store64_fast, tb_nz)
FUSE2(mov_const, store16_fast)
FUSE2(ospec_subi64, fused_cmpi64_hi)
FUSE2(ospec_subi32, load64_fast)
FUSE2(load32_fast, ospec_subi32)
FUSE2(load64_fast, bcond_ne)
FUSE2(ospec_andr32, ospec_andr32)
FUSE2(load16_fast, load16_fast)
FUSE2(vspec_umov64, cbnz_x)
FUSE2(ospec_addr64, tb_nz)
FUSE2(store64_fast, ospec_andi64)
FUSE2(load16_fast, fused_cmpi32_ne)
FUSE2(load8_rxs, fused_cmpi32_ls)
FUSE2(vspec_umov32, cbz_w)
FUSE2(mov_const, load16_fast)
FUSE2(ospec_andr32, fused_cmpi32_eq)
FUSE2(load32_fast, cbnz_w_bk)
FUSE2(ospec_subr64, ospec_subr64)
FUSE2(stp64_fast, ospec_addr64)
FUSE2(ospec_subr32, store32_fast)
FUSE2(ospec_addi64, fused_cmpr64_hi)
FUSE2(ospec_subi64, ospec_andi64)
FUSE2(store32_fast, cbz_w)
FUSE2(stp64_fast, ospec_andi32)
FUSE2(ospec_ubfm64, load64_rxs)
FUSE2(load32_fast, cbz_w_bk)
FUSE2(ospec_addi64, load8_rxl)
FUSE2(ospec_addr32, store32_fast)
FUSE2(vspec_umov32, ospec_ubfm64)
FUSE2(load32_fast, fused_cmpi32_le)
FUSE2(ospec_sbfm64, load64_fast)
FUSE2(ospec_add_uxtw64, ospec_addr64)
FUSE2(mov_const, ldp64_post)
FUSE2(ospec_subi32, ospec_subi64)
FUSE2(load64_rxs, ospec_subi64)
FUSE2(ospec_addi64, cbz_w)
FUSE2(ospec_addr32, ospec_addi64)
FUSE2(load32_rxl, load32_rxl)
FUSE2(ospec_ubfm64, load32_fast)
FUSE2(ospec_orri32, store8_fast)
FUSE2(ospec_subr64, load8_fast)
FUSE2(load32_rxl, ospec_subr64)
FUSE2(store32_fast, tb_z)
FUSE2(ospec_umull, ospec_addr64)
FUSE2(ldp64_fast, load8_fast)
FUSE2(store64_fast, tb_z)
FUSE2(vspec_umov64, br_cached)
FUSE2(load32_fast, ospec_andi64)
FUSE2(load32_fast, ospec_addr_lsl64)
FUSE2(store32_fast, cbnz_w)
FUSE2(store16_fast, b)
FUSE2(ospec_subr64, load32_fast)
FUSE2(ospec_sub_uxtw64, load8_fast)
FUSE2(store16_fast, load64_fast)
FUSE2(ospec_andi64, store64_fast)
FUSE2(ospec_ubfm64, ospec_addr_lsl32)
FUSE2(ospec_addr_lsl32, ospec_subr_lsl32)
FUSE2(ospec_andr32, store32_fast)
FUSE2(load64_fast, ospec_addsr64)
FUSE2(ospec_addi32, mov_const)
FUSE2(ospec_addr64, fused_cmpr64_ne)
FUSE2(ospec_subi64, ospec_addr64)
FUSE2(ospec_subr64, mov_const)
FUSE2(load64_rxl, bl)
FUSE2(ospec_umull, ospec_ubfm64)
FUSE2(load64_fast, ospec_subi32)
FUSE2(mov_const, ospec_addi32)
FUSE2(ospec_andi32, ospec_addr64)
FUSE2(ospec_subr32, ospec_eorr32)
FUSE2(ospec_addr32, ospec_and_lsl32)
FUSE2(ospec_andi32, fused_cmpi32_ne)
FUSE2(ospec_eor_ror64, ospec_addr64)
