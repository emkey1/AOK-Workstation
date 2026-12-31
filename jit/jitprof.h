#ifndef JIT_JITPROF_H
#define JIT_JITPROF_H

// ISH_JIT_PROFILE=<file>: count how often each translated arm64/riscv64/ppc64 block
// is entered, and remember the guest instructions it was made from, so the
// dynamic instruction mix can be worked out afterwards (tools/jitprof-report.py).
// A measurement instrument, off by default; see jit/jitprof.c.

#include <stdbool.h>
#include <stdint.h>

enum jitprof_abi { JITPROF_ARM64 = 1, JITPROF_RISCV64 = 2, JITPROF_I386 = 3, JITPROF_AMD64 = 4, JITPROF_PPC64 = 5 };

struct jitprof_block;

// NULL when profiling is off (the common case, one load and a branch).
struct jitprof_block *jitprof_block_new(uint64_t addr, enum jitprof_abi abi);
// The block's execution counter, for the block_count gadget.
uint64_t *jitprof_counter(struct jitprof_block *block);
// One guest instruction of the block, in order (RVC expanded to 32 bits).
void jitprof_note(struct jitprof_block *block, uint32_t insn);
// x86 guests: the bytes one translation step consumed (one instruction, or a
// fused group), in order. The report disassembles them.
void jitprof_note_bytes(struct jitprof_block *block, const uint8_t *bytes, unsigned len);
// arm64: what one translation step put in the stream -- its first gadget, how
// many words, and how many guest instructions it consumed.
void jitprof_note_step(struct jitprof_block *block, uint64_t gadget, unsigned words, unsigned insns);
// x86 guests: the words one translation step put in the stream. The dump
// names every word that is a gadget's address ("<abi>x" lines, one token per
// step, its gadgets joined by '+'), for the gadget count per instruction.
void jitprof_note_words(struct jitprof_block *block, const unsigned long *code, unsigned n);
// The step just noted was fused onto the one before it by the pair pass
// (jit/gen.c's jit_pair_fuse): how = 1, or 2 or 3 when the pair hands the
// first's result to the second's first or second operand in a register. It
// goes into the step's instruction count as hundreds, so a "...g" line still
// names the gadgets as translated and also says what became of them
// (tools/jitprof-gadget-pairs.py --fused).
void jitprof_note_fused(struct jitprof_block *block, unsigned how);
// The step just noted and the one before it are a pair the pass knows,
// whether or not it made one of them (it fuses the first pair it comes to,
// and a fused step is not the head of another): how as above, as thousands.
void jitprof_note_fusable(struct jitprof_block *block, unsigned how);
// arm64: the step just noted could take its first (how = 1) or second (2)
// operand from the host register the step before it leaves its result in,
// whatever the two gadgets -- what a stitched gadget's body may forward
// (jit/gen.c's arm64_chain_note; docs/gadget_stitching_plan.md). As ten
// thousands.
void jitprof_note_chain(struct jitprof_block *block, unsigned how);
// arm64: the step just noted could take its first operand (shape bits 0-3)
// and its second (4-7) from the result of the step that many before it in
// the block, 0 none (jit/gen.c's arm64_chain_shape) -- what a stitched
// gadget's body may forward from any body before it in the run. As hundred
// thousands.
void jitprof_note_shape(struct jitprof_block *block, unsigned shape);
// Write the file (main.c's cli_halt); no-op unless ISH_JIT_PROFILE.
void jitprof_dump(void);

#endif
