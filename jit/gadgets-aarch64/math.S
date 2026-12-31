#include "gadgets.h"
# AMD64_NF: set to 1 only while instantiating a gadget's no-flags twin (the
# "_nf" gadgets), which skip the flag deposit -- the three
# amd64_cached_set_*_flags macros expand to nothing under it. gen.c patches a
# flag-setting gadget to its twin when the flags it computes are overwritten
# before anything reads them (amd64_flags_note); see there for the rules.
.set AMD64_NF, 0
#include "math.h"
#include "amd64-mem.h"
#include "emu/interrupt.h"

#include "math/movs.inc"

#include "math/alu_regs.inc"

#include "math/i386_alu.inc"

#include "math/sse_int.inc"

#include "math/sse_fp.inc"

#include "math/strings_system.inc"

#include "math/segments_alu_mem.inc"

#include "math/narrow_alu.inc"

#include "math/per_register.inc"

#include "vex.inc"
#include "evex.inc"
#include "math/fp_traps.inc"
