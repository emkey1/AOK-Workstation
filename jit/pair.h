#ifndef JIT_PAIR_H
#define JIT_PAIR_H

#include <stdint.h>

// The table of a guest's fused pairs, which jit/gen/fusion.inc's
// jit_pair_fuse looks two adjacent gadgets up in.

// Where a pair's second gadget keeps the register an operand comes from: a
// parameter word holding the register's cpu_state offset, or its number (in
// the word's low five bits, or the five from bit 8).
enum { PAIR_OP_NONE, PAIR_OP_SLOT, PAIR_OP_REG, PAIR_OP_REG8, PAIR_OP_REG_NOT31 };

struct jit_pair {
    void (*a)(void), (*b)(void), (*fused)(void);
    // The same pair with the second gadget's first or second operand taken
    // from the host register the first gadget left its result in, for when
    // that operand IS the first gadget's result (frag.h's fuse2). NULL: none.
    void (*fused_fw[2])(void);
    unsigned a_words; // the first gadget and its parameters
    struct { uint8_t index, kind; } op[2];
};
#define JIT_PAIR_HASH 4096
struct jit_pair_set {
    const struct jit_pair *pairs;
    unsigned n;
    unsigned long reg_base; // cpu_state offset of the guest's register 0
    uint16_t hash[JIT_PAIR_HASH]; // index + 1; 0 is empty
};

extern struct jit_pair_set ppc64_pair_set; // jit/gen_ppc64.c

#endif
