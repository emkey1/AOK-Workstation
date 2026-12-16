#ifndef EMU_REGID_H
#define EMU_REGID_H
#include "emu/cpu.h"

// cpu_state grew to carry amd64/XMM state, so register offsets no longer fit
// in 8 bits. Keep this wide enough for any offsetof(cpu_state, field) used by
// the legacy i386 decoder.
typedef uint16_t reg_id_t;
#define REG_ID(reg) offsetof(struct cpu_state, reg)
#define REG_VAL(cpu, reg_id, size) (*((uint(size) *) (((char *) (cpu)) + reg_id)))

static_assert(CPU_OFFSET(xmm[15]) <= UINT16_MAX, "reg_id_t must fit cpu_state register offsets");

static inline const char *regid8_name(reg_id_t reg_id) {
    switch (reg_id) {
        case REG_ID(al): return "al";
        case REG_ID(bl): return "bl";
        case REG_ID(cl): return "cl";
        case REG_ID(dl): return "dl";
        case REG_ID(ah): return "ah";
        case REG_ID(bh): return "bh";
        case REG_ID(ch): return "ch";
        case REG_ID(dh): return "dh";
    }
    return "??";
}
static inline const char *regid16_name(reg_id_t reg_id) {
    switch (reg_id) {
        case REG_ID(ax): return "ax";
        case REG_ID(bx): return "bx";
        case REG_ID(cx): return "cx";
        case REG_ID(dx): return "dx";
        case REG_ID(si): return "si";
        case REG_ID(di): return "di";
        case REG_ID(bp): return "bp";
        case REG_ID(sp): return "sp";
    }
    return "??";
}
static inline const char *regid32_name(reg_id_t reg_id) {
    switch (reg_id) {
        case REG_ID(eax): return "eax";
        case REG_ID(ebx): return "ebx";
        case REG_ID(ecx): return "ecx";
        case REG_ID(edx): return "edx";
        case REG_ID(esi): return "esi";
        case REG_ID(edi): return "edi";
        case REG_ID(ebp): return "ebp";
        case REG_ID(esp): return "esp";
    }
    return "???";
}

struct regptr {
    // offsets into the cpu_state structure
    reg_id_t reg8_id;
    reg_id_t reg16_id;
    reg_id_t reg32_id;
    reg_id_t reg128_id;
};
static __attribute__((unused)) const char *regptr_name(struct regptr regptr) {
    static char buf[15];
    snprintf(buf, sizeof(buf), "%s/%s/%s",
            regid8_name(regptr.reg8_id),
            regid16_name(regptr.reg16_id),
            regid32_name(regptr.reg32_id));
    return buf;
}

#endif
