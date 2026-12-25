#ifndef KERNEL_MISSING_CALLS_H
#define KERNEL_MISSING_CALLS_H

#include "misc.h"

struct proc_data;

// The numbering a call was made in: a guest's own, or the shim's for a
// program that runs as host code.
enum missing_call_abi {
    MISSING_I386, MISSING_AMD64, MISSING_ARM64, MISSING_RISCV64, MISSING_PPC64,
    MISSING_NATIVE,
};

// Records that the current task's call `nr` was answered with ENOSYS.
void missing_call_note(enum missing_call_abi abi, qword_t nr);
// The table, as /proc/ish/missing shows it; and forgetting it.
void missing_calls_show(struct proc_data *buf);
void missing_calls_clear(void);

#endif
