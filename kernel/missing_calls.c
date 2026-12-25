// Which system calls programs have made that AOK's kernel does not have:
// /proc/ish/missing.
//
// A call without an implementation answers ENOSYS, and a program that has a
// fallback carries on, so nothing shows. Most of those calls are kept out of
// the kernel log on purpose (syscall_stub_silent), since libc probes for some
// of them in every process. This counts them instead, by architecture, call
// and program name: what a distribution or a program wants that AOK lacks,
// readable afterwards.
//
// Counted: every ENOSYS a guest or native program gets, from an unknown
// number, a call AOK does not have, or one it has but not for this caller.
// Not counted: an ENOSYS from a seccomp filter (the filter's answer, not the
// kernel's), and probes for AOK's own accelerator calls.
#include <string.h>
#include "kernel/calls.h"
#include "kernel/missing_calls.h"
#include "kernel/syscall_names.h"
#include "fs/proc.h"
#include "util/sync.h"

struct missing_call {
    qword_t nr;
    qword_t count;
    char comm[16];
    enum missing_call_abi abi;
};

// Entries in the order they were first seen, and a hash of indexes into them
// (plus one; 0 is empty): some of these calls are made at every process
// start, or in a loop.
#define MISSING_MAX 512
#define MISSING_HASH (MISSING_MAX * 2)
static struct missing_call missing[MISSING_MAX];
static unsigned short missing_hash[MISSING_HASH];
static unsigned missing_count;
static qword_t missing_untracked;
static lock_t missing_lock = LOCK_INITIALIZER;

static const char *const abi_names[] = {
    [MISSING_I386] = "i386", [MISSING_AMD64] = "amd64", [MISSING_ARM64] = "arm64",
    [MISSING_RISCV64] = "riscv64", [MISSING_PPC64] = "ppc64", [MISSING_NATIVE] = "native",
};

static const char *call_name(enum missing_call_abi abi, qword_t nr) {
#define NAME_IN(table) \
    (nr < sizeof(table) / sizeof(table[0]) && table[nr] != NULL ? table[nr] : "?")
    switch (abi) {
        case MISSING_I386: return NAME_IN(syscall_names_i386);
        case MISSING_AMD64: return NAME_IN(syscall_names_amd64);
        case MISSING_RISCV64: return NAME_IN(syscall_names_riscv64);
        case MISSING_PPC64: return NAME_IN(syscall_names_ppc64);
        case MISSING_ARM64:
        case MISSING_NATIVE: return NAME_IN(syscall_names_arm64);
    }
#undef NAME_IN
    return "?";
}

void missing_call_note(enum missing_call_abi abi, qword_t nr) {
    struct missing_call call = {.nr = nr, .count = 1, .abi = abi};
    strncpy(call.comm, current->comm, sizeof(call.comm) - 1);

    // FNV-1a, over what identifies an entry.
    unsigned hash = 2166136261u;
    for (unsigned i = 0; call.comm[i] != '\0'; i++)
        hash = (hash ^ (unsigned char) call.comm[i]) * 16777619u;
    hash = (hash ^ (unsigned) nr) * 16777619u;
    hash = (hash ^ (unsigned) abi) * 16777619u;

    lock(&missing_lock, 0);
    // The hash has twice as many slots as there can be entries, so this ends.
    for (unsigned slot = hash % MISSING_HASH;; slot = (slot + 1) % MISSING_HASH) {
        unsigned index = missing_hash[slot];
        if (index == 0) {
            if (missing_count == MISSING_MAX) {
                missing_untracked++;
            } else {
                missing[missing_count++] = call;
                missing_hash[slot] = (unsigned short) missing_count;
            }
            break;
        }
        struct missing_call *seen = &missing[index - 1];
        if (seen->nr == nr && seen->abi == abi && strcmp(seen->comm, call.comm) == 0) {
            seen->count++;
            break;
        }
    }
    unlock(&missing_lock);
}

// One line an entry: architecture, number, name, times, program. The program
// comes last because its name can hold spaces.
void missing_calls_show(struct proc_data *buf) {
    lock(&missing_lock, 0);
    for (unsigned i = 0; i < missing_count; i++) {
        const struct missing_call *call = &missing[i];
        proc_printf(buf, "%s %lld %s %llu ", abi_names[call->abi], (long long) call->nr,
                call_name(call->abi, call->nr), (unsigned long long) call->count);
        // A program picks its own name; a newline in it must not make a line.
        char comm[sizeof(call->comm)];
        strcpy(comm, call->comm);
        for (char *c = comm; *c != '\0'; c++)
            if ((unsigned char) *c < ' ' || *c == 0x7f)
                *c = '?';
        proc_printf(buf, "%s\n", comm);
    }
    if (missing_untracked != 0)
        proc_printf(buf, "untracked %llu\n", (unsigned long long) missing_untracked);
    unlock(&missing_lock);
}

void missing_calls_clear(void) {
    lock(&missing_lock, 0);
    memset(missing, 0, sizeof(missing));
    memset(missing_hash, 0, sizeof(missing_hash));
    missing_count = 0;
    missing_untracked = 0;
    unlock(&missing_lock);
}
