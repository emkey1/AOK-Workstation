#ifndef KERNEL_SECCOMP_FOREIGN_H
#define KERNEL_SECCOMP_FOREIGN_H

#include <stdbool.h>
#include "misc.h"
#include "kernel/abi.h"

// A seccomp filter and a program of two different machines: the filter an
// arm64 container runtime installs, and the amd64 program it then starts.
//
// Linux runs such a program under qemu-user, an arm64 program itself, which
// makes the amd64 program's calls for it. So the filter only ever sees arm64
// calls, and an arm64 filter confines an amd64 program as it would any other.
// AOK runs both itself and has no such program between them. Shown the call as
// the amd64 program made it, the filter finds an architecture it does not know
// and kills: every amd64 image died of SIGSYS under Podman's own filter.
//
// So a filter is shown the call that its own architecture's C library would
// have made for it: amd64's open(path, flags, mode) is arm64's
// openat(AT_FDCWD, path, flags, mode), with arm64's values for the flags.
//
// The two x86 ABIs are one machine: a 64-bit x86 kernel runs 32-bit programs
// itself and shows their calls as they are, and so does this.
bool seccomp_same_machine(enum guest_abi a, enum guest_abi b);

enum seccomp_foreign {
    // *nr and args are the call to show.
    SECCOMP_FOREIGN_CALL,
    // The call concerns the emulated processor or reads the clock, and the
    // emulator makes no system call for it: no filter sees it (arch_prctl,
    // set_thread_area, time).
    SECCOMP_FOREIGN_INTERNAL,
    // The filter's architecture has no such call: ENOSYS, and it is not made.
    // A filter that cannot be asked about a call must not be passed by it.
    SECCOMP_FOREIGN_UNKNOWN,
    // 32-bit x86's socketcall and the like keep their arguments in memory, and
    // they cannot be read: EFAULT, and it is not made.
    SECCOMP_FOREIGN_FAULT,
};

// The call `nr` of `from`, as `to` would make it. `from` is never
// GUEST_ABI_PPC64: its calls come as the amd64 ones that serve them
// (ppc64_call_as_amd64, kernel/calls.h). `flags_abi` says how the caller
// writes open(2)'s flags, which for a native program is not `from`.
enum seccomp_foreign seccomp_foreign_call(enum guest_abi from, enum guest_abi to,
        enum guest_abi flags_abi, int *nr, qword_t args[6]);

#endif
