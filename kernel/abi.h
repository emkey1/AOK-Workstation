#ifndef KERNEL_ABI_H
#define KERNEL_ABI_H

#include "misc.h"
#include "emu/mmu.h"
#include "kernel/abi/i386.h"
#include "kernel/abi/amd64.h"
#include "kernel/abi/arm64.h"
#include "kernel/abi/riscv64.h"
#include "kernel/abi/ppc64.h"

enum guest_abi {
    GUEST_ABI_I386 = 0,
    GUEST_ABI_AMD64 = 1,
    GUEST_ABI_ARM64 = 2,
    GUEST_ABI_RISCV64 = 3,
    GUEST_ABI_PPC64 = 4,
};

struct guest_abi_desc {
    enum guest_abi abi;
    const char *name;
    const char *uname_machine;
    const char *elf_platform;
    size_t pointer_size;
    size_t word_size;
    size_t reg_size;
};

static inline struct guest_abi_desc guest_abi_desc(enum guest_abi abi) {
    switch (abi) {
    case GUEST_ABI_AMD64:
        return (struct guest_abi_desc) {
            .abi = abi,
            .name = "amd64",
            .uname_machine = "x86_64",
            .elf_platform = "x86_64",
            .pointer_size = sizeof(amd64_guest_addr_t),
            .word_size = sizeof(amd64_guest_word_t),
            .reg_size = sizeof(amd64_guest_reg_t),
        };
    case GUEST_ABI_ARM64:
        return (struct guest_abi_desc) {
            .abi = abi,
            .name = "arm64",
            .uname_machine = "aarch64",
            .elf_platform = "aarch64",
            .pointer_size = sizeof(arm64_guest_addr_t),
            .word_size = sizeof(arm64_guest_word_t),
            .reg_size = sizeof(arm64_guest_reg_t),
        };
    case GUEST_ABI_RISCV64:
        return (struct guest_abi_desc) {
            .abi = abi,
            .name = "riscv64",
            .uname_machine = "riscv64",
            .elf_platform = "riscv64",
            .pointer_size = sizeof(riscv64_guest_addr_t),
            .word_size = sizeof(riscv64_guest_word_t),
            .reg_size = sizeof(riscv64_guest_reg_t),
        };
    case GUEST_ABI_PPC64:
        return (struct guest_abi_desc) {
            .abi = abi,
            .name = "ppc64",
            .uname_machine = "ppc64le",
            .elf_platform = "power8",
            .pointer_size = sizeof(ppc64_guest_addr_t),
            .word_size = sizeof(ppc64_guest_word_t),
            .reg_size = sizeof(ppc64_guest_reg_t),
        };
    case GUEST_ABI_I386:
    default:
        return (struct guest_abi_desc) {
            .abi = GUEST_ABI_I386,
            .name = "i386",
            .uname_machine = "i686",
            .elf_platform = "i686",
            .pointer_size = sizeof(i386_guest_addr_t),
            .word_size = sizeof(i386_guest_word_t),
            .reg_size = sizeof(i386_guest_reg_t),
        };
    }
}

struct guest_vm_layout {
    enum guest_abi abi;
    page_t page_limit;
    page_t mmap_floor;
    page_t mmap_ceiling;
    qword_t user_addr_max;
    page_t stack_page;            // the stack's first page, before it is moved
    guest_addr_t stack_pointer;   // and the end of that page
    unsigned stack_rnd_bits;      // how far exec may move it down, in pages
};

// The least Linux leaves between the stack's lowest possible top and the
// highest mapping (mmap_base's MIN_GAP), 128 MiB. A larger RLIMIT_STACK leaves
// more: exec_stack_gap (kernel/exec/load.inc).
#define GUEST_STACK_GAP_MIN_PAGES ((page_t) 0x8000)

// The layout of a 64-bit guest whose memory ends at `top` (a page number), as
// Linux lays one out: the stack at the very top, moved down at random by exec,
// and mappings placed from below it downwards. `stack_rnd_bits` is the
// architecture's STACK_RND_MASK.
//
// The stack was just under 4 GiB here, on every 64-bit guest, from the days
// when most system calls took their pointers through 32-bit arguments. They
// have all been full width for a long time, and programs work out the size of
// their address space from where the stack is: AddressSanitizer keeps its
// shadow of all of memory right across that place on amd64, and on arm64 found
// a 32-bit address space and gave up.
static inline struct guest_vm_layout guest_vm_layout_64(enum guest_abi abi, page_t page_limit,
        page_t top, unsigned stack_rnd_bits) {
    return (struct guest_vm_layout) {
        .abi = abi,
        .page_limit = page_limit,
        .mmap_floor = (page_t) 0x1000,
        .mmap_ceiling = top - ((page_t) 1 << stack_rnd_bits) - GUEST_STACK_GAP_MIN_PAGES,
        .user_addr_max = (qword_t) page_limit << PAGE_BITS,
        .stack_page = top - 1,
        .stack_pointer = (guest_addr_t) top << PAGE_BITS,
        .stack_rnd_bits = stack_rnd_bits,
    };
}

// Scalar accessor for the one field the hot address-validation path needs.
// guest_abi_vm_layout() below returns a ~40-byte struct by value, which the
// compiler will not fold away — materializing the whole thing just to read
// user_addr_max showed up as a large slice of the amd64 interpreter's time, since
// guest_abi_range_valid() runs on every instruction fetch and memory access.
// This is the single source of truth for the value (the struct uses it too).
static inline qword_t guest_abi_user_addr_max(enum guest_abi abi) {
    switch (abi) {
    case GUEST_ABI_AMD64:
        // Linux keeps the last page of the canonical half back (TASK_SIZE_MAX):
        // a system call instruction ending it would return to an address that
        // is not canonical.
        return ((qword_t) 1 << 47) - 0x1000;
    case GUEST_ABI_ARM64:
        return (qword_t) 1 << 48;
    case GUEST_ABI_RISCV64:
        // Sv39, the Linux riscv64 default (Alpine/Debian userland is built
        // for Sv39-sized VA). Revisit (Sv48 = 1<<47) only if a workload
        // needs more; see docs/historical/riscv64_guest_plan.md.
        return (qword_t) 1 << 38;
    case GUEST_ABI_PPC64:
        // TASK_SIZE_USER64 with 4 KiB pages: 128 TiB.
        return (qword_t) 1 << 47;
    case GUEST_ABI_I386:
    default:
        // IA32_PAGE_OFFSET, where a 32-bit program's memory ends on a 64-bit
        // Linux: two pages short of 4 GiB. It was 4 GiB here, so a program
        // that reserves all there is got a range whose end is 2^32, which is 0
        // in a pointer; Wine 11 does that, and aborted as it started.
        return (qword_t) 0xffffe000;
    }
}

static inline struct guest_vm_layout guest_abi_vm_layout(enum guest_abi abi) {
    page_t end = (page_t) (guest_abi_user_addr_max(abi) >> PAGE_BITS);
    switch (abi) {
    case GUEST_ABI_AMD64:
        return guest_vm_layout_64(abi, end, end, 22);
    case GUEST_ABI_ARM64:
        // 256 TiB. The whole of it: ThreadSanitizer knows the 39, 42 and
        // 48-bit layouts Linux has and no other.
        return guest_vm_layout_64(abi, end, end, 18);
    case GUEST_ABI_RISCV64:
        return guest_vm_layout_64(abi, end, end, 18);
    case GUEST_ABI_PPC64:
        return guest_vm_layout_64(abi, end, end, 18);
    case GUEST_ABI_I386:
    default:
        return (struct guest_vm_layout) {
            .abi = GUEST_ABI_I386,
            .page_limit = end,
            .mmap_floor = (page_t) 0x40000,
            .mmap_ceiling = (page_t) 0xf7ffe,
            .user_addr_max = guest_abi_user_addr_max(abi),
            .stack_page = (page_t) 0xffffd,
            .stack_pointer = 0xffffe000u,
            .stack_rnd_bits = 11,
        };
    }
}

static inline const char *guest_abi_name(enum guest_abi abi) {
    return guest_abi_desc(abi).name;
}

// Whether this build runs programs of the guest ABI named NAME (its
// guest_abi_desc name: "i386", "amd64", "arm64", "riscv64", "ppc64"): the
// meson -Dguest_archs choice, which only the meson-built sources can see, so
// the app asks here before offering a root it could not boot. kernel/exec.c.
bool guest_abi_built(const char *name);

static inline bool guest_abi_is_64bit(enum guest_abi abi) {
    return guest_abi_desc(abi).pointer_size == sizeof(amd64_guest_addr_t);
}

static inline bool guest_abi_addr_valid(enum guest_abi abi, qword_t addr) {
    return addr < guest_abi_user_addr_max(abi);
}

static inline bool guest_abi_range_valid(enum guest_abi abi, qword_t addr, qword_t size) {
    qword_t max = guest_abi_user_addr_max(abi);
    if (addr >= max)
        return false;
    if (size == 0)
        return true;
    return size <= max - addr;
}

#endif
