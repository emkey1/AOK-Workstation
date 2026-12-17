# The JIT's sources, for libish_emu (see `emu_src` in the top-level
# meson.build, which puts them in order with the emulator's).

jit_src = files(
    'jit.c',
    'gen.c',
    'jitprof.c',
    'hle.c',
    'arm64_mops.c',
    'helpers.c',
    'riscv64_vendor_ext.c', # portable C, inert unless gen_step_riscv64 ever runs
)

# The HOST gadget set, which runs the i386 and amd64 guests: jit_cpu_family
# is resolved at the top of the top-level meson.build. Its math.S is a
# library of its own (libish_emu_math, declared there) for its build flags.
jit_gadget_dir = 'gadgets-' + jit_cpu_family
jit_gadget_src = files(
    jit_gadget_dir / 'entry.S',
    jit_gadget_dir / 'memory.S',
    jit_gadget_dir / 'control.S',
    jit_gadget_dir / 'bits.S',
    jit_gadget_dir / 'string.S',
    jit_gadget_dir / 'misc.S',
) + [offsets]
if jit_cpu_family == 'aarch64'
    jit_gadget_src += files(jit_gadget_dir / 'x87.S')  # the x87; an x86_64 host keeps emu/fpu.c
endif

# The GUEST gadget sets: AArch64 host assembly for each non-x86 guest, so only
# buildable on an aarch64 host. guest-arm64 is distinct from gadgets-aarch64
# above (the ARM64 HOST gadget set used by the i386/amd64 guest JIT) -- see
# aarch64_guest_plan.md's naming note.
jit_guest_src = []
if jit_cpu_family == 'aarch64' and guest_archs.contains('arm64')
    jit_guest_src += files(
        'guest-arm64/math.S',
        'guest-arm64/control.S',
        'guest-arm64/memory.S',
        'guest-arm64/logical.S',
        'guest-arm64/dpreg.S',
        'guest-arm64/atomics.S',
        'guest-arm64/dpextra.S',
        'guest-arm64/simd.S',
        'guest-arm64/simd_spec.S',
        'guest-arm64/simd_spec3.S',
        'guest-arm64/alu_spec.S',
        'guest-arm64/simd_arith.S',
        'guest-arm64/simd_misc.S',
        'guest-arm64/simd_shift.S',
        'guest-arm64/crypto.S',
        'guest-arm64/fp.S',
    )
endif
# RISC-V GUEST gadgets: AArch64 host assembly implementing riscv64 guest
# semantics (jit/guest-riscv64/gadgets.h header comment).
if jit_cpu_family == 'aarch64' and guest_archs.contains('riscv64')
    jit_guest_src += files(
        'guest-riscv64/core.S',
        'guest-riscv64/alu.S',
        'guest-riscv64/memory.S',
        'guest-riscv64/atomics.S',
        'guest-riscv64/fp.S',
        'guest-riscv64/rcache.S',
        'guest-riscv64/vector.S',
    )
endif
# ppc64 GUEST gadgets and their translator (docs/ppc64le_guest_plan.md).
if jit_cpu_family == 'aarch64' and guest_archs.contains('ppc64')
    jit_guest_src += files(
        'gen_ppc64.c',
        'guest-ppc64/core.S',
        'guest-ppc64/alu.S',
        'guest-ppc64/branch.S',
        'guest-ppc64/memory.S',
        'guest-ppc64/fp.S',
    )
endif
