# The emulator's sources. Most go into libish_emu, between which the JIT's
# are interleaved (see `emu_src` in the top-level meson.build); memory.c and
# host_fault.c go into libish.

emu_core_src = files(
    'tlb.c',
    'fpu.c',
    'fpenv.c',
    'i386_sreg.c', # i386 segment registers and TLS descriptors: the JIT's i386_jit_sreg and the kernel's side
    'vec.c',
    'avx.c', # arch-independent AVX/VEX semantics, shared by the amd64 and i386 front-ends
    'mmx.c',
    'float80.c',
    'amd64_interp.c', # always built: host gadgets + jit/gen.c link its amd64_jit_* helpers
)

emu_arm64_src = []
if guest_archs.contains('arm64')
    emu_arm64_src += files('arm64_interp.c')
endif

emu_host_src = files(
    'memory.c',
    'host_fault.c',
)
