// Part of kernel/signal.c, which #includes it here: each guest's siginfo, ucontext and rt_sigframe layouts.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

struct amd64_siginfo_ {
    int_t sig;
    int_t sig_errno;
    int_t code;
    int_t __pad0;
    union {
        struct {
            pid_t_ pid;
            uid_t_ uid;
        } kill;
        struct {
            pid_t_ pid;
            uid_t_ uid;
            union sigval_ value;
        } rt;
        struct {
            pid_t_ pid;
            uid_t_ uid;
            int_t status;
            int_t __pad0;
            qword_t utime;
            qword_t stime;
        } child;
        struct {
            guest_addr_t addr;
            word_t addr_lsb;
            byte_t __pad0[6];
            guest_addr_t lower;
            guest_addr_t upper;
        } fault;
        struct {
            int_t timer;
            int_t overrun;
            union sigval_ value;
            int_t _private;
            int_t __pad0;
        } timer;
        struct {
            guest_addr_t call_addr;
            int_t syscall;
            dword_t arch;
        } sigsys;
        byte_t __pad[112];
    };
} __attribute__((packed));

static_assert(sizeof(struct amd64_siginfo_) == 128, "amd64 siginfo layout mismatch");

enum amd64_greg_index {
    AMD64_GREG_R8 = 0,
    AMD64_GREG_R9,
    AMD64_GREG_R10,
    AMD64_GREG_R11,
    AMD64_GREG_R12,
    AMD64_GREG_R13,
    AMD64_GREG_R14,
    AMD64_GREG_R15,
    AMD64_GREG_RDI,
    AMD64_GREG_RSI,
    AMD64_GREG_RBP,
    AMD64_GREG_RBX,
    AMD64_GREG_RDX,
    AMD64_GREG_RAX,
    AMD64_GREG_RCX,
    AMD64_GREG_RSP,
    AMD64_GREG_RIP,
    AMD64_GREG_EFL,
    AMD64_GREG_CSGSFS,
    AMD64_GREG_ERR,
    AMD64_GREG_TRAPNO,
    AMD64_GREG_OLDMASK,
    AMD64_GREG_CR2,
    AMD64_GREG_COUNT,
};

enum {
    AMD64_UC_FP_XSTATE = 0x1,
    AMD64_UC_SIGCONTEXT_SS = 0x2,
    AMD64_UC_STRICT_RESTORE_SS = 0x4,
};

struct amd64_stack_t_marshaled {
    qword_t stack;
    dword_t flags;
    dword_t pad;
    qword_t size;
};

struct amd64_fpxreg_ {
    word_t significand[4];
    word_t exponent;
    word_t padding[3];
};

struct amd64_xmmreg_ {
    uint32_t element[4];
};

struct amd64_fpstate_ {
    word_t cwd;
    word_t swd;
    word_t twd;
    word_t fop;
    qword_t rip;
    qword_t rdp;
    dword_t mxcsr;
    dword_t mxcr_mask;
    struct amd64_fpxreg_ st[8];
    struct amd64_xmmreg_ xmm[16];
    dword_t reserved1[24];
};

static_assert(sizeof(struct amd64_fpstate_) == 512, "amd64 fpstate layout mismatch");

struct amd64_mcontext_ {
    qword_t gregs[AMD64_GREG_COUNT];
    guest_addr_t fpstate;
    qword_t reserved1[8];
};

struct amd64_ucontext_ {
    qword_t flags;
    guest_addr_t link;
    struct amd64_stack_t_marshaled stack;
    struct amd64_mcontext_ mcontext;
    sigset_t_ sigmask;
    struct amd64_fpstate_ fpregs_mem;
    qword_t ssp[4];
};

struct rt_sigframe_amd64 {
    guest_addr_t pretcode;
    struct amd64_ucontext_ uc;
    struct amd64_siginfo_ info;
    char retcode[8];
};

// ---- AArch64 signal frame (arch/arm64 rt_sigframe layout) ----------------
// siginfo and stack_t reuse the amd64 marshaled structs: the generic
// 64-bit siginfo layout and stack_t are byte-identical on aarch64.
// The mcontext's __reserved area carries a chain of context records; the
// kernel always writes an fpsimd_context first, so real userspace
// (setjmp-out-of-handler, unwinders) expects one — followed by a null
// terminator record.
#define ARM64_FPSIMD_MAGIC 0x46508001u

struct arm64_fpsimd_context_ {
    dword_t magic;
    dword_t size; // sizeof(struct arm64_fpsimd_context_) = 528
    dword_t fpsr;
    dword_t fpcr;
    union xmm_reg vregs[32];
};

static_assert(sizeof(struct arm64_fpsimd_context_) == 528, "arm64 fpsimd_context layout mismatch");

struct arm64_mcontext_ {
    qword_t fault_address;
    qword_t regs[31];
    qword_t sp;
    qword_t pc;
    qword_t pstate;
    char reserved[4096] __attribute__((aligned(16)));
};

struct arm64_ucontext_ {
    qword_t flags;
    qword_t link;
    struct amd64_stack_t_marshaled stack;
    sigset_t_ sigmask;
    // The kernel reserves 128 bytes for the sigmask area (uc_sigmask is
    // declared sigset_t but followed by __unused padding out to 128);
    // userspace's ucontext_t declares uc_sigmask as the full 128 bytes.
    char sigmask_pad[128 - sizeof(sigset_t_)];
    struct arm64_mcontext_ mcontext; // aligned(16) via the member type
};

struct rt_sigframe_arm64 {
    struct amd64_siginfo_ info;
    struct arm64_ucontext_ uc;
    // Not part of the kernel's frame: the sigreturn trampoline. Real
    // Linux points X30 at the vDSO's __kernel_rt_sigreturn; this port
    // has no arm64 vDSO yet, so the trampoline lives on the stack like
    // i386's retcode (the JIT reads guest code through the normal
    // readable-page path, so no PROT_EXEC concern under emulation).
    dword_t retcode[2]; // movz x8, #139 ; svc #0
};


// riscv64 signal frame (arch/riscv uapi): sigcontext is the gp regs
// (pc, then x1..x31 in order) followed by the 528-byte __riscv_fp_state
// union (sized by its q-extension member; only the d-extension view is
// populated here). ucontext has the same 128-byte sigmask reservation as
// arm64's.
struct riscv64_mcontext_ {
    qword_t pc;
    qword_t regs[31]; // x1..x31
    // union __riscv_fp_state, 528 bytes (sized by the q-extension view,
    // which carries aligned(16) in the kernel uapi — that alignment is
    // what pushes uc_mcontext to offset 176 in the ucontext). Only the
    // d-extension view is populated.
    qword_t f[32];
    dword_t fcsr;
    char fp_pad[528 - 32 * 8 - 4];
} __attribute__((aligned(16)));
static_assert(sizeof(struct riscv64_mcontext_) == 784, "riscv64 sigcontext size");

struct riscv64_ucontext_ {
    qword_t flags;
    qword_t link;
    struct amd64_stack_t_marshaled stack;
    sigset_t_ sigmask;
    char sigmask_pad[128 - sizeof(sigset_t_)];
    struct riscv64_mcontext_ mcontext; // aligned(16) via the member type
};
static_assert(sizeof(struct riscv64_ucontext_) == 960, "riscv64 ucontext size");

// The V state record (arch/riscv signal.c save_v_state): its
// __riscv_ctx_hdr is the last 8 bytes of the FP union (sc_extdesc.hdr, in
// mcontext.fp_pad), and the record continues right after the ucontext --
// struct __riscv_v_ext_state, the registers its datap points at, then an
// END header.
#define RISCV64_V_MAGIC 0x53465457
struct riscv64_v_record_ {
    qword_t vstart, vl, vtype, vcsr, vlenb, datap; // __sc_riscv_v_state, aligned(16)
    uint8_t vregs[32 * 16];
    dword_t end_magic, end_size; // END_MAGIC 0, END_HDR_SIZE 0
};
static_assert(sizeof(struct riscv64_v_record_) == 48 + 512 + 8, "riscv64 V record size");

struct rt_sigframe_riscv64 {
    struct amd64_siginfo_ info; // generic 64-bit siginfo layout
    struct riscv64_ucontext_ uc;
    struct riscv64_v_record_ v;
    // Not part of the kernel frame: the sigreturn trampoline. Real Linux
    // riscv64 always returns via the vDSO's __vdso_rt_sigreturn; this
    // port has no riscv vDSO, so it lives on the stack like arm64's.
    dword_t retcode[2]; // li a7, 139 ; ecall
};
static_assert(offsetof(struct rt_sigframe_riscv64, uc) == 128, "riscv64 frame uc offset");
static_assert(offsetof(struct rt_sigframe_riscv64, v) == 128 + 960, "riscv64 V record follows the ucontext");


// ppc64 signal frame (arch/powerpc/kernel/signal_64.c, uapi asm/ucontext.h
// and asm/sigcontext.h). sys_rt_sigreturn finds the ucontext at r1, so it is
// first; the 512-byte gap at the end keeps the frame off the red zone below
// the interrupted r1.
struct ppc64_sigcontext_ {
    qword_t unused[4];
    int_t signal;
    int_t pad0;
    qword_t handler;
    qword_t oldmask;
    qword_t regs;           // -> gp_regs
    // pt_regs: gpr[32], nip, msr, orig_gpr3, ctr, link, xer, ccr, softe,
    // trap, dar, dsisr, result, and four spare
    qword_t gp_regs[48];
    qword_t fp_regs[33];    // f0-f31, fpscr
    qword_t v_regs;         // -> vmx_reserve, rounded up to 16
    // VR0-31, VSCR (its word first, little-endian), VRSAVE (likewise), then
    // the second doubleword of VSR0-31
    qword_t vmx_reserve[34 + 34 + 1 + 32];
};
static_assert(sizeof(struct ppc64_sigcontext_) == 1528, "ppc64 sigcontext size");

struct ppc64_ucontext_ {
    qword_t flags;
    qword_t link;
    struct amd64_stack_t_marshaled stack;
    sigset_t_ sigmask;
    sigset_t_ unused_masks[15];
    struct ppc64_sigcontext_ mcontext;
};
static_assert(sizeof(struct ppc64_ucontext_) == 1696, "ppc64 ucontext size");

struct rt_sigframe_ppc64 {
    struct ppc64_ucontext_ uc;
    // Linux's uc_transact (CONFIG_PPC_TRANSACTIONAL_MEM, as distribution
    // kernels for POWER8 have): nothing here has TM, so it stays zero.
    struct ppc64_ucontext_ uc_transact;
    qword_t unused[2];
    dword_t tramp[7];
    qword_t pinfo;
    qword_t puc;
    struct amd64_siginfo_ info;
    char abigap[512];
} __attribute__((aligned(16)));

#define PPC64_PT_NIP 32
#define PPC64_PT_MSR 33
#define PPC64_PT_ORIG_GPR3 34
#define PPC64_PT_CTR 35
#define PPC64_PT_LINK 36
#define PPC64_PT_XER 37
#define PPC64_PT_CCR 38
#define PPC64_PT_SOFTE 39
#define PPC64_PT_TRAP 40
// The MSR a 64-bit little-endian user thread runs with on POWER8: SF, VEC,
// VSX, EE, PR, FP, ME, IR, DR, RI, LE.
#define PPC64_USER_MSR 0x800000000280f033ull
#define PPC64_MSR_VEC (1ull << 25)
#define PPC64_MSR_VSX (1ull << 23)
#define PPC64_SIGNAL_FRAMESIZE 128
