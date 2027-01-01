#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include "debug.h"
#include "app/DiagnosticsBridge.h"
#include "jit/jit.h"
#include "kernel/bpf.h"
#include "kernel/calls.h"
#include "kernel/missing_calls.h"
#include "kernel/ppc64_syscalls.h"
#include "kernel/rseq.h"
#include "kernel/seccomp.h"
#include "kernel/acct.h"
#include "kernel/checkpoint.h"
#include "emu/interrupt.h"
#include "emu/memory.h"
#include "emu/tlb.h"
#include "emu/vec.h"
#include "kernel/signal.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "fs/devices.h"
#include "fs/tty.h"
#include "util/sync.h"
#include "kernel/swap.h"

extern bool isGlibC;

static guest_addr_t current_fault_ip(const struct cpu_state *cpu);
static void handle_general_protection_interrupt(struct cpu_state *cpu, word_t error_code);

dword_t syscall_stub(void) {
    STRACE("syscall_stub()");
    return _ENOSYS;
}
dword_t syscall_stub_silent(void) {
    STRACE("syscall_stub_silent()");
    return _ENOSYS;
}
dword_t syscall_success_stub(void) {
    STRACE("syscall_stub_success()");
    return 0;
}
dword_t syscall_eopnotsupp_stub(void) {
    STRACE("syscall_stub_eopnotsupp()");
    return _EOPNOTSUPP;
}

#include "kernel/calls/trace.inc"

#include "kernel/calls/table_i386.inc"

static inline qword_t i386_syscall_number(const struct cpu_state *cpu);
static inline void i386_syscall_args(const struct cpu_state *cpu, qword_t args[6]);
static inline void i386_syscall_result(struct cpu_state *cpu, dword_t result);
static inline qword_t amd64_syscall_number(const struct cpu_state *cpu);
static inline void amd64_syscall_args(const struct cpu_state *cpu, qword_t args[6]);
static inline void amd64_syscall_result(struct cpu_state *cpu, dword_t result);
static inline qword_t arm64_syscall_number(const struct cpu_state *cpu);
static inline void arm64_syscall_args(const struct cpu_state *cpu, qword_t args[6]);
static inline void arm64_syscall_result(struct cpu_state *cpu, dword_t result);
static inline qword_t riscv64_syscall_number(const struct cpu_state *cpu);
static inline void riscv64_syscall_args(const struct cpu_state *cpu, qword_t args[6]);
static inline void riscv64_syscall_result(struct cpu_state *cpu, dword_t result);
static qword_t ppc64_syscall_number(const struct cpu_state *cpu);
static qword_t ppc64_syscall_number_raw(const struct cpu_state *cpu);
static void ppc64_syscall_args(const struct cpu_state *cpu, qword_t args[6]);
static void ppc64_syscall_args_raw(const struct cpu_state *cpu, qword_t args[6]);
static void ppc64_syscall_result(struct cpu_state *cpu, dword_t result);
void handle_syscall_interrupt(struct cpu_state *cpu);
static bool seccomp_exempt(qword_t syscall_num);

struct syscall_abi_dispatch {
    enum guest_abi abi;
    const char *name;
    const syscall_t *table;
    size_t num_syscalls;
    qword_t (*syscall_number)(const struct cpu_state *cpu);
    void (*syscall_args)(const struct cpu_state *cpu, qword_t args[6]);
    void (*syscall_result)(struct cpu_state *cpu, dword_t result);
    // Whose numbers syscall_number returns, and so which table, native
    // handler and arity rules serve them: the ABI's own but for ppc64, whose
    // calls are translated to amd64's (kernel/ppc64_syscalls.h).
    enum guest_abi numbering;
    // The call as the guest made it, for seccomp and ptrace, where those
    // differ from syscall_number and syscall_args (ppc64): NULL when not.
    qword_t (*syscall_number_raw)(const struct cpu_state *cpu);
    void (*syscall_args_raw)(const struct cpu_state *cpu, qword_t args[6]);
};

#include "kernel/calls/table_amd64.inc"

#include "kernel/calls/table_arm64.inc"

static const struct syscall_abi_dispatch i386_syscall_dispatch = {
    .abi = GUEST_ABI_I386,
    .name = "i386",
    .table = i386_syscall_table,
    .num_syscalls = sizeof(i386_syscall_table) / sizeof(i386_syscall_table[0]),
    .syscall_number = i386_syscall_number,
    .syscall_args = i386_syscall_args,
    .syscall_result = i386_syscall_result,
    .numbering = GUEST_ABI_I386,
};

static const struct syscall_abi_dispatch amd64_syscall_dispatch = {
    .abi = GUEST_ABI_AMD64,
    .name = "amd64",
    .table = amd64_syscall_table,
    .num_syscalls = sizeof(amd64_syscall_table) / sizeof(amd64_syscall_table[0]),
    .syscall_number = amd64_syscall_number,
    .syscall_args = amd64_syscall_args,
    .syscall_result = amd64_syscall_result,
    .numbering = GUEST_ABI_AMD64,
};

static const struct syscall_abi_dispatch arm64_syscall_dispatch = {
    .abi = GUEST_ABI_ARM64,
    .name = "arm64",
    .table = arm64_syscall_table,
    .num_syscalls = sizeof(arm64_syscall_table) / sizeof(arm64_syscall_table[0]),
    .syscall_number = arm64_syscall_number,
    .syscall_args = arm64_syscall_args,
    .syscall_result = arm64_syscall_result,
    .numbering = GUEST_ABI_ARM64,
};

// riscv64 shares arm64's syscall table: both are asm-generic ABIs with
// identical numbering, and the entries reuse the same sys_* implementations
// either way. Only the register plumbing (a7/a0-a5/a0 vs x8/x0-x5/x0) and
// the riscv-arch-specific numbers (258 riscv_hwprobe / 259
// riscv_flush_icache, intercepted in handle_asm_generic_native_syscall)
// differ. If the tables ever need to diverge for real, split them then.
static const struct syscall_abi_dispatch riscv64_syscall_dispatch = {
    .abi = GUEST_ABI_RISCV64,
    .name = "riscv64",
    .table = arm64_syscall_table,
    .num_syscalls = sizeof(arm64_syscall_table) / sizeof(arm64_syscall_table[0]),
    .syscall_number = riscv64_syscall_number,
    .syscall_args = riscv64_syscall_args,
    .syscall_result = riscv64_syscall_result,
    .numbering = GUEST_ABI_ARM64,
};

// ppc64 runs on amd64's table: the two have the same legacy calls (open,
// stat, fork, poll ...) and the same struct stat, and differ in the numbers,
// which ppc64_syscall_number translates, and in what ppc64_syscall_args
// reorders (clone, waitpid, send ...) or re-encodes (open, mmap and socket
// option constants). The result goes back in r3, an error as a positive
// errno with CR0[SO] set.
static const struct syscall_abi_dispatch ppc64_syscall_dispatch = {
    .abi = GUEST_ABI_PPC64,
    .name = "ppc64",
    .table = amd64_syscall_table,
    .num_syscalls = sizeof(amd64_syscall_table) / sizeof(amd64_syscall_table[0]),
    .syscall_number = ppc64_syscall_number,
    .syscall_args = ppc64_syscall_args,
    .syscall_result = ppc64_syscall_result,
    .numbering = GUEST_ABI_AMD64,
    .syscall_number_raw = ppc64_syscall_number_raw,
    .syscall_args_raw = ppc64_syscall_args_raw,
};

static const struct syscall_abi_dispatch *syscall_dispatch_for_abi(enum guest_abi abi) {
    switch (abi) {
    case GUEST_ABI_PPC64:
        return &ppc64_syscall_dispatch;
    case GUEST_ABI_AMD64:
        return &amd64_syscall_dispatch;
    case GUEST_ABI_ARM64:
        return &arm64_syscall_dispatch;
    case GUEST_ABI_RISCV64:
        return &riscv64_syscall_dispatch;
    case GUEST_ABI_I386:
    default:
        return &i386_syscall_dispatch;
    }
}

// The syscall a task is blocked in, read from its own register file.
//
// While a task sits inside a syscall its registers still hold the number it
// entered with (x8 on arm64, rax on amd64, eax on i386, a7 on riscv64), and
// nothing it does while blocked changes that. For the checkpoint freezer, so
// a refusal can say WHICH syscall a task would not come out of: without it,
// "did not reach a syscall boundary" sent an investigation after the wrong
// culprit -- a chronyd process on a device was guessed to be in a socket read,
// and teaching socket reads to stop changed nothing.
//
// Meaningless for a native program, which has no guest register file, and for
// a task that is not in a syscall; the caller decides whether to ask.
long task_blocked_syscall(struct task *task, const char **abi_name) {
    const struct syscall_abi_dispatch *dispatch = syscall_dispatch_for_abi(task->abi);
    if (abi_name != NULL)
        *abi_name = dispatch != NULL && dispatch->name != NULL ? dispatch->name : "?";
    if (dispatch == NULL || dispatch->syscall_number == NULL)
        return -1;
    if (dispatch->syscall_number_raw != NULL)
        return (long) dispatch->syscall_number_raw(&task->cpu);
    return (long) dispatch->syscall_number(&task->cpu);
}

void dump_stack(int lines);

static bool syscall_is_logged_stub(syscall_t syscall) {
    return syscall == (syscall_t) syscall_stub;
}

static bool syscall_is_stub(syscall_t syscall) {
    return syscall == (syscall_t) syscall_stub || syscall == (syscall_t) syscall_stub_silent ||
        syscall == (syscall_t) syscall_success_stub;
}

static bool syscall_result_is_errno(dword_t result) {
    sdword_t signed_result = (sdword_t) result;
    return signed_result < 0 && signed_result >= -4095;
}

// Takes a POINTER because the freeze case has to rewrite what the caller hands
// on. `_EINTR` is what the wait actually returned; `_ERESTART` is what has to
// reach the dispatcher, because a NATIVE caller has no program counter to
// rewind and re-issues the call from the value alone
// (kernel/native_syscall.c). Handing it the unconverted EINTR meant a native
// shell blocked in wait() saw its command interrupted by the checkpoint rather
// than resumed after it -- and the shell then exited, taking the guest with
// it, before the image was finished.
static bool syscall_result_should_restart(dword_t *resultp) {
    dword_t result = *resultp;
    sdword_t r = (sdword_t) result;
    // A CHECKPOINT FREEZE restarts everything, including the calls signal(7)
    // never restarts.
    //
    // That is not a liberty, it is the definition of a freeze: the guest must
    // not be able to tell it happened. Linux's own freezer does the same --
    // a task is woken out of its wait, parks, and re-enters the wait
    // afterwards, and poll() does not report EINTR because the machine was
    // suspended. Here the wake comes from checkpoint_freeze_all rather than
    // from a signal, so there is no handler to consult and no SA_RESTART to
    // honour; the PC is rewound and the syscall re-executes on the far side,
    // which for a restore is the far side of a reboot.
    //
    // What it costs is a timed wait's remaining time, which a restart has to
    // carry the way Linux's restart_block does. The sleeps and the poll family
    // report a freeze as the _ERESTART_NOHAND it is and keep their deadline
    // (sleep_restart_deadline, poll_restart_deadline). Every other timed wait
    // arrives here as a bare EINTR, having kept its own with
    // timed_wait_interrupted -- futex, sigtimedwait, semtimedop, a socket's
    // SO_RCVTIMEO. A checkpoint image carries all three.
    if (r == _EINTR && checkpoint_freeze_pending()) {
        if (current != NULL) {
            current->restart_nohand_pending = false;
            // cgroup.freeze is not the whole machine's: a signal sent while
            // its processes are frozen is taken when they go on, and then the
            // call it would have interrupted is interrupted.
            current->restart_sys_pending = cgroup_freeze_wanted();
        }
        *resultp = (dword_t) _ERESTART;
        return true;
    }
    // ERESTARTNOINTR: restarted like a freeze, with no flag set, so no handler
    // can cancel it.
    if (r == _ERESTART_NOINTR) {
        if (current != NULL) {
            current->restart_nohand_pending = false;
            current->restart_sys_pending = false;
        }
        *resultp = (dword_t) _ERESTART;
        return true;
    }
    if (r != _ERESTART && r != _ERESTART_NOHAND) {
        if (current != NULL) {
            current->restart_nohand_pending = false;
            current->restart_sys_pending = false;
        }
        return false;
    }
    // Remember which flavour, for the handler-setup path (receive_signal): an
    // _ERESTART_NOHAND restart is cancelled by any handler running before the
    // syscall re-executes (Linux's ERESTARTNOHAND), an _ERESTART one by a
    // handler without SA_RESTART (ERESTARTSYS). A freeze's restart, above, by
    // neither. Recorded here because this predicate is checked immediately
    // before every PC rewind.
    if (current != NULL) {
        current->restart_nohand_pending = (r == _ERESTART_NOHAND);
        current->restart_sys_pending = (r == _ERESTART);
    }
    return true;
}

// Undo prepare_syscall_restart: step the PC forward over the syscall
// instruction again and hand the guest EINTR instead. Linux does exactly this
// in handle_signal() when the pending restart is an ERESTARTNOHAND one and a
// handler is about to run.
void cancel_syscall_restart(void) {
    struct cpu_state *cpu = &current->cpu;
    switch (current->abi) {
        case GUEST_ABI_AMD64:
            cpu->amd64_rip += 2;
            cpu->eip = (dword_t) cpu->amd64_rip;
            cpu->amd64_regs[amd64_rax] = (qword_t) (sqword_t) _EINTR;
            cpu->eax = (dword_t) _EINTR;
            break;
        case GUEST_ABI_ARM64:
            cpu->arm64_pc += 4;
            cpu->arm64_regs[arm64_x0] = (qword_t) (sqword_t) _EINTR;
            break;
        case GUEST_ABI_RISCV64:
            cpu->riscv64_pc += 4;
            cpu->riscv64_regs[riscv64_a0] = (qword_t) (sqword_t) _EINTR;
            break;
        case GUEST_ABI_PPC64:
            cpu->ppc64_pc += 4;
            cpu->ppc64_gpr[3] = (qword_t) -(sqword_t) _EINTR;
            cpu->ppc64_cr[0] |= 1;
            break;
        case GUEST_ABI_I386:
        default:
            cpu->eip += 2;
            cpu->eax = (dword_t) _EINTR;
            break;
    }
}

static sdword_t syscall_result_errno(dword_t result) {
    return (sdword_t) result;
}

static void prepare_syscall_restart(struct cpu_state *cpu, const struct syscall_abi_dispatch *dispatch,
                                    qword_t syscall_num, qword_t orig_arg0) {
    // A ppc64 call runs through amd64's cases, which name amd64's dispatch
    // here; the task says which registers it has. r0 still holds the guest's
    // own number (nothing writes it), and r3 is orig_gpr3 again, as Linux
    // restores it, since a result may have been written over it.
    if (current != NULL && current->abi == GUEST_ABI_PPC64) {
        cpu->ppc64_gpr[3] = cpu->ppc64_orig_gpr3;
        cpu->ppc64_pc -= 4;
        return;
    }
    if (dispatch->abi == GUEST_ABI_AMD64) {
        cpu->amd64_regs[amd64_rax] = syscall_num;
        cpu->eax = (dword_t) syscall_num;
        cpu->amd64_rip -= 2;
        cpu->eip = (dword_t) cpu->amd64_rip;
        return;
    }
    if (dispatch->abi == GUEST_ABI_ARM64) {
        // X8 still holds the syscall number (nothing clobbers it across
        // the SVC); rewind PC over the 4-byte SVC to re-execute it.
        // X0 is BOTH the return register and the first-argument register
        // on arm64 (unlike i386/amd64, where restoring eax/rax to the
        // syscall number suffices) — anything that wrote a result before
        // the restart decision leaves the restarted syscall running with
        // x0 = -ERESTART* as its first argument. The ptrace syscall-exit
        // stop does exactly that (the tracer must see the -ERESTART
        // result, mirroring Linux, which then restores orig_x0 just like
        // this): `strace cmake` died on libuv's fd >= 0 assert because a
        // restarted epoll_pwait got the exposed result as its epoll fd.
        // Restore the original argument unconditionally, like orig_x0.
        cpu->arm64_regs[arm64_x8] = syscall_num;
        cpu->arm64_regs[arm64_x0] = orig_arg0;
        cpu->arm64_pc -= 4;
        return;
    }
    if (dispatch->abi == GUEST_ABI_RISCV64) {
        // Same shape as arm64 above: a0 is both the return register and
        // the first-argument register, so restore the original argument
        // unconditionally (orig_a0). ECALL has no compressed form, so the
        // rewind is always 4 bytes.
        cpu->riscv64_regs[riscv64_a7] = syscall_num;
        cpu->riscv64_regs[riscv64_a0] = orig_arg0;
        cpu->riscv64_pc -= 4;
        return;
    }

    cpu->eax = (dword_t) syscall_num;
    cpu->eip -= 2;
}

static inline qword_t i386_syscall_number(const struct cpu_state *cpu) {
    return cpu->eax;
}

static inline void i386_syscall_args(const struct cpu_state *cpu, qword_t args[6]) {
    args[0] = cpu->ebx;
    args[1] = cpu->ecx;
    args[2] = cpu->edx;
    args[3] = cpu->esi;
    args[4] = cpu->edi;
    args[5] = cpu->ebp;
}

static inline void i386_syscall_result(struct cpu_state *cpu, dword_t result) {
    cpu->eax = result;
}

static inline qword_t amd64_syscall_number(const struct cpu_state *cpu) {
    return cpu->amd64_regs[amd64_rax];
}

static inline void amd64_syscall_args(const struct cpu_state *cpu, qword_t args[6]) {
    args[0] = cpu->amd64_regs[amd64_rdi];
    args[1] = cpu->amd64_regs[amd64_rsi];
    args[2] = cpu->amd64_regs[amd64_rdx];
    args[3] = cpu->amd64_regs[amd64_r10];
    args[4] = cpu->amd64_regs[amd64_r8];
    args[5] = cpu->amd64_regs[amd64_r9];
}

static inline void amd64_syscall_result(struct cpu_state *cpu, dword_t result) {
    if (syscall_result_is_errno(result))
        cpu->amd64_regs[amd64_rax] = (qword_t) (sqword_t) syscall_result_errno(result);
    else
        cpu->amd64_regs[amd64_rax] = (qword_t) result;
    cpu->eax = result;
    cpu->amd64_regs[amd64_rcx] = cpu->amd64_rip;
    cpu->amd64_regs[amd64_r11] = cpu->eflags;
}

// AArch64 syscall ABI: number in X8, args in X0-X5, result in X0. No
// rcx/r11-clobber equivalent — that's a side effect of the x86 SYSCALL
// instruction specifically (amd64_syscall_result mirrors it because real
// hardware does it), not something ARM's SVC exception entry does.
static inline qword_t arm64_syscall_number(const struct cpu_state *cpu) {
    return cpu->arm64_regs[arm64_x8];
}

static inline void arm64_syscall_args(const struct cpu_state *cpu, qword_t args[6]) {
    args[0] = cpu->arm64_regs[arm64_x0];
    args[1] = cpu->arm64_regs[arm64_x1];
    args[2] = cpu->arm64_regs[arm64_x2];
    args[3] = cpu->arm64_regs[arm64_x3];
    args[4] = cpu->arm64_regs[arm64_x4];
    args[5] = cpu->arm64_regs[arm64_x5];
}

static inline void arm64_syscall_result(struct cpu_state *cpu, dword_t result) {
    if (syscall_result_is_errno(result))
        cpu->arm64_regs[arm64_x0] = (qword_t) (sqword_t) syscall_result_errno(result);
    else
        cpu->arm64_regs[arm64_x0] = (qword_t) result;
}

// riscv64: number in a7, args a0-a5, result a0. Same asm-generic
// conventions as arm64 modulo register names (a0 has x0's dual
// first-arg/return role; see prepare_syscall_restart).
static inline qword_t riscv64_syscall_number(const struct cpu_state *cpu) {
    return cpu->riscv64_regs[riscv64_a7];
}

static inline void riscv64_syscall_args(const struct cpu_state *cpu, qword_t args[6]) {
    args[0] = cpu->riscv64_regs[riscv64_a0];
    args[1] = cpu->riscv64_regs[riscv64_a1];
    args[2] = cpu->riscv64_regs[riscv64_a2];
    args[3] = cpu->riscv64_regs[riscv64_a3];
    args[4] = cpu->riscv64_regs[riscv64_a4];
    args[5] = cpu->riscv64_regs[riscv64_a5];
}

static inline void riscv64_syscall_result(struct cpu_state *cpu, dword_t result) {
    if (syscall_result_is_errno(result))
        cpu->riscv64_regs[riscv64_a0] = (qword_t) (sqword_t) syscall_result_errno(result);
    else
        cpu->riscv64_regs[riscv64_a0] = (qword_t) result;
}

// ---- ppc64 ------------------------------------------------------------------
//
// sc: the number in r0, the arguments in r3-r8, the result in r3. An error is
// the POSITIVE errno with CR0[SO] set, and success clears SO (musl: `sc; bns+
// 1f; neg 3,3`). The numbers are powerpc's own and run on amd64's table
// (ppc64_syscall_dispatch); the constants below are where powerpc's values
// differ from the x86 ones the rest of the kernel uses
// (arch/powerpc/include/uapi/asm/{fcntl,mman,socket}.h).

#define PPC64_CR_SO 1u

static qword_t ppc64_syscall_number_raw(const struct cpu_state *cpu) {
    return cpu->ppc64_gpr[0];
}

// ipc(call, first, second, third, ptr, fifth), the System V IPC multiplexer
// powerpc's C libraries still use (musl: whenever SYS_ipc is defined), as the
// separate call it stands for (Linux's ksys_ipc): powerpc's number for that,
// and its arguments. *shmat_result is where a successful SHMAT's address goes,
// which the multiplexer returns through memory. The registers stay as the
// guest left them, for a tracer, a filter and a restart. Returns 0, or the
// error for a call it does not know or an argument it cannot read.
static int ppc64_ipc_decode(const struct cpu_state *cpu, qword_t *nr_out, qword_t n[6],
        guest_addr_t *shmat_result) {
    qword_t call = cpu->ppc64_gpr[3], first = cpu->ppc64_gpr[4], second = cpu->ppc64_gpr[5];
    qword_t third = cpu->ppc64_gpr[6], ptr = cpu->ppc64_gpr[7], fifth = cpu->ppc64_gpr[8];
    unsigned version = (unsigned) (call >> 16);
    qword_t nr;
    memset(n, 0, 6 * sizeof(n[0]));
    *shmat_result = 0;
    switch (call & 0xffff) {
        case 1: // SEMOP
            nr = 392; n[0] = first; n[1] = ptr; n[2] = second; n[3] = 0;
            break;
        case 4: // SEMTIMEDOP
            nr = 392; n[0] = first; n[1] = ptr; n[2] = second; n[3] = fifth;
            break;
        case 2: // SEMGET
            nr = 393; n[0] = first; n[1] = second; n[2] = third;
            break;
        case 3: { // SEMCTL: the fourth argument is the word ptr points to
            qword_t arg;
            if (ptr == 0)
                return _EINVAL;
            if (user_get(ptr, arg))
                return _EFAULT;
            nr = 394; n[0] = first; n[1] = second; n[2] = third; n[3] = arg;
            break;
        }
        case 11: // MSGSND
            nr = 400; n[0] = first; n[1] = ptr; n[2] = second; n[3] = third;
            break;
        case 12: // MSGRCV
            nr = 401; n[0] = first; n[2] = second; n[4] = third;
            if (version == 0) {
                struct { qword_t msgp; sqword_t msgtyp; } kludge;
                if (ptr == 0)
                    return _EINVAL;
                if (user_get(ptr, kludge))
                    return _EFAULT;
                n[1] = kludge.msgp;
                n[3] = (qword_t) kludge.msgtyp;
            } else {
                n[1] = ptr;
                n[3] = fifth;
            }
            break;
        case 13: // MSGGET
            nr = 399; n[0] = first; n[1] = second;
            break;
        case 14: // MSGCTL
            nr = 402; n[0] = first; n[1] = second; n[2] = ptr;
            break;
        case 21: // SHMAT
            if (version == 1)
                return _EINVAL;
            nr = 397; n[0] = first; n[1] = ptr; n[2] = second;
            *shmat_result = third;
            break;
        case 22: // SHMDT
            nr = 398; n[0] = ptr;
            break;
        case 23: // SHMGET
            nr = 395; n[0] = first; n[1] = second; n[2] = third;
            break;
        case 24: // SHMCTL
            nr = 396; n[0] = first; n[1] = second; n[2] = ptr;
            break;
        default:
            return _ENOSYS;
    }
    *nr_out = nr;
    return 0;
}

// ipc's own number, and _llseek(fd, high, low, result, whence), which musl
// uses for lseek wherever it is defined.
#define PPC64_NR_IPC 117
#define PPC64_NR_LLSEEK 140
#define PPC64_NR_LSEEK 19

// amd64's number for the call in r0. One with none (an old powerpc call, or
// one whose arguments are no good) gets a number past the end of amd64's table,
// which answers ENOSYS and logs it; the private accelerator calls pass as
// they are.
static qword_t ppc64_syscall_number(const struct cpu_state *cpu) {
    qword_t nr = cpu->ppc64_gpr[0];
    if (nr == 0xacc0 || nr == 0xacc1)
        return nr;
    if (nr == PPC64_NR_LLSEEK) {
        nr = PPC64_NR_LSEEK;
    } else if (nr == PPC64_NR_IPC) {
        qword_t args[6];
        guest_addr_t shmat_result;
        if (ppc64_ipc_decode(cpu, &nr, args, &shmat_result) < 0)
            nr = PPC64_NR_IPC;
    }
    if (nr < PPC64_SYSCALL_COUNT && ppc64_syscall_amd64[nr] != 0)
        return (qword_t) ppc64_syscall_amd64[nr] - 1;
    return 0x10000 | nr;
}

static void ppc64_syscall_args_raw(const struct cpu_state *cpu, qword_t args[6]) {
    for (int i = 0; i < 6; i++)
        args[i] = cpu->ppc64_gpr[3 + i];
}

// powerpc's open flags to the internal (x86) ones: four constants moved, as
// on aarch64 but with O_LARGEFILE and O_DIRECT the other way round.
//   ppc64 O_DIRECTORY 0x04000   x86/internal 0x10000
//   ppc64 O_NOFOLLOW  0x08000   x86/internal 0x20000
//   ppc64 O_LARGEFILE 0x10000   x86/internal 0x08000
//   ppc64 O_DIRECT    0x20000   x86/internal 0x04000
dword_t ppc64_open_flags_to_internal(qword_t flags) {
    dword_t out = (dword_t) flags & ~0x3c000u;
    if (flags & 0x04000) out |= 0x10000;
    if (flags & 0x08000) out |= 0x20000;
    if (flags & 0x10000) out |= 0x08000;
    if (flags & 0x20000) out |= 0x04000;
    return out;
}

dword_t internal_to_ppc64_open_flags(dword_t flags) {
    dword_t out = flags & ~0x3c000u;
    if (flags & 0x10000) out |= 0x04000;
    if (flags & 0x20000) out |= 0x08000;
    if (flags & 0x08000) out |= 0x10000;
    if (flags & 0x04000) out |= 0x20000;
    return out;
}

// mmap's MAP_NORESERVE is 0x40 and MAP_LOCKED 0x80 on powerpc, where x86 has
// MAP_32BIT at 0x40 and the two at 0x4000 and 0x2000, which mean nothing on
// powerpc. PROT_SAO (0x10, strong access ordering) is what every access here
// has already.
static qword_t ppc64_mmap_flags(qword_t flags) {
    qword_t out = flags & ~(qword_t) 0x60c0;
    if (flags & 0x40) out |= 0x4000;
    if (flags & 0x80) out |= 0x2000;
    return out;
}

// SOL_SOCKET options 16-21 are in another order on powerpc.
static qword_t ppc64_sockopt(qword_t level, qword_t name) {
    static const qword_t generic[6] = {
        18, // SO_RCVLOWAT
        19, // SO_SNDLOWAT
        20, // SO_RCVTIMEO_OLD
        21, // SO_SNDTIMEO_OLD
        16, // SO_PASSCRED
        17, // SO_PEERCRED
    };
    if (level == 1 && name >= 16 && name <= 21)
        return generic[name - 16];
    return name;
}

// Both the other way, for a powerpc filter shown another architecture's call
// (kernel/seccomp_foreign.c).
qword_t ppc64_mmap_flags_from_internal(qword_t flags) {
    qword_t out = flags & ~(qword_t) 0x60c0;
    if (flags & 0x4000) out |= 0x40;
    if (flags & 0x2000) out |= 0x80;
    return out;
}

qword_t ppc64_sockopt_from_internal(qword_t level, qword_t name) {
    // 18, 19, 20, 21, 16, 17 are 16 to 21 there.
    if (level == 1 && name >= 16 && name <= 21)
        return name >= 18 ? name - 2 : name + 4;
    return name;
}

// The arguments as amd64's handler for the call takes them.
static void ppc64_syscall_args(const struct cpu_state *cpu, qword_t args[6]) {
    ppc64_syscall_args_raw(cpu, args);
    qword_t nr = cpu->ppc64_gpr[0];
    if (nr == PPC64_NR_IPC) {
        guest_addr_t shmat_result;
        ppc64_ipc_decode(cpu, &nr, args, &shmat_result);
        return;
    }
    qword_t r[6];
    memcpy(r, args, sizeof(r));
    switch (nr) {
        case PPC64_NR_LLSEEK: // -> lseek(fd, offset, whence)
            args[1] = (r[1] << 32) | (r[2] & 0xffffffff);
            args[2] = r[4];
            break;
        case 5: // open(path, flags, mode)
        case 262: // mq_open(name, flags, mode, attr)
        case 323: // fanotify_init(flags, event_f_flags)
            args[1] = ppc64_open_flags_to_internal(r[1]);
            break;
        case 286: // openat(dirfd, path, flags, mode)
        case 346: // open_by_handle_at(mountfd, handle, flags)
            args[2] = ppc64_open_flags_to_internal(r[2]);
            break;
        case 55: // fcntl(fd, cmd, arg): F_SETFL
            if (r[1] == 4)
                args[2] = ppc64_open_flags_to_internal(r[2]);
            break;
        case 7: // waitpid(pid, status, options) -> wait4(..., NULL)
            args[3] = 0;
            break;
        case 22: // umount(path) -> umount2(path, 0)
            args[1] = 0;
            break;
        case 90: // mmap(addr, len, prot, flags, fd, off)
            args[2] = r[2] & ~(qword_t) 0x10;
            args[3] = ppc64_mmap_flags(r[3]);
            break;
        case 125: // mprotect(addr, len, prot)
            args[2] = r[2] & ~(qword_t) 0x10;
            break;
        case 386: // pkey_mprotect(addr, len, prot, pkey)
            args[2] = r[2] & ~(qword_t) 0x10;
            break;
        case 152: // mlockall(flags): MCL_CURRENT 0x2000, FUTURE 0x4000, ONFAULT 0x8000
            args[0] = (r[0] & ~(qword_t) 0xe000) | ((r[0] >> 13) & 7);
            break;
        case 120: // clone(flags, stack, ptid, tls, ctid): amd64's has ctid, tls
            args[3] = r[4];
            args[4] = r[3];
            break;
        case 252: // statfs64(path, size, buf) -> statfs(path, buf)
        case 253: // fstatfs64(fd, size, buf) -> fstatfs(fd, buf)
            args[1] = r[2];
            args[2] = 0;
            break;
        case 308: // sync_file_range2(fd, flags, off, n) -> (fd, off, n, flags)
            args[1] = r[2];
            args[2] = r[3];
            args[3] = r[1];
            break;
        case 334: // send(fd, buf, len, flags) -> sendto(..., NULL, 0)
        case 336: // recv(fd, buf, len, flags) -> recvfrom(..., NULL, NULL)
            args[4] = 0;
            args[5] = 0;
            break;
        case 339: // setsockopt(fd, level, name, val, len)
        case 340: // getsockopt(fd, level, name, val, lenp)
            args[2] = ppc64_sockopt(r[1], r[2]);
            break;
    }
}

void ppc64_call_as_amd64(const struct cpu_state *cpu, int *nr, qword_t args[6]) {
    *nr = (int) ppc64_syscall_number(cpu);
    ppc64_syscall_args(cpu, args);
    if (cpu->ppc64_gpr[0] == 54) // ioctl, whose handler takes powerpc's number
        args[1] = ppc64_ioctl_as_gen((dword_t) args[1]);
}

static void ppc64_syscall_result_qword(struct cpu_state *cpu, qword_t result) {
    sqword_t signed_result = (sqword_t) result;
    if (signed_result < 0 && signed_result >= -4095) {
        cpu->ppc64_gpr[3] = (qword_t) -signed_result;
        cpu->ppc64_cr[0] |= PPC64_CR_SO;
    } else {
        cpu->ppc64_gpr[3] = result;
        cpu->ppc64_cr[0] &= ~PPC64_CR_SO;
    }
}

static void ppc64_syscall_result(struct cpu_state *cpu, dword_t result) {
    if (syscall_result_is_errno(result))
        ppc64_syscall_result_qword(cpu, (qword_t) (sqword_t) syscall_result_errno(result));
    else
        ppc64_syscall_result_qword(cpu, (qword_t) result);
}

// What ppc64_syscall_result_qword wrote, as amd64's handler would have left
// it in rax.
static qword_t ppc64_syscall_result_read(const struct cpu_state *cpu) {
    if (cpu->ppc64_cr[0] & PPC64_CR_SO)
        return (qword_t) -(sqword_t) cpu->ppc64_gpr[3];
    return cpu->ppc64_gpr[3];
}

// What is left to do for a ppc64 call once amd64's handler has answered it.
// Decided before the call, since execve and sigreturn change the registers.
struct ppc64_call_end {
    enum { PPC64_END_NONE, PPC64_END_STORE, PPC64_END_OPEN_FLAGS } what;
    guest_addr_t result; // PPC64_END_STORE's
};

// Fills in *end; an error is ipc's own, and the call's answer.
static int ppc64_call_begin(const struct cpu_state *cpu, struct ppc64_call_end *end) {
    *end = (struct ppc64_call_end) {PPC64_END_NONE, 0};
    switch (cpu->ppc64_gpr[0]) {
        case PPC64_NR_IPC: {
            qword_t nr, args[6];
            int err = ppc64_ipc_decode(cpu, &nr, args, &end->result);
            if (end->result != 0)
                end->what = PPC64_END_STORE;
            return err;
        }
        case PPC64_NR_LLSEEK:
            *end = (struct ppc64_call_end) {PPC64_END_STORE, cpu->ppc64_gpr[6]};
            break;
        case 55: // fcntl(F_GETFL) answers in powerpc's open flags
            if (cpu->ppc64_gpr[4] == 3)
                end->what = PPC64_END_OPEN_FLAGS;
            break;
    }
    return 0;
}

static void ppc64_call_finish(struct cpu_state *cpu, const struct ppc64_call_end *end) {
    if (end->what == PPC64_END_NONE || (cpu->ppc64_cr[0] & PPC64_CR_SO))
        return;
    if (end->what == PPC64_END_OPEN_FLAGS) {
        cpu->ppc64_gpr[3] = internal_to_ppc64_open_flags((dword_t) cpu->ppc64_gpr[3]);
        return;
    }
    qword_t value = cpu->ppc64_gpr[3];
    ppc64_syscall_result_qword(cpu, user_put(end->result, value) ? (qword_t) (sqword_t) _EFAULT : 0);
}

static inline void amd64_syscall_result_qword(struct cpu_state *cpu, qword_t result) {
    // amd64's cases serve ppc64's calls too (ppc64_syscall_dispatch).
    if (current != NULL && current->abi == GUEST_ABI_PPC64) {
        ppc64_syscall_result_qword(cpu, result);
        return;
    }
    cpu->amd64_regs[amd64_rax] = result;
    cpu->eax = (dword_t) cpu->amd64_regs[amd64_rax];
    cpu->amd64_regs[amd64_rcx] = cpu->amd64_rip;
    cpu->amd64_regs[amd64_r11] = cpu->eflags;
}

// For a handler whose result is a dword: an errno in it widens to a 64-bit
// one, anything else is zero-extended. The qword form takes its value as
// given, since a 64-bit result (an lseek offset, an mmap address) can have a
// low word that looks like -errno.
static inline void amd64_syscall_result_dword(struct cpu_state *cpu, dword_t result) {
    if (syscall_result_is_errno(result))
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) syscall_result_errno(result));
    else
        amd64_syscall_result_qword(cpu, (qword_t) result);
}

static bool syscall_arg_fits_legacy_dword(qword_t arg) {
    return arg <= UINT32_MAX || (arg >> 32) == UINT32_MAX;
}

// Set while syscall_dispatch_native (below) is running a syscall on behalf of
// a natively-compiled program -- host code with no guest register file to
// write a result into. The two places that would touch `cpu` divert here
// instead, which is what lets the whole asm-generic switch be reused unchanged
// rather than duplicated for native callers.
static __thread bool native_syscall_active;
static __thread qword_t native_syscall_value;

// Full-width result write for the asm-generic 64-bit ABIs served by
// handle_asm_generic_native_syscall below: arm64's x0 or riscv64's a0.
static inline void asm_generic_syscall_result_qword(struct cpu_state *cpu, qword_t result) {
    if (native_syscall_active) {
        native_syscall_value = result;
        return;
    }
    if (current->abi == GUEST_ABI_RISCV64)
        cpu->riscv64_regs[riscv64_a0] = result;
    else
        cpu->arm64_regs[arm64_x0] = result;
}

// AArch64 open(2) flags -> this codebase's internal (i386-valued) flags.
// The generic 64-bit ABI moves four O_ constants relative to x86:
//   aarch64 O_DIRECTORY = 0x04000   x86/internal = 0x10000
//   aarch64 O_NOFOLLOW  = 0x08000   x86/internal = 0x20000
//   aarch64 O_DIRECT    = 0x10000   x86/internal = 0x04000
//   aarch64 O_LARGEFILE = 0x20000   x86/internal = 0x08000
// Without this, EVERY musl-aarch64 open() — which unconditionally ORs in
// O_LARGEFILE — carried what the fs layer reads as O_NOFOLLOW_, so any
// open through a final-component symlink returned ELOOP. First seen on a
// real iPad as apk failing to load libz.so.1 ("Symbolic link loop").
//
// Checked against OpenMinis (the usual first stop, see
// /CREDITS-aarch64.md): their calls_arm64.c has NO translation — raw
// aarch64 flags flow into the same x86-valued fs layer. It's latent
// there because upstream iSH ignores O_NOFOLLOW; it bites here because
// AOK-Workstation's fs layer enforces O_NOFOLLOW->ELOOP (fs conformance work).
// Their tree also silently drops genuine O_DIRECTORY/O_NOFOLLOW from
// aarch64 guests for the same reason.
dword_t arm64_open_flags_to_internal(qword_t flags) {
    dword_t out = (dword_t) flags & ~0x3c000u;
    if (flags & 0x04000) out |= 0x10000; // O_DIRECTORY
    if (flags & 0x08000) out |= 0x20000; // O_NOFOLLOW
    if (flags & 0x10000) out |= 0x04000; // O_DIRECT
    if (flags & 0x20000) out |= 0x08000; // O_LARGEFILE (ignored downstream)
    return out;
}

// Exact inverse of the above, for results that carry open flags back OUT to
// an aarch64 guest (fcntl F_GETFL). Same four relocated constants, mirrored.
dword_t internal_to_arm64_open_flags(dword_t flags) {
    dword_t out = flags & ~0x3c000u;
    if (flags & 0x10000) out |= 0x04000; // O_DIRECTORY
    if (flags & 0x20000) out |= 0x08000; // O_NOFOLLOW
    if (flags & 0x04000) out |= 0x10000; // O_DIRECT
    if (flags & 0x08000) out |= 0x20000; // O_LARGEFILE
    return out;
}

// See kernel/calls.h.
dword_t open_flags_shown(dword_t flags) {
    if (current->abi == GUEST_ABI_ARM64)
        return internal_to_arm64_open_flags(flags);
    return current->abi == GUEST_ABI_PPC64 ? internal_to_ppc64_open_flags(flags) : flags;
}

// fcntl file-status commands: values are ABI-universal (fcntl.h) and defined
// privately in fs/fd.c; mirrored here for the arm64 flag translation in
// handle_asm_generic_native_syscall's case 25.
#define F_GETFL_ 3
#define F_SETFL_ 4

#include "kernel/calls/native_generic.inc"

#include "kernel/calls/native_amd64.inc"

#include "kernel/calls/arity.inc"

static bool marshal_syscall_args_legacy(enum guest_abi abi, qword_t syscall_num,
        const qword_t raw_args[6], dword_t args[6]) {
    if (abi == GUEST_ABI_AMD64) {
        switch (syscall_num) {
        case 17: // pread64
        case 18: // pwrite64
            if (!syscall_arg_fits_legacy_dword(raw_args[0]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[1]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[2]))
                return false;
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) raw_args[2];
            args[3] = (dword_t) raw_args[3];
            args[4] = (dword_t) (raw_args[3] >> 32);
            args[5] = 0;
            return true;
        case 76: // truncate
            if (!syscall_arg_fits_legacy_dword(raw_args[0]))
                return false;
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) (raw_args[1] >> 32);
            args[3] = 0;
            args[4] = 0;
            args[5] = 0;
            return true;
        case 77: // ftruncate
            if (!syscall_arg_fits_legacy_dword(raw_args[0]))
                return false;
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) (raw_args[1] >> 32);
            args[3] = 0;
            args[4] = 0;
            args[5] = 0;
            return true;
        case 285: // fallocate
            if (!syscall_arg_fits_legacy_dword(raw_args[0]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[1]))
                return false;
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) raw_args[2];
            args[3] = (dword_t) (raw_args[2] >> 32);
            args[4] = (dword_t) raw_args[3];
            args[5] = (dword_t) (raw_args[3] >> 32);
            return true;
        case 56: // clone
            if (!syscall_arg_fits_legacy_dword(raw_args[0]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[1]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[2]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[3]) ||
                    !syscall_arg_fits_legacy_dword(raw_args[4]))
                return false;
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) raw_args[2];
            args[3] = (dword_t) raw_args[4];
            args[4] = (dword_t) raw_args[3];
            args[5] = 0;
            return true;
        case 202: // futex
            args[0] = (dword_t) raw_args[0];
            args[1] = (dword_t) raw_args[1];
            args[2] = (dword_t) raw_args[2];
            args[3] = (dword_t) raw_args[3];
            args[4] = (dword_t) raw_args[4];
            args[5] = (dword_t) raw_args[5];
            return true;
        }
    }

    // riscv64 shares arm64's arity table along with its syscall numbering
    // (same asm-generic ABI; see riscv64_syscall_dispatch).
    unsigned arg_count = abi == GUEST_ABI_AMD64 ? amd64_syscall_legacy_arg_count(syscall_num)
                       : (abi == GUEST_ABI_ARM64 || abi == GUEST_ABI_RISCV64)
                           ? arm64_syscall_legacy_arg_count(syscall_num)
                       : 6;
    // ...unless every argument is a 32-bit scalar, in which case the upper
    // half of each argument register is architecturally undefined and there is
    // nothing to validate — see syscall_legacy_args_are_scalars.
    bool scalar_args = syscall_legacy_args_are_scalars(abi, syscall_num);
    for (unsigned i = 0; i < arg_count; i++) {
        // All 64-bit ABIs validate: a 64-bit value reaching the 32-bit
        // marshalling is a dispatch bug, and failing loudly here (SIGSYS)
        // beats silently truncating a pointer (how arm64 dmesg broke).
        if (guest_abi_is_64bit(abi) && !scalar_args &&
                !syscall_arg_fits_legacy_dword(raw_args[i]))
            return false;
        args[i] = (dword_t) raw_args[i];
    }
    for (unsigned i = arg_count; i < 6; i++)
        args[i] = 0;
    return true;
}

// One syscall on behalf of a natively-compiled program (kernel/native.h). This
// is the same dispatch a translated guest gets -- the asm-generic switch first,
// the legacy marshalled table behind it -- reached from host code instead of
// from an SVC.
//
// The numbering is asm-generic (arm64/riscv64), always, whatever ABI the
// calling task's guest image had. A native program is guest-ABI-independent by
// construction, so it needs ONE numbering; picking the task's would mean the
// shim spoke a different language per rootfs. The handlers themselves are
// ABI-neutral -- they take guest addresses and go through user_read/user_write
// -- so only the numbering and the few explicitly-arm64 struct layouts
// (newfstatat, fstat) follow from this choice, and both are what the shim
// marshals against.
//
// STRACE prints the same prefix the guest path does, so a native program's
// calls appear in a trace attributed to its pid and comm, interleaved with
// every other task's. That is most of the point of routing through here.
sqword_t syscall_dispatch_native(qword_t syscall_num, const qword_t raw_args[6]) {
    if (current == NULL)
        return _EFAULT;

    // As handle_syscall_interrupt: nothing an earlier syscall left for a
    // restart may decide this one. A re-issue after _ERESTART comes through
    // here too, and needs none of it -- its decision was already made.
    signal_restart_state_clear();

    STRACE("%d(%s) %d:%d native call %-3llu ", current->pid, current->comm,
           current->reference.count,
           __atomic_load_n(&current->locks_held.count, __ATOMIC_RELAXED),
           (unsigned long long) syscall_num);

    sqword_t result;
    // seccomp holds for a native program as for any other: its calls are
    // numbered asm-generic, which is aarch64's numbering, so that is the
    // architecture a filter sees. There is no guest instruction pointer, and
    // no register file for a tracer's PTRACE_EVENT_SECCOMP rewrite to reach,
    // so after that stop the call goes ahead as asked -- if the filters still
    // allow it.
    if (unlikely(__atomic_load_n(&current->seccomp_mode, __ATOMIC_ACQUIRE) != SECCOMP_MODE_DISABLED_) &&
            !seccomp_exempt(syscall_num)) {
        enum seccomp_verdict v = seccomp_syscall_enter(GUEST_ABI_ARM64, syscall_num,
                raw_args, 0, &result, false);
        if (v == SECCOMP_TRACED)
            v = seccomp_syscall_enter(GUEST_ABI_ARM64, syscall_num, raw_args, 0, &result, true);
        if (v == SECCOMP_ANSWERED) {
            STRACE(" = 0x%llx (seccomp)\n", (unsigned long long) result);
            return result;
        }
        if (v != SECCOMP_RUN && v != SECCOMP_TRACED) {
            STRACE(" = seccomp\n");
            return _ENOSYS;
        }
    }
    unsigned held = fd_hold_begin();
    native_syscall_active = true;
    native_syscall_value = (qword_t) (sqword_t) _ENOSYS;
    bool handled = handle_asm_generic_native_syscall(NULL, syscall_num, raw_args);
    native_syscall_active = false;

    if (handled) {
        result = (sqword_t) native_syscall_value;
    } else if (syscall_num >= arm64_syscall_dispatch.num_syscalls ||
            arm64_syscall_dispatch.table[syscall_num] == NULL) {
        result = _ENOSYS;
    } else {
        // The legacy table truncates every argument to a dword. A native
        // caller's pointers come out of its own scratch region, which is
        // mapped low enough to survive that (kernel/native_syscall.c); a
        // refusal here means the shim passed something that cannot fit, which
        // is a bug in the shim rather than in the guest.
        dword_t args[6];
        if (!marshal_syscall_args_legacy(GUEST_ABI_ARM64, syscall_num, raw_args, args)) {
            printk("ERROR: %d(%s) native syscall %llu needs full-width args "
                   "(args %#llx %#llx %#llx %#llx %#llx %#llx)\n",
                   current->pid, current->comm, (unsigned long long) syscall_num,
                   (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
                   (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
                   (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
            result = _EFAULT;
        } else {
            syscall_t syscall = arm64_syscall_dispatch.table[syscall_num];
            dword_t table_result = syscall(args[0], args[1], args[2],
                    args[3], args[4], args[5]);
            // The freeze conversion handle_asm_generic_native_syscall's tail
            // gives every call it handles. native_syscall_args re-issues an
            // _ERESTART but hands a plain EINTR to the program, so without it
            // a native flock(2) -- one of the few blocking calls that reaches
            // this table -- would fail with EINTR across a checkpoint.
            syscall_result_should_restart(&table_result);
            result = (sqword_t) (sdword_t) table_result;
        }
    }

    fd_hold_end(held);
    if (unlikely(result == _ENOSYS) && !seccomp_exempt(syscall_num))
        missing_call_note(MISSING_NATIVE, syscall_num);
    STRACE(" = 0x%llx\n", (unsigned long long) result);
    return result;
}

static void log_stub_syscall(struct cpu_state *cpu, const struct syscall_abi_dispatch *dispatch,
        unsigned syscall_num, const char *kind) {
    enum { STUB_LOG_MAX = 512, STUB_LOG_BUDGET = 5 };
    static unsigned short stub_log_count[2][STUB_LOG_MAX];
    bool always_log = dispatch->abi == GUEST_ABI_AMD64 && strcmp(current->comm, "bash") == 0;

    unsigned short *count = NULL;
    if (!always_log && dispatch->abi < 2 && syscall_num < STUB_LOG_MAX)
        count = &stub_log_count[dispatch->abi][syscall_num];

    if (count != NULL) {
        if (*count >= STUB_LOG_BUDGET) {
            if (*count == STUB_LOG_BUDGET) {
                printk("INFO: suppressing further %s %s syscall logs for %u\n",
                       dispatch->name, kind, syscall_num);
                (*count)++;
            }
            return;
        }
        (*count)++;
    }

    if (dispatch->abi == GUEST_ABI_AMD64) {
        printk("ERROR: %d(%s) %s %s syscall %u rip=0x%llx rax=0x%llx rdi=0x%llx rsi=0x%llx rdx=0x%llx\n",
               current->pid, current->comm, dispatch->name, kind, syscall_num,
               (unsigned long long) cpu->amd64_rip,
               (unsigned long long) cpu->amd64_syscall.rax,
               (unsigned long long) cpu->amd64_syscall.rdi,
               (unsigned long long) cpu->amd64_syscall.rsi,
               (unsigned long long) cpu->amd64_syscall.rdx);
        return;
    }

    // Was falling into the i386 branch below for arm64 too, printing
    // cpu->eip/eax/ebx/ecx/edx -- fields an arm64 task never touches, so the
    // "registers" in the log were meaningless leftover struct contents (seen
    // as e.g. eip=0x13b87920 eax=0x1d on a real arm64 "missing syscall" log).
    if (dispatch->abi == GUEST_ABI_ARM64) {
        printk("ERROR: %d(%s) %s %s syscall %u pc=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
               current->pid, current->comm, dispatch->name, kind, syscall_num,
               (unsigned long long) cpu->arm64_pc,
               (unsigned long long) cpu->arm64_regs[arm64_x0],
               (unsigned long long) cpu->arm64_regs[arm64_x1],
               (unsigned long long) cpu->arm64_regs[arm64_x2],
               (unsigned long long) cpu->arm64_regs[arm64_x3]);
        return;
    }
    if (dispatch->abi == GUEST_ABI_PPC64) {
        printk("ERROR: %d(%s) %s %s syscall %llu (amd64 %u) pc=0x%llx r3=0x%llx r4=0x%llx r5=0x%llx r6=0x%llx\n",
               current->pid, current->comm, dispatch->name, kind,
               (unsigned long long) cpu->ppc64_gpr[0], syscall_num,
               (unsigned long long) cpu->ppc64_pc,
               (unsigned long long) cpu->ppc64_gpr[3],
               (unsigned long long) cpu->ppc64_gpr[4],
               (unsigned long long) cpu->ppc64_gpr[5],
               (unsigned long long) cpu->ppc64_gpr[6]);
        return;
    }
    if (dispatch->abi == GUEST_ABI_RISCV64) {
        printk("ERROR: %d(%s) %s %s syscall %u pc=0x%llx a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx\n",
               current->pid, current->comm, dispatch->name, kind, syscall_num,
               (unsigned long long) cpu->riscv64_pc,
               (unsigned long long) cpu->riscv64_regs[riscv64_a0],
               (unsigned long long) cpu->riscv64_regs[riscv64_a1],
               (unsigned long long) cpu->riscv64_regs[riscv64_a2],
               (unsigned long long) cpu->riscv64_regs[riscv64_a3]);
        return;
    }

    printk("ERROR: %d(%s) %s %s syscall %u eip=0x%x eax=0x%x ebx=0x%x ecx=0x%x edx=0x%x\n",
           current->pid, current->comm, dispatch->name, kind, syscall_num, cpu->eip,
           cpu->eax, cpu->ebx, cpu->ecx, cpu->edx);
}

static void amd64_syscall_seed_legacy_regs(struct cpu_state *cpu) {
    cpu->amd64_syscall.rax = cpu->amd64_regs[amd64_rax];
    cpu->amd64_syscall.rdi = cpu->amd64_regs[amd64_rdi];
    cpu->amd64_syscall.rsi = cpu->amd64_regs[amd64_rsi];
    cpu->amd64_syscall.rdx = cpu->amd64_regs[amd64_rdx];
    cpu->amd64_syscall.r10 = cpu->amd64_regs[amd64_r10];
    cpu->amd64_syscall.r8 = cpu->amd64_regs[amd64_r8];
    cpu->amd64_syscall.r9 = cpu->amd64_regs[amd64_r9];
    cpu->amd64_syscall.rcx = cpu->amd64_rip;
    cpu->amd64_syscall.r11 = cpu->eflags;
}

static void handle_arm64_syscall_interrupt(struct cpu_state *cpu) {
    if (current->abi != GUEST_ABI_ARM64) {
        printk("ERROR: %d(%s) arm64 SVC in non-arm64 task at pc=%#llx\n",
               current->pid, current->comm, (unsigned long long) cpu->arm64_pc);
        struct siginfo_ info = {
            .code = ILL_ILLOPC_,
            .fault.addr = current_fault_ip(cpu),
        };
        deliver_signal(current, SIGILL_, info);
        return;
    }
    // No legacy-register-seeding equivalent to amd64_syscall_seed_legacy_regs
    // below: that exists because amd64 grew out of the i386-only register
    // file and some code paths still read the i386 mirror fields. arm64
    // never had that history — nothing reads cpu->eax/etc for an arm64 task.
    handle_syscall_interrupt(cpu);
}

// `sc`. orig_gpr3 is for a restart, as Linux's.
static void handle_ppc64_syscall_interrupt(struct cpu_state *cpu) {
    if (current->abi != GUEST_ABI_PPC64) {
        printk("ERROR: %d(%s) ppc64 sc in non-ppc64 task\n", current->pid, current->comm);
        struct siginfo_ info = {
            .code = ILL_ILLOPC_,
            .fault.addr = current_fault_ip(cpu),
        };
        deliver_signal(current, SIGILL_, info);
        return;
    }
    cpu->ppc64_orig_gpr3 = cpu->ppc64_gpr[3];
    handle_syscall_interrupt(cpu);
}

static void handle_riscv64_syscall_interrupt(struct cpu_state *cpu) {
    if (current->abi != GUEST_ABI_RISCV64) {
        printk("ERROR: %d(%s) riscv64 ECALL in non-riscv64 task at pc=%#llx\n",
               current->pid, current->comm, (unsigned long long) cpu->riscv64_pc);
        struct siginfo_ info = {
            .code = ILL_ILLOPC_,
            .fault.addr = current_fault_ip(cpu),
        };
        deliver_signal(current, SIGILL_, info);
        return;
    }
    // Same no-legacy-seeding rationale as arm64 above.
    handle_syscall_interrupt(cpu);
}

static void handle_amd64_syscall_interrupt(struct cpu_state *cpu) {
    qword_t rip_before = cpu->amd64_rip;
    if (current->abi != GUEST_ABI_AMD64) {
        printk("ERROR: %d(%s) amd64 syscall instruction in non-amd64 task at 0x%x\n",
               current->pid, current->comm, cpu->eip);
        struct siginfo_ info = {
            .code = ILL_ILLOPC_,
            .fault.addr = current_fault_ip(cpu),
        };
        deliver_signal(current, SIGILL_, info);
        return;
    }

    amd64_syscall_seed_legacy_regs(cpu);
    handle_syscall_interrupt(cpu);
    if (rip_before != 0 && cpu->amd64_rip == 0) {
        printk("[amd64-jit] syscall zero-rip comm=%s pid=%d before=%#llx nr=%#llx rax=%#llx rsp=%#llx\n",
               current != NULL ? current->comm : "?",
               current != NULL ? current->pid : -1,
               (unsigned long long) rip_before,
               (unsigned long long) cpu->amd64_syscall.rax,
               (unsigned long long) cpu->amd64_regs[amd64_rax],
               (unsigned long long) cpu->amd64_regs[amd64_rsp]);
    }
}

// The iSH-private accelerator calls (ISH_SYS_AEAD, ISH_SYS_PIXOP, below) are
// not system calls in any sense a filter is about: each is computation on the
// caller's own memory, done on the host instead of emulated, and changes
// nothing outside it -- what Linux does in the vDSO, which seccomp never sees
// either. A filter could not stop the same work done in guest code, so
// refusing it confines nothing; it would only break sandboxed programs that
// load the crypto provider, whose default-deny filters (OpenSSH's pre-auth
// child's among them) kill on any number they do not list.
static bool seccomp_exempt(qword_t syscall_num) {
    return syscall_num == 0xacc0 || syscall_num == 0xacc1;
}

// The address after the syscall instruction, which is where every ABI's pc
// stands while the call is dispatched (prepare_syscall_restart steps back
// from it).
static qword_t syscall_insn_next_ip(const struct cpu_state *cpu, enum guest_abi abi) {
    switch (abi) {
        case GUEST_ABI_AMD64: return cpu->amd64_rip;
        case GUEST_ABI_ARM64: return cpu->arm64_pc;
        case GUEST_ABI_RISCV64: return cpu->riscv64_pc;
        case GUEST_ABI_PPC64: return cpu->ppc64_pc;
        case GUEST_ABI_I386:
        default: return cpu->eip;
    }
}

// Ask seccomp about the call in the registers. An answer it gives is written
// back as the call's result; a PTRACE_EVENT_SECCOMP stop's rewrite is read
// back in, and *syscall_num updated to it.
static enum seccomp_verdict seccomp_check_guest_syscall(struct cpu_state *cpu,
        const struct syscall_abi_dispatch *dispatch, qword_t *syscall_num) {
    qword_t args[6];
    sqword_t result = 0;
    // A filter is written for the guest's own numbers and arguments: ppc64's
    // as it made the call, not as amd64's table takes it.
    void (*filter_args)(const struct cpu_state *, qword_t[6]) =
        dispatch->syscall_args_raw != NULL ? dispatch->syscall_args_raw : dispatch->syscall_args;
    qword_t (*filter_number)(const struct cpu_state *) =
        dispatch->syscall_number_raw != NULL ? dispatch->syscall_number_raw : dispatch->syscall_number;
    qword_t filter_nr = filter_number(cpu);
    filter_args(cpu, args);
    qword_t ip = syscall_insn_next_ip(cpu, dispatch->abi);
    enum seccomp_verdict v = seccomp_syscall_enter(dispatch->abi, filter_nr, args, ip,
            &result, false);
    if (v == SECCOMP_TRACED) {
        // Linux: the tracer may have changed the call, or skipped it by
        // setting the number to -1, in which case whatever it left in the
        // result register stands. Otherwise the filters are asked again about
        // what it is now.
        *syscall_num = dispatch->syscall_number(cpu);
        filter_nr = filter_number(cpu);
        if ((sdword_t) filter_nr < 0)
            return SECCOMP_TRACED;
        filter_args(cpu, args);
        v = seccomp_syscall_enter(dispatch->abi, filter_nr, args, ip, &result, true);
        if (v == SECCOMP_TRACED)
            v = SECCOMP_RUN;
    }
    if (v == SECCOMP_ANSWERED) {
        if (dispatch->numbering == GUEST_ABI_AMD64)
            amd64_syscall_result_qword(cpu, (qword_t) result);
        else
            dispatch->syscall_result(cpu, (dword_t) result);
    }
    return v;
}

// What the call just dispatched left as its answer, with an errno negative.
static sqword_t syscall_result_read(const struct cpu_state *cpu, enum guest_abi abi) {
    switch (abi) {
        case GUEST_ABI_AMD64: return (sqword_t) cpu->amd64_regs[amd64_rax];
        case GUEST_ABI_ARM64: return (sqword_t) cpu->arm64_regs[arm64_x0];
        case GUEST_ABI_RISCV64: return (sqword_t) cpu->riscv64_regs[riscv64_a0];
        case GUEST_ABI_PPC64: return (sqword_t) ppc64_syscall_result_read(cpu);
        default: return (sdword_t) cpu->eax;
    }
}

// Whether the call returns to where a signal interrupted, so that what is in
// the result register afterwards is the interrupted code's.
static bool syscall_is_sigreturn(enum guest_abi numbering, qword_t syscall_num) {
    switch (numbering) {
        case GUEST_ABI_AMD64: return syscall_num == 15;
        case GUEST_ABI_ARM64:
        case GUEST_ABI_RISCV64: return syscall_num == 139;
        default: return syscall_num == 119 || syscall_num == 173;
    }
}

// quotactl and quotactl_fd answer ENOSYS of a filesystem without quotas, as
// Linux does (fs/quota.c): that is no call AOK lacks.
static bool syscall_is_quota(enum guest_abi numbering, qword_t syscall_num) {
    if (syscall_num == 443)
        return true;
    switch (numbering) {
        case GUEST_ABI_AMD64: return syscall_num == 179;
        case GUEST_ABI_ARM64:
        case GUEST_ABI_RISCV64: return syscall_num == 60;
        default: return syscall_num == 131;
    }
}

// For /proc/ish/missing (kernel/missing_calls.c).
static void note_missing_syscall(const struct cpu_state *cpu,
        const struct syscall_abi_dispatch *dispatch, qword_t syscall_num) {
    // A tracer skips a call by making its number -1.
    if ((sdword_t) syscall_num == -1 || syscall_is_sigreturn(dispatch->numbering, syscall_num) ||
            syscall_is_quota(dispatch->numbering, syscall_num))
        return;
    switch (dispatch->abi) {
        case GUEST_ABI_AMD64: missing_call_note(MISSING_AMD64, syscall_num); break;
        case GUEST_ABI_ARM64: missing_call_note(MISSING_ARM64, syscall_num); break;
        case GUEST_ABI_RISCV64: missing_call_note(MISSING_RISCV64, syscall_num); break;
        // Its own number, not the amd64 one that serves it.
        case GUEST_ABI_PPC64: missing_call_note(MISSING_PPC64, cpu->ppc64_gpr[0]); break;
        default: missing_call_note(MISSING_I386, syscall_num); break;
    }
}

static void run_guest_syscall(struct cpu_state *cpu, const struct syscall_abi_dispatch *dispatch,
        qword_t syscall_num, const struct ppc64_call_end *end);
static void syscall_exit_stop(struct cpu_state *cpu);

void handle_syscall_interrupt(struct cpu_state *cpu) {
    // A pending restart ends here. Its cancellation (receive_signal) only means
    // anything between the rewind and the syscall instruction running again,
    // and this is that instruction -- or whatever a tracer put in its place.
    // Left set, a handler that ran later would step a PC that no longer sits
    // after a syscall and overwrite a register with EINTR. Nothing else clears
    // them reliably: most of handle_amd64_native_memory_syscall's cases write
    // their result straight to RAX and never pass syscall_result_should_restart.
    //
    // So does the restart answer an earlier syscall's interruption recorded:
    // it is not this syscall's. Nothing before the syscall body below can
    // record a new one -- the entry stop waits with wait_for_ignore_signals,
    // which is never marked. The native dispatcher, syscall_dispatch_native,
    // does the same. See signal_restart_state_clear.
    signal_restart_state_clear();

    const struct syscall_abi_dispatch *dispatch = syscall_dispatch_for_abi(current->abi);
    if (dispatch->table == NULL) {
        printk("ERROR: %d(%s) syscall dispatch for guest ABI %s is not implemented yet\n",
               current->pid, current->comm, dispatch->name);
        deliver_signal(current, SIGSYS_, SIGINFO_NIL);
        return;
    }

    // The tracer can rewrite the live register file at syscall-entry stops,
    // so decode the syscall only after the tracee is resumed.
    if (current->ptrace.traced && current->ptrace.stop_at_syscall) {
        ptrace_syscall_stop(cpu);
    }

    qword_t raw_args[6];
    qword_t syscall_num = dispatch->syscall_number(cpu);
    if (unlikely(guestprof_on))
        guestprof_state_syscall((unsigned long) syscall_num);

    // seccomp, after the ptrace entry stop as Linux has it (a tracer's rewrite
    // is what the filters see), and before anything else looks at the number:
    // a filter decides out-of-range numbers too.
    if (unlikely(__atomic_load_n(&current->seccomp_mode, __ATOMIC_ACQUIRE) != SECCOMP_MODE_DISABLED_) &&
            !seccomp_exempt(syscall_num)) {
        switch (seccomp_check_guest_syscall(cpu, dispatch, &syscall_num)) {
            case SECCOMP_RUN:
                break;
            case SECCOMP_ANSWERED:
                if (current->ptrace.traced && current->ptrace.stop_at_syscall &&
                        current->ptrace.syscall_stopped)
                    ptrace_syscall_stop(cpu);
                return;
            case SECCOMP_SKIPPED:
            case SECCOMP_TRACED:
                return;
        }
    }
    // iSH-private syscalls live above every real syscall range (ISH_SYS_AEAD =
    // 0xacc0, ISH_SYS_PIXOP = 0xacc1), so they'd fail the range check below
    // and index the table out of bounds. Intercept them here, for EVERY guest
    // ABI, before that check.
    //
    // Both accelerators are ABI-neutral: the single argument is a guest
    // pointer to a fixed-layout request struct (the two leading u32s pack the
    // 64-bit fields to the same offsets under i386's 4-byte long long
    // alignment as under any 64-bit ABI), and everything inside is an
    // explicitly-sized field. Wiring only arm64/riscv64 didn't just make the
    // accelerators unavailable to x86 guests -- it made *probing* for them
    // fatal: an unknown syscall gets SIGSYS here, not real Linux's ENOSYS, so
    // the guest-side consumers whose whole fall-back story is "probe once, and
    // on ENOSYS pass everything through" (opt/AOK/tools/pixman's LD_PRELOAD
    // shim, opt/AOK/crypto's OpenSSL provider, tests/manual/pixman_accel.c)
    // died at the probe on i386/amd64 instead of falling back.
    if (syscall_num == 0xacc0 || syscall_num == 0xacc1) {
        dispatch->syscall_args(cpu, raw_args);
        if (dispatch->abi == GUEST_ABI_ARM64 || dispatch->abi == GUEST_ABI_RISCV64) {
            handle_asm_generic_native_syscall(cpu, syscall_num, raw_args);
        } else {
            // i386/amd64: no legacy marshalling (raw_args[0] is a full guest
            // address), and the result goes back through the ABI's own
            // writer, which already sign-extends a negative errno the way
            // each expects.
            dispatch->syscall_result(cpu, syscall_num == 0xacc0 ?
                    sys_ish_aead_guest(raw_args[0]) : sys_ish_pixop_guest(raw_args[0]));
        }
        // The exit stop, as every other path makes it. Without it a tracer
        // that saw the entry stop takes the NEXT call's entry for this one's
        // exit: strace printed each accelerator call returning the next one's
        // request pointer, and counted half of them.
        if (current->ptrace.traced && current->ptrace.stop_at_syscall &&
                current->ptrace.syscall_stopped)
            ptrace_syscall_stop(cpu);
        return;
    }

    // Every way of answering a call is in run_guest_syscall, so one look at
    // the result finds each ENOSYS. On arm64, riscv64 and ppc64 the result
    // register is also the first argument's, and a call that writes no result
    // (a restart) leaves it: one that held -ENOSYS already says nothing.
    sqword_t before = syscall_result_read(cpu, dispatch->abi);
    struct ppc64_call_end end = {PPC64_END_NONE, 0};
    if (dispatch->abi == GUEST_ABI_PPC64) {
        int err = ppc64_call_begin(cpu, &end);
        if (err < 0) {
            dispatch->syscall_result(cpu, err);
            syscall_exit_stop(cpu);
            return;
        }
    }
    unsigned held = fd_hold_begin();
    run_guest_syscall(cpu, dispatch, syscall_num, &end);
    fd_hold_end(held);
    if (unlikely(syscall_result_read(cpu, dispatch->abi) == _ENOSYS) && before != _ENOSYS)
        note_missing_syscall(cpu, dispatch, syscall_num);
}

// The exit stop of a call that is to run again.
static void syscall_exit_stop(struct cpu_state *cpu) {
    if (current->ptrace.traced && current->ptrace.stop_at_syscall &&
            current->ptrace.syscall_stopped)
        ptrace_syscall_stop(cpu);
}

// The end of a call that has its answer.
static void syscall_exit(struct cpu_state *cpu, const struct ppc64_call_end *end) {
    ppc64_call_finish(cpu, end);
    syscall_exit_stop(cpu);
}

static void run_guest_syscall(struct cpu_state *cpu, const struct syscall_abi_dispatch *dispatch,
        qword_t syscall_num, const struct ppc64_call_end *end) {
    qword_t raw_args[6];
    dword_t args[6];
    if (syscall_num >= dispatch->num_syscalls) {
        // ENOSYS, not SIGSYS. Linux answers an unknown syscall number with
        // -ENOSYS and nothing else -- SIGSYS is seccomp's, and a kernel does
        // not raise it on its own. Killing the caller instead breaks the
        // ordinary way a program finds out whether a syscall exists: glibc,
        // libseccomp's own tests and every "call it and see" feature probe do
        // exactly this, and here they died mid-probe with no way to catch it.
        // A caller that has genuinely gone off the rails still learns so from
        // the errno.
        //
        // Left as a printk because a guest reaching this is usually a real
        // gap worth seeing in the log, just not worth a signal.
        printk("ERROR: %d(%s) missing %s syscall %d\n",
               current->pid, current->comm, dispatch->name, (int) syscall_num);
        dispatch->syscall_result(cpu, _ENOSYS);
        syscall_exit(cpu, end);
        return;
    }

    syscall_t syscall = dispatch->table[syscall_num];
    if (syscall == NULL) {
        log_stub_syscall(cpu, dispatch, (unsigned) syscall_num, "missing");
        dispatch->syscall_result(cpu, syscall_stub());
        syscall_exit(cpu, end);
        return;
    }
    if (syscall_is_logged_stub(syscall))
        log_stub_syscall(cpu, dispatch, (unsigned) syscall_num, "stub");

    dispatch->syscall_args(cpu, raw_args);
    checkpoint_trace_syscall((unsigned long) syscall_num);
    amd64_tracked_proc_trace_enter(syscall_num, raw_args);
    if (dispatch->numbering == GUEST_ABI_AMD64 && syscall_num == 15) {
        qword_t result = dispatch->abi == GUEST_ABI_PPC64 ? sys_rt_sigreturn_ppc64()
                                                          : sys_rt_sigreturn_amd64();
        if (result != 0)
            amd64_syscall_result_qword(cpu, result);
        amd64_trace_track_child(syscall_num, result);
        amd64_tty_process_trace(syscall_num, raw_args, result);
        amd64_tracked_enoent_path_trace(syscall_num, raw_args, result);
        amd64_tracked_einval_trace(syscall_num, raw_args, result);
        amd64_tracked_errno_trace(syscall_num, raw_args, result);
        dpkg_overflow_syscall_trace(syscall_num, raw_args, result);
        amd64_tracked_sigabrt_trace(syscall_num, raw_args, result);
        amd64_tracked_write_trace(syscall_num, raw_args, result);
        amd64_enomem_syscall_trace(syscall_num, raw_args, result);
        amd64_tracked_proc_trace_exit(syscall_num, raw_args, result);
        syscall_exit(cpu, end);
        return;
    }
    if (dispatch->numbering == GUEST_ABI_AMD64 &&
            handle_amd64_native_memory_syscall(cpu, syscall_num, raw_args)) {
        qword_t result = dispatch->abi == GUEST_ABI_PPC64 ? ppc64_syscall_result_read(cpu)
                                                          : cpu->amd64_regs[amd64_rax];
        // A restart code must never survive as the syscall's answer. Of the
        // ~220 cases in the handler above, only a handful run the result
        // through syscall_result_should_restart themselves; every other one
        // writes it straight to RAX, so an _ERESTART came back to the guest as
        // errno 85 and an _ERESTART_NOHAND as errno 512. Measured: on an amd64
        // guest, ^Z a program writing to a pipe and its write(2) fails with
        // "errno 85 (No error information)" -- because realfs_write returns
        // EINTR the moment a signal is pending, sys_write_common turns that
        // into _ERESTART meaning "restart transparently", and nothing ever
        // did. i386/arm64/riscv64 route the same calls through the legacy
        // path, which has always checked, which is why this was amd64-only.
        //
        // Catching it here rather than in each case: one place cannot be
        // forgotten by the next syscall someone adds to that switch. The
        // cases that DO handle it already leave a normal value in RAX, so
        // they fall straight through.
        //
        // Compared at FULL WIDTH, not truncated to 32 bits. A 64-bit return --
        // an mmap address, a large lseek offset -- can perfectly well have low
        // bits of 0xffffffab, and truncating would turn one of those into a
        // spurious restart.
        // Only ever SET the flag here, never clear it. The cases that handle
        // their own restart call syscall_result_should_restart inside the
        // handler -- which sets it -- and then leave a normal value in RAX;
        // clearing it on the way past destroyed it before the handler-setup
        // path could read it, turning every handler-cancelled ERESTARTNOHAND
        // back into a restart. That regressed all five of the poll-family
        // cases this backstop was not even meant to touch. A flag left set by
        // an earlier rewind is cleared as each syscall starts instead, at the
        // top of this function.
        //
        // A CHECKPOINT FREEZE is a restart too, but it arrives as a plain
        // _EINTR: the freezer wakes the wait, the wait returns EINTR, and only
        // syscall_result_should_restart knows to turn that into _ERESTART
        // while the freeze is on. Asking about the restart codes alone handed
        // the EINTR to the guest from every case above that does not call it
        // -- measured on alpine and devuan amd64 roots, a checkpoint taken
        // while tasks were blocked gave EINTR from 18 syscalls, readv, write,
        // recvfrom, nanosleep, waitid and F_SETLKW among them, all calls the
        // funnel restarts for arm64. The flag below comes out false for it,
        // as the funnel's own freeze branch leaves it: no handler may cancel
        // a freeze's restart.
        bool freeze_restart =
            (sqword_t) result == (sqword_t) (sdword_t) _EINTR &&
            checkpoint_freeze_pending();
        bool restart_pending = freeze_restart ||
            (sqword_t) result == (sqword_t) (sdword_t) _ERESTART ||
            (sqword_t) result == (sqword_t) (sdword_t) _ERESTART_NOHAND ||
            (sqword_t) result == (sqword_t) (sdword_t) _ERESTART_NOINTR;
        if (restart_pending) {
            if (current != NULL) {
                current->restart_nohand_pending =
                    (sqword_t) result == (sqword_t) (sdword_t) _ERESTART_NOHAND;
                current->restart_sys_pending =
                    (sqword_t) result == (sqword_t) (sdword_t) _ERESTART ||
                    (freeze_restart && cgroup_freeze_wanted());
            }
            prepare_syscall_restart(cpu, dispatch, syscall_num, raw_args[0]);
            syscall_exit_stop(cpu);
            return;
        }
        amd64_trace_track_child(syscall_num, result);
        amd64_tty_process_trace(syscall_num, raw_args, result);
        amd64_tracked_enoent_path_trace(syscall_num, raw_args, result);
        amd64_tracked_einval_trace(syscall_num, raw_args, result);
        amd64_tracked_errno_trace(syscall_num, raw_args, result);
        dpkg_overflow_syscall_trace(syscall_num, raw_args, result);
        amd64_tracked_sigabrt_trace(syscall_num, raw_args, result);
        amd64_tracked_write_trace(syscall_num, raw_args, result);
        amd64_enomem_syscall_trace(syscall_num, raw_args, result);
        amd64_tracked_proc_trace_exit(syscall_num, raw_args, result);
        syscall_exit(cpu, end);
        return;
    }
    if ((dispatch->abi == GUEST_ABI_ARM64 || dispatch->abi == GUEST_ABI_RISCV64) &&
            handle_asm_generic_native_syscall(cpu, syscall_num, raw_args)) {
        syscall_exit(cpu, end);
        return;
    }
    // A call AOK does not have looks at none of its arguments, and answers ENOSYS (or
    // success) whatever they are. perf_event_open and bpf take a pointer first, which
    // on a 64-bit guest does not fit below: a program asking whether they are there
    // was killed for asking.
    if (syscall_is_stub(syscall)) {
        memset(args, 0, sizeof(args));
    } else if (!marshal_syscall_args_legacy(dispatch->numbering, syscall_num, raw_args, args)) {
        printk("ERROR: %d(%s) %s syscall %llu needs full-width args before it can be emulated "
               "(args %#llx %#llx %#llx %#llx %#llx %#llx)\n",
               current->pid, current->comm, dispatch->name, syscall_num,
               (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
               (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
               (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
        // Not SIGSYS, for the reason given above for a number out of range.
        dispatch->syscall_result(cpu, _ENOSYS);
        syscall_exit(cpu, end);
        return;
    }

    STRACE("%d(%s) %d:%d %s call %-3llu ", current->pid, current->comm,
           current->reference.count,
           __atomic_load_n(&current->locks_held.count, __ATOMIC_RELAXED),
           dispatch->name, syscall_num);
    dword_t result = syscall(args[0], args[1], args[2], args[3], args[4], args[5]);
    // The registers are the interrupted code's now, eax with them: it is no
    // result to look for a restart in (kernel/signal.h).
    if (unlikely(dispatch->numbering == GUEST_ABI_I386 && result == 0 &&
                syscall_is_sigreturn(dispatch->numbering, syscall_num))) {
        syscall_exit(cpu, end);
        STRACE(" = sigreturn\n");
        return;
    }
    qword_t trace_result = syscall_result_is_errno(result) ?
        (qword_t) (sqword_t) syscall_result_errno(result) : (qword_t) result;
    amd64_trace_track_child(syscall_num, trace_result);
    amd64_tty_process_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_enoent_path_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_einval_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_errno_trace(syscall_num, raw_args, trace_result);
    dpkg_overflow_syscall_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_sigabrt_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_write_trace(syscall_num, raw_args, trace_result);
    amd64_enomem_syscall_trace(syscall_num, raw_args, trace_result);
    amd64_tracked_proc_trace_exit(syscall_num, raw_args, trace_result);
    if (syscall_result_should_restart(&result)) {
        if (current->ptrace.traced && current->ptrace.stop_at_syscall) {
            dispatch->syscall_result(cpu, result);
            if (current->ptrace.syscall_stopped)
                ptrace_syscall_stop(cpu);
        }
        prepare_syscall_restart(cpu, dispatch, syscall_num, raw_args[0]);
        STRACE(" = restart\n");
        return;
    }
    dispatch->syscall_result(cpu, result);
    syscall_exit(cpu, end);
    STRACE(" = 0x%x\n", result);
}

#include "kernel/calls/faults.inc"

void handle_interrupt(int interrupt) {
    struct cpu_state *cpu = &current->cpu;

    // On this task's own thread, with no address-space lock held: the one
    // context in which the profiler can read this task's mappings safely.
    if (unlikely(guestprof_on))
        guestprof_maps_checkpoint();

    // A #GP whose error code is not 0 (emu/interrupt.h): keep the code for
    // the signal frame; the rest is the same #GP.
    word_t gp_error_code = 0;
    if (INT_IS_GPF_CODE(interrupt)) {
        gp_error_code = (word_t) interrupt;
        interrupt = INT_GPF;
    }

    switch (interrupt) {
        case INT_SYSCALL:
            handle_syscall_interrupt(cpu);
            break;
        case INT_AMD64_SYSCALL:
            handle_amd64_syscall_interrupt(cpu);
            break;
        case INT_ARM64_SVC:
            handle_arm64_syscall_interrupt(cpu);
            break;
        case INT_RISCV64_ECALL:
            handle_riscv64_syscall_interrupt(cpu);
            break;
        case INT_PPC64_SC:
            handle_ppc64_syscall_interrupt(cpu);
            break;
        case INT_PF:
            handle_page_fault_interrupt(cpu);
            break;
        case INT_GPF:
            handle_general_protection_interrupt(cpu, gp_error_code);
            break;
        case INT_OVERFLOW:
            handle_overflow_interrupt(cpu);
            break;
        case INT_BUS:
            handle_bus_interrupt(cpu);
            break;
        case INT_ALIGN:
            handle_alignment_interrupt(cpu);
            break;
        case INT_PF_EXEC:
            handle_exec_fault_interrupt(cpu);
            break;
        case INT_UNDEFINED:
            handle_illegal_instruction_interrupt(cpu);
            break;
        case INT_DIV:
            handle_arithmetic_interrupt(cpu);
            break;
        case INT_MF:
            handle_x87_math_interrupt(cpu);
            break;
        case INT_XM:
            handle_simd_math_interrupt(cpu);
            break;
        case INT_PRIV:
            handle_privileged_instruction_interrupt(cpu);
            break;
        case INT_BREAKPOINT:
            // Debug exceptions are forced synchronous traps on Linux
            // (force_sig_fault): if the guest has SIGTRAP blocked (e.g.
            // musl blocks everything around abort/thread teardown before a
            // V8 IMMEDIATE_CRASH brk executes), delivery must force-default
            // and kill rather than leave it pending while the brk
            // re-executes forever. send_signal is the kill()-style path
            // without that semantic.
            //
            // The siginfo is ARCHITECTURE-DEPENDENT, and getting it wrong made
            // gdb unusable on the x86 guests (GH #503).
            //
            // x86: exc_int3 calls do_trap with sicode 0, and do_trap's
            // `if (!sicode) force_sig(signr)` produces a BARE signal -- si_code
            // SI_KERNEL, si_addr zero. gdb's linux-nat save_stop_reason only
            // calls a SIGTRAP its own software breakpoint when si_code says so,
            // and only then rewinds the PC by one and restores the original
            // instruction byte. With TRAP_BRKPT instead it treats the stop as a
            // "random signal", leaves the PC one byte past the int3, and
            // resumes into the middle of the clobbered instruction -- which is
            // where the SIGILL and SIGSEGV in that report came from.
            //
            // arm64's BRK (brk_handler -> send_user_sigtrap) and riscv64's
            // EBREAK (do_trap_break) DO use force_sig_fault, so they keep
            // TRAP_BRKPT and the faulting PC. Same interrupt, different answer.
            //
            // MEASURED on Linux 6.12/x86_64, both -m32 and -m64:
            //     si_signo=5 si_code=128 si_addr=(nil)
            {
                bool x86_guest = current->abi == GUEST_ABI_I386 ||
                                 current->abi == GUEST_ABI_AMD64;
                deliver_signal(current, SIGTRAP_, x86_guest ?
                    (struct siginfo_) {
                        .sig = SIGTRAP_,
                        .code = SI_KERNEL_,
                    } :
                    (struct siginfo_) {
                        .sig = SIGTRAP_,
                        .code = TRAP_BRKPT_,
                        .fault.addr = current_fault_ip(cpu),
                    });
            }
            break;
        case INT_DEBUG:
            deliver_signal(current, SIGTRAP_, (struct siginfo_) {
                .sig = SIGTRAP_,
                .code = TRAP_TRACE_,
                .fault.addr = current_fault_ip(cpu),
            });
            break;
        case INT_TIMER:
            handle_timer_interrupt(cpu); // Just a stub for now
            break;
        default:
            printk("WARNING: %d(%s) unhandled interrupt %d\n", current->pid, current->comm, interrupt);
            sys_exit(interrupt);
            break;
    }
    // Memory it was given since the last time counts against its cgroup's
    // memory.max. Nothing is held here, and before the signals, one of which may
    // be the SIGKILL this sends.
    cgroup_mem_check();
    // A PTRACE_EVENT_STOP the tracer is owed -- PTRACE_INTERRUPT's -- is taken
    // before any signal, as Linux's get_signal takes JOBCTL_TRAP_STOP, and
    // whatever the mask. A lockless look when nothing is owed.
    ptrace_trap_stop_if_pending();
    // Host-side wakeups (for example thread pokes or interrupted waits) often
    // arrive with no guest-visible pending signal work. Avoid serializing all
    // runnable threads on sighand->lock in that common case.
    //
    // The process's shared queue is looked at only by a thread told to take
    // it, and such a thread always goes through receive_signals, which stops
    // it looking once nothing there is its to take. So does one with a
    // process signal to hand on (signal_group_handoff).
    sigset_t_ pending = __atomic_load_n(&current->pending, __ATOMIC_ACQUIRE);
    bool group_told = __atomic_load_n(&current->group_sigpending, __ATOMIC_ACQUIRE);
    sigset_t_ blocked = __atomic_load_n(&current->blocked, __ATOMIC_ACQUIRE);
    bool has_saved_mask = __atomic_load_n(&current->has_saved_mask, __ATOMIC_ACQUIRE);
    if (has_saved_mask || group_told || current->group_handoff != 0 ||
            (pending & ~blocked) != 0)
        receive_signals();
    // A job-control group-stop parks the task until SIGCONT (or, for a traced
    // task, until the tracer resumes it). Shared with native_checkpoint --
    // kernel/signal.c -- because a native program needs exactly the same
    // handling and the second copy this used to be lacked all of the ptrace
    // half of it.
    group_stop_wait();
    // An interrupt sent while a stop above held the task is owed from the
    // moment that stop ends, as Linux's get_signal loops back to look again.
    ptrace_trap_stop_if_pending();
    // RDTSCP's and RDPID's IA32_TSC_AUX: getcpu's CPU number, which only a
    // syscall can have changed (emu/cpu.h).
    current->cpu.tsc_aux = (dword_t) task_current_cpu(current);
}

void dump_maps(void) {
    extern void proc_maps_dump(struct task *task, struct proc_data *buf);
    struct proc_data buf = {};
    proc_maps_dump(current, &buf);
    // go a line at a time because it can be fucking enormous
    char *orig_data = buf.data;
    while (buf.size > 0) {
        size_t chunk_size = buf.size;
        if (chunk_size > 1024)
            chunk_size = 1024;
        printk("%.*s", chunk_size, buf.data);
        buf.data += chunk_size;
        buf.size -= chunk_size;
    }
    free(orig_data);
}

void dump_mem(guest_addr_t start, uint_t len) {
    const int width = 8;
    if (len == 0) {
        printk("ERROR: No memory to dump\n");
        return;
    }

    for (guest_addr_t addr = start; addr < start + len; addr += sizeof(dword_t)) {
        unsigned from_left = (addr - start) / sizeof(dword_t) % width;
        if (from_left == 0)
            printk("%08llx: ", (unsigned long long) addr);

        dword_t word;
        if (user_get(addr, word)) {
            printk("ERROR: Unable to read memory at address %08llx\n", (unsigned long long) addr);
            break;
        }
        printk("%08x ", word);

        if (from_left == width - 1)
            printk("\n");
    }
}

void dump_stack(int lines) {
    guest_addr_t sp;
    switch (current->abi) {
        case GUEST_ABI_AMD64:
            sp = current->cpu.amd64_regs[amd64_rsp];
            printk("stack at %#llx, bp at %#llx, ip at %#llx\n",
                   (unsigned long long) sp,
                   (unsigned long long) current->cpu.amd64_regs[amd64_rbp],
                   (unsigned long long) current->cpu.amd64_rip);
            break;
        case GUEST_ABI_ARM64:
            sp = current->cpu.arm64_sp;
            printk("stack at %#llx, fp at %#llx, pc at %#llx\n",
                   (unsigned long long) sp,
                   (unsigned long long) current->cpu.arm64_regs[arm64_x29],
                   (unsigned long long) current->cpu.arm64_pc);
            break;
        case GUEST_ABI_RISCV64:
            sp = current->cpu.riscv64_regs[riscv64_sp];
            printk("stack at %#llx, fp at %#llx, pc at %#llx\n",
                   (unsigned long long) sp,
                   (unsigned long long) current->cpu.riscv64_regs[riscv64_s0],
                   (unsigned long long) current->cpu.riscv64_pc);
            break;
        case GUEST_ABI_PPC64:
            sp = current->cpu.ppc64_gpr[1];
            printk("stack at %#llx, lr at %#llx, pc at %#llx\n",
                   (unsigned long long) sp,
                   (unsigned long long) current->cpu.ppc64_lr,
                   (unsigned long long) current->cpu.ppc64_pc);
            break;
        default:
            sp = current->cpu.esp;
            printk("stack at %x, base at %x, ip at %x\n",
                   current->cpu.esp, current->cpu.ebp, current->cpu.eip);
            break;
    }
    if (lines <= 0) {
        printk("ERROR: Invalid number of lines specified for stack dump\n");
        return;
    }
    // Ensure lines is within a reasonable limit to prevent excessive output
    const int max_lines = 20;
    lines = (lines > max_lines) ? max_lines : lines;

    dump_mem(sp, lines * sizeof(dword_t) * 8);
}

// TODO find a home for this
#ifdef LOG_OVERRIDE
int log_override = 0;
#endif
