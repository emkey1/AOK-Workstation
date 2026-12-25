#include "debug.h"
#include <string.h>
#include <signal.h>
#include <sched.h>
#include <unistd.h>
#include <errno.h>
#include "fs/poll.h"
#include "kernel/pid_ns.h"
#include "kernel/user_ns.h"
#include "kernel/rseq.h"
#include "kernel/calls.h"
#include "kernel/futex.h"
#include <stdio.h>
#include "kernel/signal.h"
#include "kernel/time.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "kernel/checkpoint.h"
#include "kernel/vdso.h"
#include "emu/interrupt.h"
#include "emu/memory.h"
#include "emu/fxsave.h"
#include "emu/xsave.h"
#include "emu/i386_sreg.h"
#include "util/sync.h"
#include "kernel/anonfd_ckpt.h"

#if is_gcc(9)
#pragma GCC diagnostic ignored "-Waddress-of-packed-member"
#endif

int xsave_extra = 0;
int fxsave_extra = 0;
static void sigmask_set(sigset_t_ set);
static bool is_on_altstack(guest_addr_t sp, struct task *task);
static void restore_altstack(guest_addr_t sp, guest_addr_t stack, guest_addr_t size, dword_t flags);
static dword_t current_altstack_flags(struct task *task);
static void altstack_to_i386_user(struct task *task, struct stack_t_ *user_stack);
static void signalfd_wakeup_task(struct task *task, int sig);
static struct fd_ops signalfd_ops;
static void send_signal_with_sighand(struct task *task, struct sighand *sighand, int sig, struct siginfo_ info,
        bool from_timer);

static bool should_trace_signal_task(struct task *UNUSED(task)) {
    return false;
}

struct sigaction_i386_marshaled {
    addr_t handler;
    dword_t flags;
    addr_t restorer;
    sigset_t_ mask;
} __attribute__((packed));

struct sigaction_amd64_marshaled {
    qword_t handler;
    qword_t flags;
    qword_t restorer;
    sigset_t_ mask;
} __attribute__((packed));

// riscv64 has no SA_RESTORER, so its struct sigaction has no restorer field
// (asm-generic's layout without __ARCH_HAS_SA_RESTORER). Read as the amd64
// layout, sa_mask came from the word after it -- in musl's k_sigaction an
// uninitialised pad -- and a handler ran with whatever the stack held there,
// typically the mask of the previous sigaction call.
struct sigaction_riscv64_marshaled {
    qword_t handler;
    qword_t flags;
    sigset_t_ mask;
} __attribute__((packed));
static_assert(sizeof(struct sigaction_riscv64_marshaled) == 24, "riscv64 sigaction layout mismatch");

#include "kernel/signal/frame_layouts.inc"
static int sigaction_from_user(struct task *task, guest_addr_t user_addr, struct sigaction_ *action) {
    // arm64 shares the amd64 marshaling: aarch64's struct sigaction is the
    // same {handler, flags, restorer, mask} qword layout (arm64 defines
    // SA_RESTORER, so the field is present). Routing arm64 through the
    // i386 branch here was why busybox sh's SIGCHLD handler registration
    // read garbage before the arm64 frame support landed. riscv64 does not
    // define it, and has a layout of its own.
    if (task->abi == GUEST_ABI_RISCV64) {
        struct sigaction_riscv64_marshaled user_action;
        if (user_get(user_addr, user_action))
            return _EFAULT;
        *action = (struct sigaction_) {
            .handler = user_action.handler,
            .flags = user_action.flags,
            .mask = user_action.mask,
        };
    } else if (guest_abi_is_64bit(task->abi)) {
        struct sigaction_amd64_marshaled user_action;
        if (user_get(user_addr, user_action))
            return _EFAULT;
        *action = (struct sigaction_) {
            .handler = user_action.handler,
            .flags = user_action.flags,
            .restorer = user_action.restorer,
            .mask = user_action.mask,
        };
    } else {
        struct sigaction_i386_marshaled user_action;
        if (user_get(user_addr, user_action))
            return _EFAULT;
        *action = (struct sigaction_) {
            .handler = user_action.handler,
            .flags = user_action.flags,
            .restorer = user_action.restorer,
            .mask = user_action.mask,
        };
    }
    return 0;
}

static int sigaction_to_user(struct task *task, guest_addr_t user_addr, const struct sigaction_ *action) {
    if (task->abi == GUEST_ABI_RISCV64) { // no restorer field, see sigaction_from_user
        struct sigaction_riscv64_marshaled user_action = {
            .handler = action->handler,
            .flags = action->flags,
            .mask = action->mask,
        };
        if (user_put(user_addr, user_action))
            return _EFAULT;
    } else if (guest_abi_is_64bit(task->abi)) { // arm64 shares the amd64 layout, see sigaction_from_user
        struct sigaction_amd64_marshaled user_action = {
            .handler = action->handler,
            .flags = action->flags,
            .restorer = action->restorer,
            .mask = action->mask,
        };
        if (user_put(user_addr, user_action))
            return _EFAULT;
    } else {
        struct sigaction_i386_marshaled user_action = {
            .handler = (addr_t) action->handler,
            .flags = (dword_t) action->flags,
            .restorer = (addr_t) action->restorer,
            .mask = action->mask,
        };
        if (user_put(user_addr, user_action))
            return _EFAULT;
    }
    return 0;
}

#include "kernel/signal/queue.inc"

#include "kernel/signal/group.inc"

#include "kernel/signal/take.inc"

#include "kernel/signal/send.inc"

#include "kernel/signal/frames.inc"
// The mask a handler runs with, as Linux's signal_delivered sets it: the mask
// in force as it is set up -- a sigsuspend-like call's temporary one, for the
// first handler after such a call -- plus the handler's sa_mask, plus the
// signal itself unless SA_NODEFER. Call once the frame is built: the frame
// holds what sigreturn puts back (sigmask_to_save), so a saved mask is done
// with here.
//
// receive_signals chooses each next signal against this mask, so a signal the
// handler blocks waits for its sigreturn rather than being stacked on it.
static void signal_handler_mask_set(const struct sigaction_ *action, int sig) {
    current->has_saved_mask = false;
    sigset_t_ blocked = current->blocked | action->mask;
    if (!(action->flags & SA_NODEFER_))
        sigset_add(&blocked, sig);
    current->blocked = blocked & ~UNBLOCKABLE_MASK;
}

static void receive_signal(struct sighand *sighand, struct siginfo_ *info) {
    int sig = info->sig;
    STRACE("%d receiving signal %d\n", current->pid, sig);
    if (should_trace_signal_task(current)) {
        printk("tracked signal receive: pid=%d tgid=%d comm=%s sig=%d action=%d blocked=%#x pending=%#x waiting=%#x\n",
               current->pid, current->tgid, current->comm, sig,
               signal_action(sighand, sig), current->blocked, current->pending, current->waiting);
    }

    switch (signal_action(sighand, sig)) {
        case SIGNAL_IGNORE:
            return;

        case SIGNAL_STOP:
            lock(&current->group->lock,0);
            current->group->stopped = true;
            current->group->group_exit_code = sig << 8 | 0x7f;
            // A new stop supersedes a continue nobody has heard of yet, as
            // Linux's signal_set_stop_flags clears SIGNAL_STOP_CONTINUED and
            // SIGNAL_CLD_CONTINUED: neither the notice nor a WCONTINUED wait
            // reports it any more. The wait did, for a process that was by
            // then stopped again.
            current->group->continued = false;
            current->group->continue_unannounced = false;
            unlock(&current->group->lock);
            return;

        case SIGNAL_KILL:
            unlock(&sighand->lock); // do_exit must be called without this lock
            // execve asked for THIS thread to go, not the whole group -- see
            // exit_requested in kernel/task.h. do_exit takes a non-leader
            // thread off the group list without touching the other threads.
            //
            // With status 0, as Linux's do_group_exit gives a thread that
            // de_thread zaps. Nothing saw the status while such a thread was
            // simply destroyed, but a traced one is a zombie its tracer reaps,
            // and strace -f reported "+++ killed by SIGKILL +++" for a sibling
            // Linux reports as "+++ exited with 0 +++".
            if (__atomic_load_n(&current->exit_requested, __ATOMIC_ACQUIRE))
                do_exit(current, 0);
            do_exit_group(sig);
    }

    struct sigaction_ *action = &sighand->action[info->sig];

    // A handler is about to run. If the syscall it interrupted was rewound to
    // restart, this is where Linux's handle_signal settles whether it still
    // does, and so does this. An ERESTARTNOHAND restart -- poll/select, which
    // resume across a job-control stop but not across a handler -- is always
    // cancelled, and the guest gets EINTR. An _ERESTART one is cancelled when
    // this handler lacks SA_RESTART (ERESTARTSYS).
    //
    // That second half is what lets a restart be promised before anyone knows
    // which handler will run. A signal a tracer stops for is resumed, injected
    // or replaced as the tracer likes, so its syscall is set to restart and
    // this decides (signal_restart_decided_at_delivery). It also settles a stop
    // followed by a SIGCONT handler without SA_RESTART: measured on Linux 6.12,
    // read, recv, waitpid, futex and the rest then fail with EINTR, where AOK
    // restarted them because the stop, not the handler, had decided.
    //
    // Only the first handler decides. One stacked on top of it finds the
    // syscall already settled, as it does on Linux.
    bool cancel = current->restart_nohand_pending ||
        (current->restart_sys_pending && !(action->flags & SA_RESTART_));
    current->restart_nohand_pending = false;
    current->restart_sys_pending = false;
    if (cancel) {
        current->poll_restart_valid = false;
        current->sleep_restart_valid = false;
        cancel_syscall_restart();
    }
    // A timed futex wait keeps its deadline only across a restart nothing ran
    // in front of (futex_restart_deadline). After a handler -- which Linux
    // answers with EINTR for a timed wait, and this with a restart -- the
    // restarted wait gets its whole timeout, and the handler's own futex calls
    // or a longjmp out of it cannot pick up a deadline meant for another call.
    current->futex_restart_timed = false;

    // A thread inside its rseq critical section takes the signal from the
    // section's abort handler, so that is where its handler returns to; a
    // descriptor that is not a valid one is SIGSEGV (Linux's force_sigsegv).
    if (!rseq_signal_deliver()) {
        printk("WARNING: pid %d: invalid rseq critical section at signal delivery, killing\n",
               current->pid);
        unlock(&sighand->lock);
        do_exit_group(SIGSEGV_);
    }

    bool need_siginfo = action->flags & SA_SIGINFO_;

    guest_addr_t sp = current_user_sp(current);
    bool to_altstack = false;
    if (guest_abi_is_64bit(current->abi)) {
        // amd64 and arm64: architected behavior — the altstack is used
        // only when the action asks for it.
        if ((action->flags & SA_ONSTACK_) && current->altstack && !is_on_altstack(sp, current))
            to_altstack = true;
    } else {
        // Preserve longstanding i386 behavior. Existing 32-bit userspace in
        // this tree has historically run all handlers on the altstack when
        // one is configured, regardless of SA_ONSTACK.
        if (current->altstack && !is_on_altstack(sp, current))
            to_altstack = true;
    }
    // amd64's red zone is skipped on the stack the signal interrupted, not
    // on an altstack it switches to (Linux's get_sigframe).
    if (current->abi == GUEST_ABI_AMD64 && !to_altstack && !xsave_extra && sp > 128)
        sp -= 128;
    if (to_altstack)
        sp = current->altstack + current->altstack_size;

    if (current->abi == GUEST_ABI_ARM64) {
        struct rt_sigframe_arm64 frame;
        setup_rt_sigframe_arm64(info, &frame);

        sp -= sizeof(frame);
        sp &= ~0xfull; // AAPCS64: SP 16-byte aligned at all public interfaces

        current->cpu.arm64_sp = sp;
        current->cpu.arm64_pc = action->handler;
        // arm64 has only rt signals: x1/x2 always point at info/ucontext
        // regardless of SA_SIGINFO (the flag only changes the handler's
        // declared signature, not the frame), matching the kernel.
        current->cpu.arm64_regs[arm64_x0] = info->sig;
        current->cpu.arm64_regs[arm64_x1] = sp + offsetof(struct rt_sigframe_arm64, info);
        current->cpu.arm64_regs[arm64_x2] = sp + offsetof(struct rt_sigframe_arm64, uc);
        // 0x04000000 = SA_RESTORER (arm64 defines it; the kernel honors an
        // explicit restorer and otherwise uses the vDSO trampoline -- here,
        // the [sigpage] exec maps, kernel/exec.c map_sigpage). Don't read
        // action->restorer without the flag: musl leaves the field unset on
        // aarch64. The stack copy of the trampoline is only for an address
        // space with no sigpage, one exec did not build; the stack is not
        // executable, so returning there would fault.
        guest_addr_t restorer = action->flags & 0x04000000u ? action->restorer : 0;
        if (restorer == 0)
            restorer = current->mm->vdso != 0 ? current->mm->vdso
                    : sp + offsetof(struct rt_sigframe_arm64, retcode);
        current->cpu.arm64_regs[arm64_x30] = restorer;

        signal_handler_mask_set(action, info->sig);

        if (user_write(sp, &frame, sizeof(frame))) {
            // See the amd64 path below: kill like Linux force_sigsegv
            // instead of self-deadlocking through deliver_signal.
            printk("WARNING: failed to install arm64 frame for %d at %#llx, killing\n",
                   info->sig, (unsigned long long) sp);
            unlock(&sighand->lock);
            do_exit_group(SIGSEGV_);
        }

        if (action->flags & SA_RESETHAND_)
            *action = (struct sigaction_) {.handler = SIG_DFL_};
        return;
    }

    if (current->abi == GUEST_ABI_RISCV64) {
        struct rt_sigframe_riscv64 frame;
        setup_rt_sigframe_riscv64(info, &frame);
        sp -= sizeof(frame);
        sp &= ~0xfull; // RISC-V psABI: SP 16-byte aligned
        frame.v.datap = sp + offsetof(struct rt_sigframe_riscv64, v.vregs);

        current->cpu.riscv64_regs[riscv64_sp] = sp;
        current->cpu.riscv64_pc = action->handler;
        // Like arm64, riscv64 has only rt signals: a1/a2 always carry
        // info/ucontext regardless of SA_SIGINFO.
        current->cpu.riscv64_regs[riscv64_a0] = info->sig;
        current->cpu.riscv64_regs[riscv64_a1] = sp + offsetof(struct rt_sigframe_riscv64, info);
        current->cpu.riscv64_regs[riscv64_a2] = sp + offsetof(struct rt_sigframe_riscv64, uc);
        // riscv64 defines no SA_RESTORER (the real kernel always uses the
        // vDSO trampoline); here that is the [sigpage] exec maps, with the
        // stack copy only for an address space that has none -- see arm64.
        current->cpu.riscv64_regs[riscv64_ra] = current->mm->vdso != 0 ? current->mm->vdso
                : sp + offsetof(struct rt_sigframe_riscv64, retcode);

        signal_handler_mask_set(action, info->sig);

        if (user_write(sp, &frame, sizeof(frame))) {
            printk("WARNING: failed to install riscv64 frame for %d at %#llx, killing\n",
                   info->sig, (unsigned long long) sp);
            unlock(&sighand->lock);
            do_exit_group(SIGSEGV_);
        }

        if (action->flags & SA_RESETHAND_)
            *action = (struct sigaction_) {.handler = SIG_DFL_};
        return;
    }

    if (current->abi == GUEST_ABI_PPC64) {
        struct rt_sigframe_ppc64 frame;
        sp -= sizeof(frame);
        sp &= ~0xfull;
        setup_rt_sigframe_ppc64(info, &frame, sp);
        // handle_rt_signal64: a dummy caller frame below, whose back chain is
        // the interrupted r1; the handler is reached through the trampoline's
        // bctrl, with CTR and (ELFv2) r12 its address.
        guest_addr_t newsp = sp - PPC64_SIGNAL_FRAMESIZE;
        qword_t back_chain = current->cpu.ppc64_gpr[1];
        current->cpu.ppc64_gpr[1] = newsp;
        current->cpu.ppc64_gpr[3] = info->sig;
        if (action->flags & SA_SIGINFO_) {
            current->cpu.ppc64_gpr[4] = sp + offsetof(struct rt_sigframe_ppc64, info);
            current->cpu.ppc64_gpr[5] = sp + offsetof(struct rt_sigframe_ppc64, uc);
            current->cpu.ppc64_gpr[6] = sp;
        } else {
            current->cpu.ppc64_gpr[4] = sp + offsetof(struct rt_sigframe_ppc64, uc.mcontext);
        }
        current->cpu.ppc64_ctr = action->handler;
        current->cpu.ppc64_gpr[12] = action->handler;
        current->cpu.ppc64_pc = current->mm->vdso != 0 ? current->mm->vdso
                : sp + offsetof(struct rt_sigframe_ppc64, tramp);
        // a handler starts with FPSCR's modes as Linux leaves them: cleared
        current->cpu.ppc64_fpscr = 0;

        signal_handler_mask_set(action, info->sig);

        // Not the abigap: it is the interrupted code's red zone (288 bytes
        // below r1, where a leaf function keeps the registers it saves --
        // musl's pthread_sigmask its r31), reserved and never written.
        if (user_write(sp, &frame, offsetof(struct rt_sigframe_ppc64, abigap)) ||
                user_put(newsp, back_chain)) {
            printk("WARNING: failed to install ppc64 frame for %d at %#llx, killing\n",
                   info->sig, (unsigned long long) sp);
            unlock(&sighand->lock);
            do_exit_group(SIGSEGV_);
        }

        if (action->flags & SA_RESETHAND_)
            *action = (struct sigaction_) {.handler = SIG_DFL_};
        return;
    }

    if (current->abi == GUEST_ABI_AMD64) {
        struct rt_sigframe_amd64 frame;
        size_t frame_size = sizeof(frame);
        setup_rt_sigframe_amd64(info, &frame);

        guest_addr_t buf_fx = 0;
        if (xsave_extra) {
            if (sp > 128)
                sp -= 128;
            sp -= xsave_extra;
            sp &= ~0x3full;
            sp -= fxsave_extra;
        } else {
            sp = x86_alloc_mathframe(sp, false, &buf_fx);
        }
        sp -= frame_size;
        sp = (sp & ~0xfull) - 8;

        // Linux requires SA_RESTORER on x86_64, and every libc sets it. One
        // that did not used to return to a stack copy of the trampoline; now
        // it is the [sigpage] (kernel/exec.c), since the stack does not run.
        guest_addr_t restorer = action->restorer;
        if (restorer == 0)
            restorer = current->mm->vdso != 0 ? current->mm->vdso
                    : sp + offsetof(struct rt_sigframe_amd64, retcode);
        frame.pretcode = restorer;
        // The math frame's image; ptraceomatic's mirror keeps the FXSAVE
        // copy in the ucontext.
        frame.uc.mcontext.fpstate = buf_fx ? buf_fx : sp + offsetof(struct rt_sigframe_amd64, uc.fpregs_mem);

        current->cpu.amd64_regs[amd64_rsp] = sp;
        current->cpu.esp = (dword_t) sp;
        current->cpu.amd64_rip = action->handler;
        current->cpu.eip = (dword_t) action->handler;
        current->cpu.amd64_regs[amd64_rdi] = info->sig;
        current->cpu.amd64_regs[amd64_rsi] = need_siginfo ? sp + offsetof(struct rt_sigframe_amd64, info) : 0;
        current->cpu.amd64_regs[amd64_rdx] = need_siginfo ? sp + offsetof(struct rt_sigframe_amd64, uc) : 0;
        current->cpu.edi = (dword_t) current->cpu.amd64_regs[amd64_rdi];
        current->cpu.esi = (dword_t) current->cpu.amd64_regs[amd64_rsi];
        current->cpu.edx = (dword_t) current->cpu.amd64_regs[amd64_rdx];

        signal_handler_mask_set(action, info->sig);

        if (x86_frame_overruns_altstack(to_altstack, sp) ||
                user_write(sp, &frame, frame_size) || (buf_fx && x86_write_mathframe(buf_fx, false, &current->cpu))) {
            // The handler can't run (the stack is unwritable or gone). Linux
            // force_sigsegv kills with SIG_DFL here. Calling deliver_signal
            // would self-deadlock: receive_signals already holds
            // sighand->lock and deliver_signal takes it again.
            printk("WARNING: failed to install amd64 frame for %d at %#llx, killing\n",
                   info->sig, (unsigned long long) sp);
            unlock(&sighand->lock);
            do_exit_group(SIGSEGV_);
        }
        x86_signal_handler_fpu_init(&current->cpu);
        x86_signal_handler_flags_init(&current->cpu);

        if (action->flags & SA_RESETHAND_)
            *action = (struct sigaction_) {.handler = SIG_DFL_};
        return;
    }

    // setup the frame
    union {
        struct sigframe_ sigframe;
        struct rt_sigframe_ rt_sigframe;
    } frame = {};
    size_t frame_size;
    if (need_siginfo) {
        setup_rt_sigframe(info, &frame.rt_sigframe);
        frame_size = sizeof(frame.rt_sigframe);
    } else {
        setup_sigframe(info, &frame.sigframe);
        frame_size = sizeof(frame.sigframe);
    }

    // set up registers for signal handler
    current->cpu.eax = info->sig;
    current->cpu.eip = action->handler;

    if (xsave_extra) {
        // do as the kernel does
        // this is superhypermega condensed version of fpu__alloc_mathframe in
        // arch/x86/kernel/fpu/signal.c
        sp -= xsave_extra;
        sp &=~ 0x3f;
        sp -= fxsave_extra;
    }
    guest_addr_t buf_fx = 0;
    struct fpstate_ fpstate;
    if (xsave_extra)
        setup_i386_fpstate(&fpstate, &current->cpu);
    else
        sp = (addr_t) x86_alloc_mathframe(sp, true, &buf_fx);
    addr_t fpstate_addr = sp;
    if (need_siginfo)
        frame.rt_sigframe.uc.mcontext.fpstate = fpstate_addr;
    else
        frame.sigframe.sc.fpstate = fpstate_addr;
    sp -= frame_size;
    // align sp + 4 on a 16-byte boundary because that's what the abi says
    sp = ((sp + 4) & ~0xf) - 4;
    current->cpu.esp = sp;

    signal_handler_mask_set(action, info->sig);

    // these have to be filled in after the location of the frame is known
    if (need_siginfo) {
        frame.rt_sigframe.pinfo = sp + offsetof(struct rt_sigframe_, info);
        frame.rt_sigframe.puc = sp + offsetof(struct rt_sigframe_, uc);
        current->cpu.edx = frame.rt_sigframe.pinfo;
        current->cpu.ecx = frame.rt_sigframe.puc;
    }

    // install frame
    if (x86_frame_overruns_altstack(to_altstack, sp) || user_write(sp, &frame, frame_size) ||
            (buf_fx ? x86_write_mathframe(buf_fx, true, &current->cpu)
                    : user_write(fpstate_addr, &fpstate, sizeof(fpstate)))) {
        // See the amd64 path above: kill like Linux force_sigsegv instead of
        // re-taking sighand->lock via deliver_signal and self-deadlocking.
        printk("WARNING: failed to install frame for %d at %#x, killing\n", info->sig, sp);
        unlock(&sighand->lock);
        do_exit_group(SIGSEGV_);
    }
    x86_signal_handler_fpu_init(&current->cpu);
    x86_signal_handler_flags_init(&current->cpu);
    i386_sreg_signal_enter(&current->cpu);

    if (action->flags & SA_RESETHAND_)
        *action = (struct sigaction_) {.handler = SIG_DFL_};
}

void signal_delivery_stop(int sig, struct siginfo_ *info) {
    unlock(&current->sighand->lock);
    ptrace_signal_stop(sig, info);
    lock(&current->sighand->lock, 0);
}

// Park here for the duration of a job-control group-stop (^Z, SIGSTOP,
// SIGTTIN, SIGTTOU), and report it to a tracer if there is one.
//
// Both execution models need this and they used to have separate copies:
// handle_interrupt (kernel/calls.c) for translated guest code, and
// native_checkpoint (kernel/native.c) for a native program, which runs as host
// code on the guest task's thread and so is never dispatched an instruction at
// all. The copies drifted -- the native one had no ptrace handling whatsoever,
// so `strace` on a native program that got ^Z'd hung the tracer's wait4
// forever. One function, called from both, is what stops that recurring.
//
// Call it with no lock held, from the task's OWN context.
//
// `traced` is re-checked on every pass, not just on entry, and that is
// load-bearing in BOTH directions: the tracer may detach us while we are
// stopped, and it may also ATTACH to us while we are stopped. PTRACE_SEIZE of
// an already-group-stopped tracee sets `traced` from the tracer's own thread
// and notifies stopped_cond to bring us back around here (kernel/ptrace.c).
// Testing it once, outside the wait, is what a tracee that raise(SIGSTOP)'d
// before its tracer seized it used to do: it parked in the plain job-control
// wait below, never noticed it had become traced, never reported the stop, and
// the tracer's wait4 hung forever. Linux handles the same race from the other
// side -- ptrace_attach() wakes a __TASK_STOPPED tracee so it can re-enter the
// trap and report.
//
// ptrace_group_stop() takes group->lock itself, so it must NOT be called with
// that lock held -- hence the branch above the lock rather than inside it.
void group_stop_wait(void) {
    struct tgroup *group = current->group;
    // Fast path: group->stopped is almost always false. Read it locklessly
    // (it is _Atomic) and only take group->lock to actually wait when stopped.
    // Missing a just-set transition here is harmless: a SIGSTOP'd thread is
    // poked and comes back through its caller, catching the stop on the next
    // pass.
    if (!group->stopped)
        return;

    cgroup_task_quiet();
    while (group->stopped) {
        if (current->ptrace.traced) {
            // PTRACE_LISTEN: the tracer has already been shown this group-stop
            // and asked for it to stay in force. Wait it out WITHOUT reporting
            // again -- a second report is precisely what a listening tracee
            // must not produce -- and answer the two things that end a listen.
            if (__atomic_load_n(&current->ptrace.listening, __ATOMIC_ACQUIRE)) {
                lock(&group->lock, 0);
                // Every reason to stop waiting is re-asked on each pass: a poke
                // wakes this wait without consuming an interruption
                // (wake_waiting_task), which is how PTRACE_INTERRUPT reaches a
                // listening tracee at all, and is the rule at every other
                // poke-filtering wait.
                while (group->stopped &&
                        __atomic_load_n(&current->ptrace.listening, __ATOMIC_ACQUIRE) &&
                        !task_trap_stop_pending(current))
                    wait_for_ignore_signals(&group->stopped_cond, &group->lock, NULL);
                bool lifted = !group->stopped;
                unlock(&group->lock);

                // A PTRACE_INTERRUPT ends the listen and re-reports the stop.
                // The tracee is still group-stopped, so Linux's do_jobctl_trap
                // reports the STOP SIGNAL again (status 0x80137f) rather than
                // SIGTRAP; ptrace_group_stop() on the next pass does exactly
                // that, and consumes the flag as every stop does. Measured on
                // Linux 6.12.101.
                if (task_trap_stop_pending(current)) {
                    ptrace_listen_end();
                    continue;
                }
                // The tracer resumed us instead. Its resume cleared the flag
                // and lifted the stop, and it expects no report for that.
                if (!__atomic_load_n(&current->ptrace.listening, __ATOMIC_ACQUIRE))
                    continue;
                ptrace_listen_end();
                // A SIGCONT lifted the stop. Linux tells a listening tracer
                // about that with a PTRACE_EVENT_STOP carrying SIGTRAP, before
                // the tracee runs again -- it is how strace knows to print the
                // SIGCONT and stop expecting the job-control stop to hold.
                if (lifted)
                    ptrace_listen_cont_stop();
                continue;
            }
            ptrace_group_stop();
            continue;
        }
        lock(&group->lock, 0);
        if (group->stopped && !current->ptrace.traced)
            wait_for_ignore_signals(&group->stopped_cond, &group->lock, NULL);
        unlock(&group->lock);
    }

    // A listen never outlives the stop it was asked for. Whatever ended the
    // job-control stop -- a resume, a SIGCONT, a detach -- a flag left set here
    // would make the NEXT group-stop be waited out in silence instead of
    // reported to the tracer.
    if (__atomic_load_n(&current->ptrace.listening, __ATOMIC_ACQUIRE))
        ptrace_listen_end();
    cgroup_task_active();

    // We were stopped and have just been resumed. If SIGCONT flagged a
    // reportable continue, wake a parent blocked in wait4/waitid(WCONTINUED)
    // (`continued` itself is consumed by the parent's notify_if_continued)
    // and tell it -- once, whichever of the process's threads is back first:
    // continue_unannounced is taken here. Measured with a four-thread child,
    // 24 CLD_CONTINUED notices for 20 SIGCONTs where Linux sends 20.
    // Done from our own context -- never the signal sender's -- so taking
    // pids_lock here respects the pids_lock -> group->lock ordering.
    lock(&group->lock, 0);
    bool announce = group->continue_unannounced;
    group->continue_unannounced = false;
    unlock(&group->lock);
    if (announce) {
        struct task *parent = NULL, *tracer = NULL;
        struct siginfo_ info = {
            .code = CLD_CONTINUED_,
            .child.status = SIGCONT_,
        };
        complex_lockt(&pids_lock, 0);
        struct task *leader = current->group->leader;
        info.child.pid = leader->pid;
        info.child.uid = leader->uid;
        parent = leader->parent;
        if (parent != NULL) {
            task_ref_cnt_mod(parent, 1);
            notify(&parent->group->child_exit);
        }
        tracer = cldstop_leader_tracer_locked(leader, parent);
        if (tracer != NULL) {
            task_ref_cnt_mod(tracer, 1);
            notify(&tracer->group->child_exit);
        }
        unlock(&pids_lock);
        // A resume is a reportable event in its own right, and the SIGCHLD
        // that carries it is how a shell learns a job it backgrounded is
        // running again -- without it the parent's handler never fires and
        // only a WCONTINUED wait ever notices. The stop side of this already
        // existed (see receive_signals); the continue side did not, so
        // si_code was never CLD_CONTINUED.
        //
        // SA_NOCLDSTOP suppresses it, exactly as it does the stop: the flag
        // is about stop AND continue notifications, not stops alone.
        if (parent != NULL) {
            notify_parent_cldstop(parent, info);
            task_ref_cnt_mod(parent, -1);
        }
        if (tracer != NULL) {
            notify_parent_cldstop(tracer, info);
            task_ref_cnt_mod(tracer, -1);
        }
    }
}

void receive_signals(void) {  
    lock(&current->group->lock, 0);
    bool was_stopped = current->group->stopped;
    unlock(&current->group->lock);

    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    // For the shared queue, below: the saved mask coming back and each
    // handler's mask change what this thread can take there.
    sigset_t_ entry_wake_blocked = task_wake_blocked(current);

    // Deliver pending unblocked signals one at a time, in the order Linux's
    // get_signal takes them (signal_next_deliverable_locked: what an
    // instruction raised, then the thread's own queue, then the process's),
    // each chosen against the mask as it is by then: Linux's
    // exit_to_user_mode_loop calls get_signal once per signal. Setting up a
    // handler changes the mask (signal_handler_mask_set) -- its sa_mask, and
    // its own signal unless SA_NODEFER -- and a signal that mask blocks waits
    // for the handler's sigreturn, then runs after it. One it does not block
    // gets a frame stacked on top. So when several become deliverable at once
    // (a sigprocmask that unblocks a whole set), the handlers of those the
    // earlier handlers do not block RUN in the reverse of the order they were
    // taken (LIFO), each frame saving the mask the one below it left.
    // The mask used to be read once, before this loop, and everything it let
    // through was stacked: a SIGUSR2 the SIGUSR1 handler's sa_mask blocks ran
    // first, on top of it, where Linux runs it after -- order 2,1 against 1,2.
    //
    // A saved mask means that the last system call was a call like sigsuspend
    // that changes the mask during the call. Its temporary mask stays in force
    // here, as on Linux: it decides until a handler is set up, the handler
    // runs with it plus its own mask, and the frame keeps the saved mask for
    // the handler's sigreturn (sigmask_to_save). If nothing here runs a
    // handler, the saved mask comes back once nothing more gets through, and
    // what it lets through is delivered in turn (restore_saved_sigmask). This
    // used to put the saved mask back first and deliver whatever EITHER mask
    // let through, all stacked: a handler after sigsuspend ran with the old
    // mask rather than the one sigsuspend waited with, and a signal the
    // temporary mask blocked ran on top of the one that ended the wait.
    for (;;) {
        // A PTRACE_EVENT_STOP owed to a tracer comes before any signal, and is
        // asked about again before EACH one, as Linux's get_signal loop asks
        // for JOBCTL_TRAP_MASK: a SIGCONT's notice can arrive while this loop
        // is already running, and the SIGCONT it announces is queued after
        // it. Taken with no lock held, as a signal-delivery-stop is.
        if (current->ptrace.traced && task_trap_stop_pending(current) &&
                !current->group->stopped) {
            unlock(&sighand->lock);
            ptrace_trap_stop_if_pending();
            lock(&sighand->lock, 0);
        }
        // The shared (process-directed) queue too, once the thread's own has
        // nothing -- e.g. a SIGCHLD sent via send_signal_to_process to a
        // sibling thread of this process, see kernel/exit.c.
        bool best_is_group;
        struct sigqueue *best = signal_next_deliverable_locked(sighand,
                ~current->blocked, true, NULL, &best_is_group);
        if (best == NULL) {
            // No handler took the saved mask into its frame: put it back, and
            // look again with it.
            if (current->has_saved_mask) {
                current->has_saved_mask = false;
                current->blocked = current->saved_mask;
                continue;
            }
            break;
        }

        int sig = best->info.sig;
        struct siginfo_ info = best->info;
        signal_timer_taken(current, best);
        list_remove(&best->queue);
        if (best_is_group) {
            if (!signal_list_still_has_locked(&sighand->queue, sig))
                sigset_del(&sighand->pending, sig);
        } else if (!signal_still_pending_locked(current, sig)) {
            sigset_del(&current->pending, sig);
        }
        free(best);

        if (current->ptrace.traced && sig != SIGKILL_ &&
                sig != current->ptrace.deliver_sig) {
            // This notifies the parent, goes to sleep, and waits for the
            // parent to tell it to continue.
            // Any signals received while waiting are left on the queue, except
            // for SIGKILL_, which causes an immediate exit.
            signal_delivery_stop(sig, &info);
        } else {
            // A signal the tracer asked us to deliver (PTRACE_CONT with a
            // signal) is consumed and actually delivered exactly once, rather
            // than re-trapped through signal_delivery_stop (which would make the
            // tracer re-inject it forever).
            if (sig == current->ptrace.deliver_sig)
                current->ptrace.deliver_sig = 0;
            receive_signal(sighand, &info);
        }
    }

    // Linux's get_signal ends with recalc_sigpending: this thread goes on
    // looking at the shared queue only if something there is still its to
    // take. Anything still queued that it was told to take and its mask now
    // blocks -- the saved mask back, a handler's -- goes to a sibling.
    group_pending_mask_changed_locked(entry_wake_blocked);
    unlock(&sighand->lock);
    signal_group_handoff();

    // this got moved out of the switch case in receive_signal to fix locking problems
    if (!was_stopped) {
        lock(&current->group->lock, 0);
        bool now_stopped = current->group->stopped;
        // group_exit_code is (stop_sig << 8 | 0x7f) while stopped; recover the
        // bare stop signal for the SIGCHLD si_status.
        int stop_sig = (current->group->group_exit_code >> 8) & 0xff;
        unlock(&current->group->lock);
        if (now_stopped) {
            // The stop SIGCHLD must carry CLD_STOPPED + the stop signal and
            // the child's pid/uid, not SIGINFO_NIL (which a SA_SIGINFO
            // handler / sigwaitinfo would read as SI_KERNEL with no child).
            struct siginfo_ info = {
                .code = CLD_STOPPED_,
                .child.status = stop_sig,
            };
            complex_lockt(&pids_lock, 0);
            // To the leader's parent, naming the leader, whichever thread took
            // the stop signal -- Linux's do_notify_parent_cldstop, which reports
            // a group-stop for the group. This told current->parent, naming
            // current, and a thread's parent is the thread that created it: a
            // stop taken by a thread other than the leader (tgkill'd to it, or
            // a process whose leader had already left) was announced to the
            // stopped process itself, and its parent was told nothing.
            struct task *leader = current->group->leader;
            info.child.pid = leader->pid;
            info.child.uid = leader->uid;
            struct task *parent = leader->parent;
            // A tracee's group-stop is reported to its tracer (ptrace_group_
            // stop), and Linux's ptrace_stop tells the parent too only when the
            // tracer is someone else. A parent tracing its child was told
            // twice.
            if (parent != NULL) {
                struct task *tracer = cldstop_tracer_locked(current);
                if (tracer != NULL && tracer->group == parent->group)
                    parent = NULL;
            }
            if (parent != NULL) {
                task_ref_cnt_mod(parent, 1);
                notify(&parent->group->child_exit);
            }
            unlock(&pids_lock);
            // SA_NOCLDSTOP: the parent asked NOT to be told when a child
            // merely stops or continues. Only the stop notification is
            // suppressed -- the child's eventual exit still raises SIGCHLD --
            // and wait(WUNTRACED) still reports the stop, because the flag is
            // about the signal, not about waitability.
            if (parent != NULL) {
                notify_parent_cldstop(parent, info);
                task_ref_cnt_mod(parent, -1);
            }
        }
    }
}

#include "kernel/signal/sigreturn.inc"

#include "kernel/signal/calls.inc"
// ---- checkpoint (kernel/anonfd_ckpt.h) ------------------------------------

bool signalfd_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &signalfd_ops;
}

uint64_t signalfd_ckpt_mask(struct fd *fd) {
    struct signalfd_state *state = fd->data;
    return state != NULL ? (uint64_t) state->mask : 0;
}

struct fd *signalfd_ckpt_new(uint64_t mask) {
    struct fd *fd = adhoc_fd_create(&signalfd_ops);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    struct signalfd_state *state = malloc(sizeof(*state));
    if (state == NULL) {
        fd_close(fd);
        return ERR_PTR(_ENOMEM);
    }
    *state = (struct signalfd_state) {.mask = (sigset_t_) mask};
    fd->data = state;
    return fd;
}
