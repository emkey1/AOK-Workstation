// Part of jit/jit.c, which #includes it here: host faults during guest
// execution: the crash-recovery state, the SIGBUS and Mach paths, and jetsam.
// Not compiled on its own: kept in jit.c's translation unit, which the run
// loops share: their helpers inline into the hottest path there is.

// Defined in app/hook.c; installs EXC_BAD_ACCESS handler on the calling thread.
// No-op on non-arm64.  Forward-declared here to avoid a circular header dep.
extern void jit_install_thread_exception_handler(void);
// True when the Mach EXC_BAD_ACCESS handler is live for this process (device
// app). When it is, guest-memory bad accesses are translated in the Mach
// handler and we must NOT also install a POSIX SIGBUS handler (Mach preempts
// POSIX delivery anyway). False on the standalone CLI, where the POSIX handler
// is the only path. Defined in app/hook.c / platform/standalone.c.
extern bool jit_host_fault_mach_active(void);

// Thread-local jetsam_lock pointer for JIT crash recovery.
// Set to &jit->jetsam_lock while this thread is in cpu_step_to_interrupt (i.e.
// while the read lock is held).  Cleared before returning.  Accessed by
// jit_crash_fn() which runs on the same thread after a Mach exception redirect.
__thread wrlock_t *jit_crash_lock = NULL;
__thread lock_t *jit_crash_mutex_lock = NULL;
__thread sigjmp_buf jit_crash_unwind_buf;
__thread bool jit_crash_unwind_active = false;
__thread struct jit_frame *jit_crash_frame = NULL;
__thread struct cpu_state *jit_crash_cpu = NULL;
__thread int jit_crash_interrupt = INT_GPF;
// 64-bit: carries the guest fault address (amd64_rip / arm64_pc / eip, or a
// reverse-mapped SIGBUS address). Must be guest_addr_t, not addr_t (32-bit),
// or 64-bit amd64/arm64 addresses are truncated to their low 32 bits.
__thread guest_addr_t jit_crash_addr = 0;
// Set (instead of a translatable guest address) when the host fault couldn't
// be reverse-mapped to any guest page during guest execution -- the
// stale-TLB-vs-concurrent-munmap signature. Consumed by the arm64 frontend's
// sigsetjmp return to retry with a flushed TLB instead of delivering a guest
// SIGSEGV; see jit_unmapped_guest_fault.
__thread bool jit_crash_unmapped = false;
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

static inline void jit_crash_track_mutex_lock(lock_t *mutex) {
    jit_crash_mutex_lock = mutex;
    lock(mutex, 0);
}

static inline void jit_crash_track_mutex_unlock(lock_t *mutex) {
    unlock(mutex);
    if (jit_crash_mutex_lock == mutex)
        jit_crash_mutex_lock = NULL;
}

static void jit_block_disconnect(struct jit *jit, struct jit_block *block);
static void jit_block_retire(struct jit *jit, struct jit_block *block);
static void jit_block_free(struct jit *jit, struct jit_block *block);
static void jit_insert(struct jit *jit, struct jit_block *block);
static void jit_free_jetsam(struct jit *jit);
static void jit_resize_hash(struct jit *jit, size_t new_size);
static void jit_shared_forget_page(struct jit *jit, page_t page);
static void jit_shared_free(struct jit *jit);

// Called by hook.c's Mach exception handler when a JIT thread faults while
// executing translated code. The handler redirects the faulting thread's PC
// here, so this runs on the faulting thread and can safely access thread-local
// state.
//
// Releasing the jetsam_lock read lock prevents write-lock waiters
// (cpu_run_to_interrupt doing jetsam cleanup) from blocking forever, which
// would hang any guest program that spawns many OS threads (e.g. Go programs).
__attribute__((__noreturn__))
void jit_crash_fn(void) {
    // If this thread faults while holding the guest-atomic mutex, release it so
    // other guest threads are not permanently blocked behind a failed JIT entry.
    extern lock_t atomic_l_lock;
    if (pthread_equal(atomic_l_lock.owner, pthread_self())) {
        atomic_l_lock.owner = zero_init(pthread_t);
        modify_locks_held_count(current, -1);
        pthread_mutex_unlock(&atomic_l_lock.m);
    }

    if (jit_crash_mutex_lock != NULL && pthread_equal(jit_crash_mutex_lock->owner, pthread_self())) {
        printk("JIT: crash recovery (pid %d) - releasing jit mutex after bad-access fault\n",
               current ? current->pid : -1);
        unlock(jit_crash_mutex_lock);
        jit_crash_mutex_lock = NULL;
    }

    if (jit_crash_lock != NULL) {
        printk("JIT: crash recovery (pid %d) - releasing jetsam_lock after bad-access fault\n",
               current ? current->pid : -1);
        wrlock_read_drop(jit_crash_lock);
        jit_crash_lock = NULL;
        if (jit_crash_unwind_active)
            siglongjmp(jit_crash_unwind_buf, 1);
    } else if (jit_crash_unwind_active) {
        // amd64's interpreter, which holds no lock (jit_interpret_amd64).
        siglongjmp(jit_crash_unwind_buf, 1);
    } else {
        // EXC_BAD_ACCESS outside JIT execution context — real bug, let it crash.
        abort();
    }
    pthread_exit(NULL);
}

// Shared translation of a host bad-access address (caught by the POSIX SIGBUS
// handler on the CLI, or the Mach EXC_BAD_ACCESS handler on device) into a
// pending guest SIGBUS. Returns true only when host_addr backs a live guest
// page in the current address space — i.e. a genuine guest-memory fault such as
// a store to a now-past-EOF page of a file-backed mmap whose backing file was
// truncated under the mapping. On success it arms the JIT crash-unwind to
// return INT_BUS carrying the guest fault address; the kernel then delivers a
// guest SIGBUS (BUS_ADRERR), matching Linux. Returns false for faults that
// don't map to guest memory (real JIT/host bugs), which are left to crash so
// they are not silently hidden.
bool jit_translate_host_fault(void *host_addr) {
    if (!jit_crash_unwind_active || current == NULL)
        return false;
    guest_addr_t guest;
    if (!mem_host_addr_to_guest(current->mem, host_addr, &guest))
        return false;
    jit_crash_interrupt = INT_BUS;
    jit_crash_addr = guest;
    return true;
}

// A guest-execution fault whose host address doesn't reverse-map to any
// guest page. This is what a store through a stale TLB entry looks like
// when a sibling thread's munmap yanked the page (and freed the host
// backing) between the TLB fill and the store: perfectly legitimate guest
// behavior in a threaded process (glibc arena trimming under systemd does
// exactly this), and on real Linux the racing thread simply takes a
// SIGSEGV. Unwind with INT_GPF so the GUEST thread gets the SIGSEGV
// instead of the whole emulator aborting -- observed on device as an
// abort from handle_miss_store64_fast under an aarch64 systemd boot.
// segfault_addr is 0 because the guest address is genuinely unknowable
// here (the mapping is already gone); si_addr of 0 on a wild racing
// access matches what the guest would plausibly see anyway.
//
// Only reachable while jit_crash_unwind_active (i.e. inside guest
// execution's sigsetjmp region with the jetsam read lock held) -- callers
// must still abort for faults outside that context so genuine emulator
// bugs in syscall/teardown paths keep crashing loudly instead of being
// silently converted into guest signals.
__attribute__((__noreturn__))
static void jit_unmapped_guest_fault(void *host_addr) {
    printk("JIT: guest-execution bad access at host %p with no guest mapping "
           "(pid %d) - unwinding\n",
           host_addr, current ? current->pid : -1);
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = 0;
    jit_crash_unmapped = true;
    jit_crash_fn(); // noreturn: releases locks and unwinds
}

// A host address as something that can be looked up in a binary: the image it
// belongs to and the offset into it, which is what `atos -o <image> -l 0` and
// `nm`/`objdump` want. Raw runtime addresses are useless in a log, because ASLR
// means they name nothing once the process is gone -- reconstructing the slide
// afterwards needs a matching build and nine known frames to triangulate from,
// which is exactly the archaeology this exists to prevent.
static void jit_describe_host_addr(char *buf, size_t len, const void *addr) {
#if __APPLE__
    Dl_info info;
    if (addr != NULL && dladdr(addr, &info) != 0 && info.dli_fname != NULL &&
            info.dli_fbase != NULL) {
        const char *slash = strrchr(info.dli_fname, '/');
        snprintf(buf, len, "%s+0x%llx", slash != NULL ? slash + 1 : info.dli_fname,
                 (unsigned long long) ((uintptr_t) addr - (uintptr_t) info.dli_fbase));
        return;
    }
#else
    (void) addr;
#endif
    snprintf(buf, len, "no image");
}

// What the access was DOING, which is the difference between a wild pointer and
// a legal pointer used illegally. A write to read-only memory (a string literal,
// a const table) reports protection failure; an unmapped address reports invalid
// address; a page that could not be read in reports a memory error. These say
// completely different things about the bug, and the old log said none of them.
static const char *jit_fault_kind(long kind) {
#if __APPLE__
    switch (kind) {
        case KERN_INVALID_ADDRESS:    return "unmapped";
        case KERN_PROTECTION_FAILURE: return "protection failure (write to read-only?)";
        case KERN_MEMORY_ERROR:       return "memory error (page-in failed)";
        default: break;
    }
#endif
    (void) kind;
    return "unknown";
}

// The one line a real bad access gets to leave behind, from either platform's
// handler. Both call it with the same three facts so the CLI and the app are
// diagnosable the same way -- until now the CLI printed nothing at all here,
// and re-faulted into a bare crash.
static void jit_report_untranslatable(void *host_addr, const char *what,
                                      void *fault_pc) {
    // The raw facts FIRST, in one printk, before anything that can block.
    // jit_describe_host_addr calls dladdr, which takes dyld's lock -- on a
    // thread that has just faulted while holding who knows what. That is a
    // small risk worth taking for a symbolisable address, but not at the price
    // of losing the report altogether, so the line that matters is already out
    // if the lookup below ever wedges.
    printk("JIT: untranslatable bad access at host %p from pc %p: %s "
           "(pid %d, comm %s) - crashing\n",
           host_addr, fault_pc, what,
           current ? current->pid : -1,
           current ? current->comm : "none");
    char where[256], who[256];
    jit_describe_host_addr(where, sizeof(where), host_addr);
    jit_describe_host_addr(who, sizeof(who), fault_pc);
    printk("JIT:   host %p is %s, pc %p is %s\n",
           host_addr, where, fault_pc, who);
}

// Faulting-thread entry point for the device (Mach) path. The Mach exception
// handler (app/hook.c) runs on a dedicated server pthread where `current` is
// NULL, so it cannot reverse-map the fault itself. Instead it redirects the
// FAULTING thread's PC here, so this runs with the guest thread's `current`
// intact. If the address backs a guest page, unwind with a guest SIGBUS; if it
// doesn't but the fault happened during guest execution, unwind with a guest
// SIGSEGV (see jit_unmapped_guest_fault); otherwise it is a real bad access
// (wild pointer in a helper, corrupted state) and we crash. A re-entrancy guard
// covers only the page-table walk: if the walk itself faults it re-enters here,
// and we abort rather than loop.
//
// host_addr is WHERE the access touched, kind is WHAT it was doing, and
// fault_pc is WHICH INSTRUCTION did it: the Mach exception's code[1], code[0]
// and the faulting thread's PC.
//
// The PC has to be handed over rather than read here, because reporting
// destroys it -- the handler redirects the faulting thread's PC to this
// function, so by the time this runs the register that named the culprit holds
// this function's address instead. Only the fault address used to survive, and
// one line saying "untranslatable bad access at host 0x109519661" cannot name a
// bug: that address turned out to be a string literal in __cstring, which
// narrows it to "a write to read-only memory or a wild read" and says nothing
// at all about who did it.
__attribute__((__noreturn__))
void jit_crash_bus_fn(void *host_addr, long kind, void *fault_pc) {
    // The kernel's own guarded access to guest memory, a syscall copying a
    // file page past EOF (emu/host_fault.h): it resumes at its guard and the
    // syscall fails. First, because it is not the guest that faulted.
    host_fault_guard_recover(host_addr);
    static __thread bool bus_dispatch_active = false;
    if (bus_dispatch_active)
        abort(); // the reverse-map walk faulted -> genuine memory corruption
    bus_dispatch_active = true;
    bool translated = jit_translate_host_fault(host_addr);
    bus_dispatch_active = false;
    if (translated)
        jit_crash_fn(); // noreturn: releases locks and unwinds with INT_BUS
    if (jit_crash_unwind_active && current != NULL)
        jit_unmapped_guest_fault(host_addr); // noreturn: guest SIGSEGV
    jit_report_untranslatable(host_addr, jit_fault_kind(kind), fault_pc);
    abort();
}

// POSIX SIGBUS handler (standalone CLI only — the device app catches these via
// Mach before POSIX delivery). Runs on a per-thread altstack (SA_ONSTACK).
static void *jit_uctx_pc(void *uctx) {
    if (uctx == NULL)
        return NULL;
#if __APPLE__
    ucontext_t *uc = uctx;
    if (uc->uc_mcontext == NULL)
        return NULL;
#if defined(__aarch64__)
    return (void *) (uintptr_t) uc->uc_mcontext->__ss.__pc;
#elif defined(__x86_64__)
    return (void *) (uintptr_t) uc->uc_mcontext->__ss.__rip;
#endif
#elif defined(__linux__) && defined(__aarch64__)
    return (void *) (uintptr_t) ((ucontext_t *) uctx)->uc_mcontext.pc;
#elif defined(__linux__) && defined(__x86_64__)
    return (void *) (uintptr_t) ((ucontext_t *) uctx)->uc_mcontext.gregs[REG_RIP];
#endif
    return NULL;
}

// A host fault inside one of the amd64 register-cache memory gadgets (math.S,
// between amd64_specmem_start and amd64_specmem_end): there the cache in
// x20-x27 is authoritative for rax..rdi and CPU_amd64_regs may be behind it,
// and the crash unwind restores x20-x27 from its jmpbuf -- so before it, put
// the faulting thread's values where the unwind's cpu copy will find them.
// x1 is the gadgets' _cpu. x is the faulting thread's x0..x28. Called from the
// POSIX handler below and from the Mach handler (app/hook.c) -- the latter on
// the exception-server thread while the faulting thread is suspended.
void jit_amd64_fault_spill(uint64_t pc, const uint64_t *x) {
#if defined(__aarch64__)
    extern char amd64_specmem_start[], amd64_specmem_end[];
    if (pc < (uint64_t) (uintptr_t) amd64_specmem_start || pc >= (uint64_t) (uintptr_t) amd64_specmem_end)
        return;
    struct cpu_state *cpu = (struct cpu_state *) (uintptr_t) x[1];
    if (cpu == NULL)
        return;
    cpu->amd64_regs[0] = x[20];
    cpu->amd64_regs[1] = x[22];
    cpu->amd64_regs[2] = x[23];
    cpu->amd64_regs[3] = x[21];
    cpu->amd64_regs[4] = x[27];
    cpu->amd64_regs[5] = x[26];
    cpu->amd64_regs[6] = x[24];
    cpu->amd64_regs[7] = x[25];
#else
    (void) pc; (void) x;
#endif
}

static void jit_host_sigbus_handler(int sig, siginfo_t *info, void *uctx) {
#if defined(__aarch64__) && defined(__APPLE__)
    if (uctx != NULL && ((ucontext_t *) uctx)->uc_mcontext != NULL)
        jit_amd64_fault_spill(((ucontext_t *) uctx)->uc_mcontext->__ss.__pc,
                              ((ucontext_t *) uctx)->uc_mcontext->__ss.__x);
#elif defined(__aarch64__) && defined(__linux__)
    if (uctx != NULL)
        jit_amd64_fault_spill(((ucontext_t *) uctx)->uc_mcontext.pc,
                              (const uint64_t *) ((ucontext_t *) uctx)->uc_mcontext.regs);
#endif
    // A guarded kernel access (emu/host_fault.h), as in jit_crash_bus_fn: out
    // of the handler to the guard, which, like the unwind below, was armed
    // with savemask 0 -- SA_NODEFER is what leaves SIGBUS unblocked after it.
    if (info != NULL)
        host_fault_guard_recover(info->si_addr);
    if (info != NULL && jit_translate_host_fault(info->si_addr)) {
        // Unwind out of the faulting gadget back to cpu_step_to_interrupt's
        // sigsetjmp, which returns INT_BUS. jit_crash_fn releases the jetsam
        // read lock (and any guest-atomic lock an LSE helper held) before
        // siglongjmp'ing. SA_NODEFER keeps SIGBUS unblocked across the longjmp:
        // that sigsetjmp was armed with savesigs=0, so the signal mask is not
        // restored, and without NODEFER a subsequent truncation fault would be
        // silently blocked forever.
        jit_crash_fn(); // noreturn
    }
    if (jit_crash_unwind_active && current != NULL) {
        // Guest-execution fault with no guest mapping: sibling munmap racing
        // a store through a stale TLB entry -- guest SIGSEGV, not an
        // emulator crash. See jit_unmapped_guest_fault.
        jit_unmapped_guest_fault(info != NULL ? info->si_addr : NULL); // noreturn
    }
    // Not a translatable guest fault: real bug. Say so FIRST -- this used to
    // return in silence, so the CLI's only account of a genuine host fault was
    // whatever the re-fault left in a crash report. Then restore the default
    // disposition and return, so the instruction re-faults into a normal
    // crash/core dump and debuggability is preserved.
    char what[64];
    snprintf(what, sizeof(what), "signal %d, si_code %d", sig,
             info != NULL ? info->si_code : 0);
    jit_report_untranslatable(info != NULL ? info->si_addr : NULL, what,
                              jit_uctx_pc(uctx));
    signal(sig, SIG_DFL);
}

// Process-wide SIGBUS and SIGSEGV disposition, installed once.
//
// SIGSEGV too, because an access to host memory that is not mapped at all
// raises SIGSEGV (KERN_INVALID_ADDRESS), not SIGBUS: that is the stale-TLB
// race, a guest access through an entry whose page a munmap or an exec has
// already released, which the handler's jit_unmapped_guest_fault branch heals
// by flushing and re-executing (55afb69d1). With only SIGBUS routed here that
// branch was unreachable on the CLI -- the device's Mach handler sees every
// EXC_BAD_ACCESS -- and any such fault killed the whole emulator instead.
// (The one that showed it -- concurrent_exec_tlb taking the CLI down about one
// run in ten, in fpu_ldm80 under fhelper_read80 -- was not this race at all:
// fpu_ldm80 read 16 bytes for a 10-byte operand, off the end of a host page,
// and no flush could heal it. Fixed in emu/fpu.c, 2026-10-19.) A fault
// outside guest execution is still reported, the default restored, and
// re-raised, so a real emulator bug crashes as loudly as before.
static void jit_install_host_fault_sigaction(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = jit_host_sigbus_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
}

// Per-thread setup for the CLI POSIX host-fault handler: a dedicated altstack
// (the guest thread's host stack may be in any state when a JIT store faults)
// plus the one-time process-wide sigaction. Called once per JIT pthread. The
// altstack is a thread-local array so it is reclaimed automatically at thread
// exit (no per-thread malloc leak across churny fork/exec/thread workloads).
// Aligned as a stack is: AddressSanitizer stops on one that is not, and where a
// char array lands depends on what other thread-local variables there are.
#define JIT_ALT_STACK_SIZE (128 * 1024)
static void jit_alt_stack_leaving(void *stack) {
    (void) stack;
    sigaltstack(&(stack_t) {.ss_flags = SS_DISABLE, .ss_size = JIT_ALT_STACK_SIZE}, NULL);
}

static void jit_install_host_fault_signal_handler(void) {
    static struct thread_buffer alt_stack =
        THREAD_BUFFER(JIT_ALT_STACK_SIZE, jit_alt_stack_leaving);
    stack_t ss = {0};
    ss.ss_sp = thread_buffer_get(&alt_stack);
    ss.ss_size = JIT_ALT_STACK_SIZE;
    // With no memory for one, a fault is handled on the thread's own stack.
    if (ss.ss_sp != NULL)
        sigaltstack(&ss, NULL);

    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, jit_install_host_fault_sigaction);
}

// Both handlers for the calling thread, once: every engine's entry calls this,
// and so does a guarded kernel access (emu/host_fault.h), which can run on a
// thread that has never entered the JIT. The Mach port is per thread (the
// device); when it is not active (the standalone CLI), a host SIGBUS on a
// truncated file-backed guest mmap would otherwise kill the process, so the
// POSIX handler translates it into a guest SIGBUS instead.
void jit_host_fault_thread_init(void) {
    static __thread bool installed = false;
    if (installed)
        return;
    jit_install_thread_exception_handler();
    if (!jit_host_fault_mach_active())
        jit_install_host_fault_signal_handler();
    installed = true;
}

// Fault injection (/proc/ish/jit_fault): a dispatch through a null pointer,
// on demand, so the host fault handlers' answer to one can be tested. Armed
// per thread, because the write that arms it runs on the guest thread that
// then takes the fault, and consumed before the fault, so the retry the
// handlers make does not fault again.
static __thread bool jit_null_dispatch_armed;
static atomic_ulong jit_null_dispatch_fired;

bool jit_null_dispatch_arm(void) {
#if defined(__APPLE__) && TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    // On an iOS device a branch to 0 never reaches the Mach handler: the
    // kernel kills the app at once, as code signing's "Invalid Page"
    // (KERN_PROTECTION_FAILURE at 0, SIGKILL; seen on the M4 iPad, iOS 27,
    // 2026-12-17). Arming it there would only end the app.
    return false;
#else
    jit_null_dispatch_armed = true;
    return true;
#endif
}

unsigned long jit_null_dispatch_count(void) {
    return atomic_load(&jit_null_dispatch_fired);
}

__attribute__((noinline))
static void jit_null_dispatch_now(void) {
    jit_null_dispatch_armed = false;
    atomic_fetch_add(&jit_null_dispatch_fired, 1);
    // volatile, or the compiler may see the call through NULL and emit a trap
    // in its place: the point is a branch to 0, PC=0, as a null gadget gives.
    void (*volatile target)(void) = NULL;
    target();
}

// Acquire jetsam write lock with a short timeout. Uses non-blocking
// wrlock_write_try in a retry loop so that a permanently stuck
// read-lock holder (e.g. a goroutine that crashed in jit_enter while LLDB
// intercepted the exception before jit_crash_fn could release the lock)
// doesn't deadlock all write-lock waiters. Callers must unlock with
// wrlock_write_drop on success.
//
// The timeout is not free, and until this counter existed nobody could tell it
// had been paid: jit_cleanup_jetsam_if_needed, the caller that runs after every
// return from the JIT, treats failure as "try again later" and says nothing. A
// thread that ran the whole 5s out therefore looked, from every log and every
// test, exactly like a thread that was slow -- which is how the write_wanted
// clobber described in struct jit hid behind a "flaky" regression test for as
// long as it did. Say it out loud once and count the rest, the way
// host_sleep_interruptible reports a lost wake poke.
_Atomic long jit_jetsam_write_timeouts;

static bool jetsam_write_lock_timed(struct jit *jit) {
    // Every caller has raised write_wanted, so the threads in translated code
    // are out of it after the block they are in, microseconds from now. Until
    // 2026-12 this looked once every 5 ms, and for all of that time each of
    // them was back in for one block and out again: with one other thread busy
    // rewriting code, as QEMU's are, a process got a fraction of its work done
    // (tests/manual/jit_rewrite_threads.c).
    for (int i = 0; i < 64; i++) {
        if (wrlock_write_try(&jit->jetsam_lock))
            return true;
        sched_yield();
    }
    struct timespec delay = {0, 20000};
    for (long waited = 0; waited < 5000000000; waited += delay.tv_nsec) {
        if (wrlock_write_try(&jit->jetsam_lock))
            return true;
        nanosleep(&delay, NULL);
        if (waited > 100 * delay.tv_nsec && delay.tv_nsec < 5000000)
            delay.tv_nsec *= 2;
    }
    long n = atomic_fetch_add_explicit(&jit_jetsam_write_timeouts, 1,
                                       memory_order_relaxed) + 1;
    if (n == 1)
        printk("WARNING: JIT gave up after 5s waiting to evict blocks "
               "(pid=%d comm=%s); the guest thread lost that time. Further "
               "occurrences are counted, not logged.\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->comm : "?");
    return false;
}

// The read side of the same problem jetsam_write_lock_timed solves, and it
// took a hung sample to see it.
//
// Darwin's psynch rwlock can lose a wakeup when a signal lands on a thread
// parked in _pthread_rwlock_lock_wait -- and mem_write_lock_with_pokes exists
// to fire SIGUSR1 at exactly these threads, to evict readers so a barrier
// writer can proceed. The result is a reader asleep forever on a lock NOBODY
// HOLDS, still holding the mem read lock the poking writer is waiting to
// drain. Everything else then parks behind that writer and the emulator is
// wedged with nothing running.
//
// That is the pread_stack_thread_race hang, and a sample of a wedged run shows
// it exactly: one thread in mem_write_lock_with_pokes, one in
// _pthread_rwlock_lock_slow from the frontend, every other thread parked in
// mem_quiesce_park or a futex -- and no holder of the jetsam write lock
// anywhere. It was recorded in docs/TODO.md as a mem-read/jetsam lock-ordering
// cycle; it is not one, which is why neither fix proposed there would have
// helped.
//
// Polling makes a lost wakeup self-healing: the next attempt simply takes the
// free lock. Writers hold this for the length of jit_free_jetsam, so the spin
// almost always wins outright and the sleep is the rare path.
//
// Somebody who wants to free blocks goes first: a thread that went in ahead of
// it would run one block and come out again. For a moment only, since what the
// other is waiting for may take long.
static void jetsam_read_lock_polled(struct jit *jit) {
    for (int i = 0; i < 64 && atomic_load_explicit(&jit->write_wanted, memory_order_relaxed) != 0; i++)
        sched_yield();
    if (wrlock_read_try(&jit->jetsam_lock))
        return;
    static const struct timespec kDelay = {0, 200000}; // 200us
    for (;;) {
        for (int i = 0; i < 64; i++) {
            if (wrlock_read_try(&jit->jetsam_lock))
                return;
            sched_yield();
        }
        nanosleep(&kDelay, NULL);
    }
}

// How much retired code a process may keep while its threads are busy.
#define JIT_JETSAM_KEEP (1 << 20)

static void jit_cleanup_jetsam_if_needed(struct jit *jit) {
    if (jit == NULL)
        return;

    // Every guest thread comes by here once per system call, and there is
    // almost never anything to free. What this thread retired itself it sees;
    // what a sibling is retiring right now can wait for the next time.
    if (__atomic_load_n(&jit->jetsam, __ATOMIC_RELAXED) == NULL &&
            __atomic_load_n(&jit->texts_left, __ATOMIC_RELAXED) == NULL &&
            __atomic_load_n(&jit->hash_old, __ATOMIC_RELAXED) == NULL)
        return;

    // While others are in translated code this can wait: nothing finds a
    // retired block any more, and the last of them out comes by here too. Only
    // when a lot has gathered are they asked to come out for it. Asking each
    // time stopped every thread of a program that rewrites its code, for each
    // piece it rewrote.
    bool ask = __atomic_load_n(&jit->jetsam_bytes, __ATOMIC_RELAXED) >= JIT_JETSAM_KEEP;
    bool locked = false;
    if (ask) {
        // Raised and lowered rather than set and cleared: a sibling doing the
        // same thing must not lower it out from under us while we are still
        // waiting (see struct jit). If the wait times out the blocks stay for a
        // later pass, rather than every thread staying in yield mode.
        atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
        locked = jetsam_write_lock_timed(jit);
        atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    } else if (wrlock_readers(&jit->jetsam_lock) == 0) {
        locked = wrlock_write_try(&jit->jetsam_lock);
    }
    if (!locked)
        return;
    lock(&jit->lock, 0);
    // A sibling may have been here first.
    if (jit->jetsam != NULL || jit->texts_left != NULL || jit->hash_old != NULL) {
        jit_free_jetsam(jit);
        // Threads compare against cleanup_seq to detect stale last_block
        // pointers after a cleanup pass.
        atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
    }
    unlock(&jit->lock);
    wrlock_write_drop(&jit->jetsam_lock);
}

// x86-guest-only (i386 and amd64): a stale JIT block can race a concurrent
// COW/mmap update on another CPU and take a host #GP even though the target
// page is validly mapped. When that happens the page is actually accessible,
// so the fault was spurious rather than a real guest-visible GPF. Originally
// i386-only (hence the name); confirmed to reproduce on amd64 too under
// multicore concurrent workloads (fdfind's threaded directory walker hitting
// a host GPF mid-memchr scan) -- see cpu_step_to_interrupt's retry dance.
static bool jit_x86_gpf_addr_accessible(guest_addr_t addr, int type) {
    if (current == NULL || addr == 0)
        return false;

    bool accessible = false;
    if (trylockr(&current->mem->lock) != 0)
        return false;
    struct pt_entry *entry = mem_pt(current->mem, PAGE(addr));
    if (entry != NULL && entry->data != NULL && entry->data->data != NULL) {
        accessible = type != MEM_WRITE || P_WRITABLE(entry->flags);
    }
    read_unlock(&current->mem->lock);
    return accessible;
}

static bool jit_x86_gpf_looks_retryable(struct cpu_state *cpu) {
    if (current == NULL)
        return false;
    if (current->abi != GUEST_ABI_I386 && current->abi != GUEST_ABI_AMD64)
        return false;
    if (cpu->segfault_addr == 0)
        return false;

    bool read_ok = jit_x86_gpf_addr_accessible(cpu->segfault_addr, MEM_READ);
    bool write_ok = jit_x86_gpf_addr_accessible(cpu->segfault_addr, MEM_WRITE);
    if (cpu->segfault_was_write)
        return write_ok;
    return read_ok || write_ok;
}
