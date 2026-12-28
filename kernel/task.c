#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/user_ns.h"
#include "kernel/acct.h"
#include "kernel/pid_ns.h"
#include "kernel/time_ns.h"
#include "kernel/ipc_ns.h"
#include "kernel/calls.h"
#include "kernel/native.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "kernel/seccomp.h"
#include "kernel/landlock.h"
#include "kernel/checkpoint.h"
#include "kernel/hostinfo.h"
#include "kernel/jit_idle.h"
#include "emu/memory.h"
#include "emu/tlb.h"
#include "jit/jit.h"
#include "platform/platform.h"
#include "util/sync.h"
#include "util/timer.h"
#if defined(__APPLE__)
#include <libkern/OSAtomic.h>
#include <os/proc.h>
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach-o/dyld.h>
#endif
#include <dlfcn.h>
#include <sched.h>
#include <stdatomic.h>
#include <unistd.h>

#define GRACE_PERIOD 2 // How long we want to deallocate tasks that have exited

extern lock_t atomic_l_lock;
time_t boot_time;  // Store the boot time.

// Self-pointing from load, for the same reason as alive_pids_list below: a
// bare global starts NULL/NULL, list_for_each_entry has no NULL check, and
// cleanup_pending_deletions walks this one. init_pending_queues still
// list_inits it, which is a no-op on an already-empty list.
struct list tasks_pending_deletion_queue = LIST_INITIALIZER(tasks_pending_deletion_queue);
pthread_mutex_t tasks_pending_deletion_lock = PTHREAD_MUTEX_INITIALIZER;

int iOSMajorRelease;

bool doEnableMulticore; // Enable multicore if toggled, should default to false
bool isGlibC = false; // Try to guess if we're running a non-musl distro.
// Set from the "Enable Additional Locking" preference, but nothing in the
// kernel reads it any more: the reference counts it used to switch off are
// maintained unconditionally (see task_ref_cnt_mod and mem_ref_cnt_mod).
// Kept so the preference still round-trips; retire the setting to drop it.
bool doEnableExtraLocking;

__thread struct task *current;

static dword_t last_allocated_pid = 0;
static struct pid pids[MAX_PID + 1] = {};

// /proc/sys/kernel/pid_max. The table is sized at compile time (MAX_PID), so
// the allocator wraps at the smaller of the two (task_pid_wrap) -- lowering
// the knob is what it is usually used for (keeping a container's pids in a
// small range). Raising it is accepted up to Linux's PID_MAX_LIMIT on a 64-bit
// kernel and remembered, though no pid above the table is ever handed out:
// pid_max is a ceiling, and staying under it is within the contract. It was
// EINVAL above MAX_PID, and systemd ships /usr/lib/sysctl.d/50-pid-max.conf
// with kernel.pid_max = 4194304, so systemd-sysctl.service failed on every
// Arch boot and left the system "degraded".
static _Atomic dword_t pid_max_value = MAX_PID;

dword_t task_pid_max(void) {
    return atomic_load_explicit(&pid_max_value, memory_order_relaxed);
}

static dword_t task_pid_wrap(void) {
    dword_t max = task_pid_max();
    return max < MAX_PID ? max : MAX_PID;
}

int task_set_pid_max(dword_t value) {
    // Linux's own floor is 301 (PIDS_PER_CPU_MIN), its ceiling PID_MAX_LIMIT.
    if (value < 301 || value > PID_MAX_LIMIT)
        return _EINVAL;
    atomic_store_explicit(&pid_max_value, value, memory_order_relaxed);
    return 0;
}
lock_t pids_lock;
// Statically self-pointing, NOT left zeroed for become_first_process to
// list_init (kernel/init.c). A bare global starts as NULL/NULL, and
// list_for_each_entry has no NULL check -- so anything that walked this list
// before the guest booted followed `next` into 0 and faulted at
// 0xfffffffffffffff8 on the FIRST iteration. That is reachable: the app's
// background save calls checkpoint_save_external without requiring a booted
// guest, and the session-resume picker defers the boot until someone answers
// it. ckpt_check_scope does refuse with "there is no guest running", but it
// has to call task_snapshot_collect to learn that, and that call was the
// crash. An empty list must READ as empty before boot, not fault.
// init.c's list_init stays: re-initialising an empty list is a no-op, and it
// still matters if the kernel is ever brought up twice.
struct list alive_pids_list = LIST_INITIALIZER(alive_pids_list);

void init_pending_queues(void) {
// Initialize the pending deletion queues.  Tasks, memory and file descriptors (eventually)
    list_init(&tasks_pending_deletion_queue);
    
}

// Synthetic kernel threads.
//
// A Linux system always has at least one, and their ABSENCE is what several
// programs use to decide they are inside a container -- eudev's init script
// tests `ps ax | egrep '^\['` and refuses to start udevd when nothing matches,
// with the misleading message "eudev does not support containers". AOK is not
// a container: udevd runs perfectly once past that gate (30 devices
// enumerated, trigger and settle both fine). It simply had no kernel threads
// to show.
//
// It is also not a fiction. AOK genuinely runs kernel-side threads -- the
// timer, the netlink watcher, the JIT -- doing kernel work on the guest's
// behalf; they were merely never guest-visible. kthreadd alone is enough for
// the heuristic and is the honest minimum: on Linux it is the one kernel
// thread that always exists and is the parent of the rest. Inventing a
// plausible-looking crowd of others would be claiming more than is true.
//
// pid 2 to match Linux, where kthreadd is always pid 2. The allocator below
// skips it so no real task can ever collide.
struct kthread_entry { dword_t pid; const char *name; };
static const struct kthread_entry kthreads[] = {
    {2, "kthreadd"},
};

bool pid_is_kthread(dword_t pid, const char **name_out) {
    for (size_t i = 0; i < sizeof(kthreads)/sizeof(kthreads[0]); i++) {
        if (kthreads[i].pid == pid) {
            if (name_out != NULL)
                *name_out = kthreads[i].name;
            return true;
        }
    }
    return false;
}

dword_t pid_kthread_at(size_t index) {
    if (index >= sizeof(kthreads)/sizeof(kthreads[0]))
        return 0;
    return kthreads[index].pid;
}

static bool pid_empty(struct pid *pid) {
    return pid->task == NULL && list_empty(&pid->session) && list_empty(&pid->pgroup);
}

_Atomic uint64_t total_forks = 0;

struct pid *pid_get_global(dword_t id) {
    if (id >= sizeof(pids)/sizeof(pids[0]))
        return NULL;
    struct pid *pid = &pids[id];
    if (pid_empty(pid))
        return NULL;
    return pid;
}

struct task *pid_get_task_zombie_global(dword_t id) {
    struct pid *pid = pid_get_global(id);
    if (pid == NULL)
        return NULL;
    struct task *task = pid->task;
    return task;
}

struct task *pid_get_task_global(dword_t id) {
    struct task *task = pid_get_task_zombie_global(id);
    if (task != NULL && task->zombie)
        return NULL;
    return task;
}

struct task *pid_get_task_global_ref(dword_t id) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task_global(id);
    if (task != NULL)
        task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    return task;
}

// Same, but a zombie counts as existing. A task that has exited and not yet
// been reaped is still a process: it holds its pid, wait() can still find it,
// and pidfd_open(2) on Linux succeeds for one -- an immediately-readable
// pidfd is how a pidfd reports an exit at all.
struct task *pid_get_task_zombie_global_ref(dword_t id) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task_zombie_global(id);
    if (task != NULL)
        task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    return task;
}

#include "kernel/task/pid_ns.inc"

#include "kernel/task/clocks.inc"

#include "kernel/task/lifecycle.inc"

#include "kernel/task/canary.inc"

static pthread_attr_t task_thread_attr;
__attribute__((constructor)) static void create_attr(void) {
    pthread_attr_init(&task_thread_attr);
    pthread_attr_setdetachstate(&task_thread_attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&task_thread_attr, TASK_THREAD_STACK_SIZE);
#if defined(__APPLE__)
    // Run emulated guest threads one QoS band below the UI thread
    // (USER_INTERACTIVE). A multi-threaded guest workload spawns one OS thread
    // per emulated CPU (e.g. `go run`/`go build` with GOMAXPROCS = ncpu); left
    // at the default priority those threads are CPU-bound at the same band as
    // the main thread and starve the terminal/UI, making the app unresponsive
    // for the duration of the burst. USER_INITIATED still runs guest work
    // promptly on the performance cores but lets the UI preempt it.
    //
    // There is a second reason this exact band is load-bearing, and it is not
    // the reason the line was written: XNU derives a thread's disk I/O
    // THROTTLE TIER from its QoS as well as its CPU band. USER_INITIATED maps
    // to tier 0, which is unthrottled; UTILITY maps to tier 1 and BACKGROUND
    // to tier 2, and tiers 1 through 3 sleep I/O for 5, 15 and 25 ms per
    // throttle period (debug.lowpri_throttle_tier{1,2,3}_io_period_ssd_msecs).
    // Measured on macOS, same file and same reads, only the policy changed:
    // p90 119 us at IOPOL_IMPORTANT against 2888-2962 us at
    // IOPOL_STANDARD/UTILITY/THROTTLE. That is a 25x latency regression paid
    // by every guest read and write that reaches media on these threads, and
    // nothing in the test suite measures I/O latency, so it would ship. So do
    // not lower this band while "tidying", and do not move blocking guest I/O
    // onto a background or utility queue: the CPU-scheduling argument above
    // survives that move and the latency does not. Numbers and the XNU
    // mapping are in docs/simulated_swap_plan.md, section 2.7.
    pthread_attr_set_qos_class_np(&task_thread_attr, QOS_CLASS_USER_INITIATED, 0);
#endif
}

int task_start(struct task *task) {
    // Create the thread with SIGUSR1 blocked so it cannot run sigusr1_handler
    // before task_thread has instantiated its thread-local storage (see
    // signal_thread_locals_init). Otherwise a sibling's TLB-shootdown poke
    // (task_poke_shared_mem -> pthread_kill(.., SIGUSR1)) could be delivered
    // while the new thread is mid-malloc instantiating that storage, making the
    // handler re-enter malloc and abort on the malloc lock. The new thread
    // inherits this mask and unblocks them itself once it is safe.
    sigset_t wake_sigs, oldmask;
    sigemptyset(&wake_sigs);
    sigaddset(&wake_sigs, SIGUSR1);
    sigaddset(&wake_sigs, SIGUSR2); // same reasoning, see util/sync.c
    pthread_sigmask(SIG_BLOCK, &wake_sigs, &oldmask);
    // Test knob: ISH_TEST_FAIL_TASK_START_AFTER=N makes every create after
    // the Nth fail as if the host were at its thread limit, so the unwind
    // path below can be regression-tested without a 16k-thread storm.
    static _Atomic int test_fail_after = -2; // -2 unparsed, -1 disabled
    if (atomic_load_explicit(&test_fail_after, memory_order_relaxed) == -2) {
        const char *env = getenv("ISH_TEST_FAIL_TASK_START_AFTER");
        atomic_store_explicit(&test_fail_after, env != NULL ? atoi(env) : -1,
                              memory_order_relaxed);
    }
    if (atomic_load_explicit(&test_fail_after, memory_order_relaxed) >= 0) {
        static _Atomic int started = 0;
        if (atomic_fetch_add_explicit(&started, 1, memory_order_relaxed) >=
                atomic_load_explicit(&test_fail_after, memory_order_relaxed)) {
            pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
            return _EAGAIN;
        }
    }
    // pthread_create returns a POSITIVE errno on failure (EAGAIN at the host
    // thread limit). The old `< 0` check could never fire, so a failed create
    // was silently ignored: the fully-linked task had no host thread behind
    // it — a ghost that leaked its pid forever and wedged its thread group's
    // exit. Found via the bmt 10k-thread storm benchmark.
    // Held meanwhile: a thread can have run, exited and been let go of by the
    // time this one gets to write its handle.
    task_ref_cnt_mod(task, 1);
    int err = pthread_create(&task->thread, &task_thread_attr, task_thread, task);
    pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
    // Only now does task->thread refer to this task's own host thread rather
    // than the parent's (copied in task_create_); let the per-CPU accounting
    // walker sample it. See host_thread_started in task.h. The thread has said
    // so itself if it got here first.
    if (err == 0)
        task->host_thread_started = true;
    task_ref_cnt_mod(task, -1);
    return err != 0 ? _EAGAIN : 0; // matches Linux clone() at the thread/rlimit ceiling
}

int_t sys_sched_yield(void) {
    STRACE("sched_yield()");
    sched_yield();
    return 0;
}

void update_thread_name(void) {
    char name[16]; // Maximum length for thread names in many systems, including Linux
    int result;

#ifdef __APPLE__
    // Never rename the main thread. The iOS app creates the visible
    // terminal's session by running do_execve (which lands here) with
    // `current` set ON the main thread, which stamped UIKit's main thread
    // with a guest name like "login-459" — making every crash report look
    // like a guest-thread crash. (CLI main-thread task loses its cosmetic
    // name too; top shows the process name regardless.)
    if (pthread_main_np())
        return;
#endif

    // Ensure that the name buffer is always null-terminated
    memset(name, 0, sizeof(name));

    // Create the thread name with PID
    //result = snprintf(name, sizeof(name) - 1, "%s-%d", current->comm, current->pid);
    result = snprintf(name, sizeof(name) - 1, "%.7s-%d", current->comm, current->pid);

    // Check if the output was truncated
    if (result >= (int)sizeof(name)) {
        // Handle truncation (e.g., by logging, adjusting the name format, etc.)
        // For this example, we just log a warning
        printk("WARNING: Thread name truncated in update_thread_name(%s).\n", name);
    }

#if __APPLE__
    pthread_setname_np(name);
#else
    pthread_setname_np(pthread_self(), name);
#endif
}

inline void modify_locks_held_count(struct task *task, int value) { // value should only be -1 or 1.
    if ((task == NULL) && (current != NULL)) {
        task = current;
    } else if (task == NULL) {
        return;
    }

    if (value != 1 && value != -1) {
        printk("ERROR: invalid locks_held delta %d for %s:%d\n",
               value, task->comm, task->pid);
        return;
    }

    // Only the task's own thread ever modifies its own locks_held count — every
    // caller passes current (lock()/unlock() in util/ro_locks.h, jit_crash_fn).
    // So this is single-writer and needs no CAS retry loop; one relaxed RMW is
    // correct. Concurrent readers (exit_wait_needed / task-teardown gating) use
    // relaxed atomic loads and only care whether the count is nonzero. This runs
    // on every lock()/unlock() — several times per guest syscall — so collapsing
    // the old load+CAS-loop to a single atomic add (an LSE `ldadd` on Apple
    // Silicon) measurably trims per-syscall lock overhead.
    int new_count = __atomic_add_fetch(&task->locks_held.count, value, __ATOMIC_RELAXED);

    if (new_count < 0) {
        // Unbalanced unlock (a bug): clamp back to zero rather than underflow.
        __atomic_store_n(&task->locks_held.count, 0, __ATOMIC_RELAXED);
        if (task->pid > 9)
            printk("ERROR: Attempt to decrement locks_held count below zero, ignoring\n");
    }
}

bool current_is_valid(void) {
    if(current != NULL)
        return true;
    
    return false;
}

// Raw return addresses from another task's host thread.
//
// The freeze blame can name the syscall a stuck task is in by reading x8 -- but
// only if it IS in a syscall. A task spinning in guest code, or blocked on a
// lock inside the kernel, leaves x8 holding whatever its LAST syscall was, and
// the blame then points at an innocent path: chronyd on an M4 iPad read
// "blocked in arm64 syscall 72" while every pselect6 shape reproducible on the
// CLI parked correctly. These frames settle that kind of disagreement.
//
// Here rather than in kernel/checkpoint.c because this file can already see the
// Mach headers: including them there makes PAGE_SIZE a runtime variable, which
// silently turns a later `static const char zero[PAGE_SIZE]` into a VLA.
//
// Collected while the thread is suspended, which is only memory reads, and every
// read is bounded to that thread's own stack so a garbage frame pointer ends the
// walk instead of faulting the app. The caller symbolizes AFTER this returns and
// the thread is running again: a suspended thread may hold the malloc or dyld
// lock that dladdr needs, and waiting on it here would hang the caller.
// The frame walk itself, for any host thread that is known to be alive. The
// caller answers that; see task_host_backtrace for a task's.
unsigned host_thread_backtrace(pthread_t thread, uintptr_t *frames, unsigned max) {
#if defined(__APPLE__) && (defined(__arm64__) || defined(__aarch64__))
    if (frames == NULL || max == 0 || pthread_equal(thread, pthread_self()))
        return 0;
    uintptr_t stack_top = (uintptr_t) pthread_get_stackaddr_np(thread);
    uintptr_t stack_bottom = stack_top - pthread_get_stacksize_np(thread);
    mach_port_t th = pthread_mach_thread_np(thread);
    if (th == MACH_PORT_NULL || thread_suspend(th) != KERN_SUCCESS)
        return 0;
    unsigned n = 0;
    arm_thread_state64_t st;
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(th, ARM_THREAD_STATE64,
                         (thread_state_t) &st, &count) == KERN_SUCCESS) {
        // The same pointer-authentication strip the canary report uses.
        frames[n++] = (uintptr_t) arm_thread_state64_get_pc(st) & 0x0000ffffffffffffULL;
        if (n < max)
            frames[n++] = (uintptr_t) arm_thread_state64_get_lr(st) & 0x0000ffffffffffffULL;
        uintptr_t fp = (uintptr_t) arm_thread_state64_get_fp(st);
        while (n < max && fp >= stack_bottom && fp + 16 <= stack_top && (fp & 7) == 0) {
            const uintptr_t *rec = (const uintptr_t *) fp;
            uintptr_t next = rec[0];
            uintptr_t ret = rec[1] & 0x0000ffffffffffffULL;
            if (ret == 0)
                break;
            frames[n++] = ret;
            if (next <= fp)
                break;
            fp = next;
        }
    }
    thread_resume(th);
    return n;
#else
    (void) thread; (void) frames; (void) max;
    return 0;
#endif
}

unsigned task_host_backtrace(struct task *task, uintptr_t *frames, unsigned max) {
    if (task == NULL)
        return 0;
    // The liveness test task_wake_for_freeze makes, for its reason: a pthread_t
    // whose thread has exited is undefined to touch, not a no-op.
    if (!atomic_load_explicit(&task->host_thread_started, memory_order_acquire) ||
            task->zombie || task->exiting ||
            atomic_load_explicit(&task->exit_finished, memory_order_acquire))
        return 0;
    return host_thread_backtrace(task->thread, frames, max);
}
