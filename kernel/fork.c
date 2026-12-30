#include "debug.h"
#include "kernel/net_ns.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "fs/fd.h"
#include "fs/tty.h"
#include "kernel/calls.h"
#include "kernel/sysctl.h"
#include "kernel/mm.h"
#include "kernel/ptrace.h"
#include "kernel/rseq.h"
#include "kernel/seccomp.h"
#include "kernel/ipc_ns.h"
#include "kernel/uts.h"
#include "kernel/mnt_ns.h"
#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/time_ns.h"
#include "fs/proc.h"
#include "util/sync.h"
#include <string.h>

#define CSIGNAL_ 0x000000ff
#define CLONE_VM_ 0x00000100
#define CLONE_FS_ 0x00000200
#define CLONE_FILES_ 0x00000400
#define CLONE_SIGHAND_ 0x00000800
#define CLONE_PIDFD_ 0x00001000
#define CLONE_PTRACE_ 0x00002000
#define CLONE_VFORK_ 0x00004000
#define CLONE_PARENT_ 0x00008000
#define CLONE_THREAD_ 0x00010000
#define CLONE_NEWNS_ 0x00020000
#define CLONE_SYSVSEM_ 0x00040000
#define CLONE_SETTLS_ 0x00080000
#define CLONE_PARENT_SETTID_ 0x00100000
#define CLONE_CHILD_CLEARTID_ 0x00200000
#define CLONE_DETACHED_ 0x00400000
#define CLONE_UNTRACED_ 0x00800000
#define CLONE_CHILD_SETTID_ 0x01000000
// Time namespaces. Note the value: 0x80 lies INSIDE CSIGNAL, so plain
// clone(2) cannot express this flag at all -- its low byte is the exit
// signal. Only unshare(2) and clone3(2) can ask for one, and clone3 hands it
// on apart from the rest (sys_clone_common_'s new_time).
#define CLONE_NEWTIME_ 0x00000080
#define CLONE_NEWCGROUP_ 0x02000000
#define CLONE_NEWUTS_ 0x04000000
#define CLONE_NEWIPC_ 0x08000000
#define CLONE_NEWUSER_ 0x10000000
#define CLONE_NEWPID_ 0x20000000
#define CLONE_NEWNET_ 0x40000000
#define CLONE_IO_ 0x80000000
// CLONE_IO is purely a hint that parent and child should share an io_context
// for I/O scheduler accounting (CFQ/BFQ); iSH has no io_context/io scheduler
// to share, so it's a harmless no-op to accept, same as real Linux treats it
// when CONFIG_BLOCK is off. Rejecting it (as "unimplemented") broke
// stress-ng's clone stressor outright, not just noisy logging.
#define IMPLEMENTED_FLAGS (CLONE_PTRACE_|CLONE_VM_|CLONE_FILES_|CLONE_FS_|CLONE_SIGHAND_|CLONE_SYSVSEM_|CLONE_VFORK_|CLONE_THREAD_|\
        CLONE_SETTLS_|CLONE_CHILD_SETTID_|CLONE_PARENT_SETTID_|CLONE_CHILD_CLEARTID_|CLONE_DETACHED_|CLONE_PARENT_|\
        CLONE_PIDFD_|CLONE_IO_|CLONE_NEWUTS_|CLONE_NEWIPC_|CLONE_NEWNS_|CLONE_NEWUSER_|CLONE_NEWPID_|\
        CLONE_NEWNET_|CLONE_NEWCGROUP_|CLONE_UNTRACED_)
// CLONE_UNTRACED keeps the child from a tracer that follows children (below);
// with no tracer there is nothing for it to do. LeakSanitizer starts the
// process that inspects its caller with it.

static struct tgroup *tgroup_copy(struct tgroup *old_group) {
    struct tgroup *group = malloc(sizeof(struct tgroup));
    if (group == NULL)
        return NULL;
    *group = *old_group;
    atomic_init(&group->refcount, 1);
    list_init(&group->threads);
    // The parent's reference, not the child's: it joins the cgroup its parent
    // is in by then, in copy_task's last hold of pids_lock.
    group->cgroup = NULL;
    if (group->tty) {
        lock(&group->tty->lock, 0);
        group->tty->refcount++;
        unlock(&group->tty->lock);
    }
    group->itimer = NULL;
    group->itimer_vprof_sampler = NULL;
    group->itimer_virtual = (typeof(group->itimer_virtual)) {};
    group->itimer_prof = (typeof(group->itimer_prof)) {};
    // POSIX timers (timer_create) are NOT inherited across fork() on Linux --
    // the child starts with none. The *group = *old_group shallow copy above
    // duplicated the parent's posix_timers[] (including the struct timer *
    // pointers), so a forked child that called timer_delete (e.g. stress-ng
    // --cpu-sched, whose children delete the inherited timer at startup) freed
    // a timer the parent still owned -> double free / use-after-free of the
    // running timer thread. Clear the array so the child inherits no timers.
    memset(group->posix_timers, 0, sizeof(group->posix_timers));
    // The child's CPU clock starts from its own nothing, not the parent's sum:
    // inherited, a process-clock timer the child armed fired that much early.
    atomic_store(&group->cpu_clock_published_ns, 0);
    group->doing_group_exit = false;
    // The parent's unreaped traced threads are the parent's. Inherited, a
    // child forked while one was outstanding could never be reaped: its exit
    // would wait for a thread zombie that is not its own to be released.
    group->traced_zombies = 0;
    group->exit_notify_deferred = false;
    group->continued = false;
    group->continue_unannounced = false;
    group->children_rusage = (struct rusage_) {};
    // Everything below is per-PROCESS state that Linux does not hand to a
    // child: copy_signal() builds the new signal_struct from zeroed memory and
    // copies only the few fields it names. The shallow copy above handed the
    // child all of it, and each one is wrong in its own way.
    //
    // group->rusage is the rolled-up usage of threads that have ALREADY
    // exited (kernel/exit.c), which rusage_get_group_of tops up with the live
    // threads. Inherited, a process that had joined threads before forking
    // gave its child a getrusage(RUSAGE_SELF) and CLOCK_PROCESS_CPUTIME_ID
    // baseline that was the parent's -- and do_wait then reported those same
    // inflated numbers back to the parent, both as the child's rusage and
    // into the parent's own children_rusage (RUSAGE_CHILDREN).
    group->rusage = (struct rusage_) {};
    // Same shape one level down: io_dead is the exited threads' I/O totals,
    // so an inherited copy made the child's /proc/<pid>/io open at the
    // parent's numbers.
    memset(&group->io_dead, 0, sizeof(group->io_dead));
    // Group-stop state is per-process too, and stopped/group_exit_code are
    // exactly the pair notify_if_stopped() reads. A clone racing another
    // thread's SIGSTOP delivery copied both, so wait(WUNTRACED) reported a
    // stop for a child that had never stopped -- and the child came up in
    // state T, in a group nothing had stopped.
    group->stopped = false;
    group->group_exit_code = 0;
    // PR_SET_CHILD_SUBREAPER is per-process and is NOT inherited by fork or
    // clone (prctl(2): "The setting of the 'child subreaper' attribute is not
    // inherited by children created by fork(2) and clone(2)"). Linux's
    // copy_signal propagates only the has_child_subreaper *hint*, never
    // is_child_subreaper itself. Inherited, every descendant of a subreaper
    // was a subreaper, so find_new_parent() stopped its walk at the nearest
    // ancestor instead of at the process that actually asked to be the
    // reaper: a service manager saw the orphans of its immediate children
    // only, and everything deeper was collected one level down.
    group->child_subreaper = false;
    cond_init(&group->child_exit);
    cond_init(&group->stopped_cond);
    lock_init(&group->lock, "tgroup_copy\0");
    // The CPU sampler was not copied (itimer_vprof_sampler above), but the
    // limit it enforces was: the child's own CPU time is held to it from 0.
    if (group->limits[RLIMIT_CPU_].cur != RLIM_INFINITY_)
        cpu_limit_watch(group);
    return group;
}

// A task that was to be a pid namespace's init and never ran: the namespace
// has no init again, and the next process forked into it is.
static void pid_ns_forget_init(struct pid_namespace *ns, pid_t_ pid) {
    if (ns == NULL)
        return;
    // Its numbers go back too, and the namespace counts from 1 again: the
    // next process forked into it is its init, and an init is pid 1.
    complex_lockt(&pids_lock, 0);
    pid_ns_unnumber((dword_t) pid);
    pid_t_ was = pid;
    if (atomic_compare_exchange_strong(&ns->init_pid, &was, 0))
        ns->last_nr = 0;
    unlock(&pids_lock);
}

static int copy_task(struct task *task, dword_t flags, guest_addr_t stack, guest_addr_t ptid_addr,
        guest_addr_t tls_addr, guest_addr_t ctid_addr, bool new_time, struct cgroup *into) {
    task->vfork = NULL;
    if (stack != 0) {
        task->cpu.esp = (addr_t) stack;
        if (task->abi == GUEST_ABI_AMD64)
            task->cpu.amd64_regs[amd64_rsp] = stack;
        if (task->abi == GUEST_ABI_ARM64)
            task->cpu.arm64_sp = stack;
        if (task->abi == GUEST_ABI_RISCV64)
            task->cpu.riscv64_regs[riscv64_sp] = stack;
        if (task->abi == GUEST_ABI_PPC64)
            task->cpu.ppc64_gpr[1] = stack;
    }

    int err;
    uint64_t cgroup_kills;
    if ((err = cgroup_fork_begin(task, into, &cgroup_kills)) < 0)
        return err; // task->mm and the rest are still the parent's, as below
    struct mm *mm = task->mm;
    if (flags & CLONE_VM_) {
        mm_retain(mm);
    } else {
        struct mm *new_mm = mm_copy(mm);
        if (new_mm == NULL)
            // task->mm still aliases the parent's (unretained) mm from the
            // task_create_ struct copy; task_destroy doesn't touch it.
            return _ENOMEM;
        task_set_mm(task, new_mm);
    }
    rseq_fork(task, (flags & CLONE_VM_) != 0);

    if (flags & CLONE_FILES_) {
        task->files->refcount++;
    } else {
        task->files = fdtable_copy(task->files);
        if (IS_ERR(task->files)) {
            err = (int)PTR_ERR(task->files);
            goto fail_free_mem;
        }
    }

    err = _ENOMEM;
    if (flags & CLONE_FS_) {
        err = fs_info_share(task->fs);
        if (err < 0) {
            task->fs = NULL;
            goto fail_free_files;
        }
        err = _ENOMEM;
    } else {
        task->fs = fs_info_copy(task->fs);
        if (task->fs == NULL)
            goto fail_free_files;
    }

    // The parent's user namespace, or with CLONE_NEWUSER one of the child's
    // own, in which it holds every capability (kernel/user_ns.h). First of
    // the namespaces: the others made by this same call belong to it, and
    // are the child's to administer. task_create_ left the field NULL.
    if (flags & CLONE_NEWUSER_) {
        struct user_namespace *ns = user_ns_new();
        if (IS_ERR(ns)) {
            err = (int) PTR_ERR(ns);
            goto fail_free_fs;
        }
        user_ns_enter(task, ns);
        atomic_store(&task->group->exec_in_user_ns, false);
        err = _ENOMEM;
    } else {
        task->user_ns = user_ns_retain(current->user_ns);
    }

    // The pid namespace the parent's children are made in -- its own, or the
    // one an unshare(CLONE_NEWPID) set aside -- or with CLONE_NEWPID a new
    // one below that (kernel/pid_ns.h). The first process in a namespace is
    // its init. A thread is in its process's namespace and no other.
    {
        struct pid_namespace *into = current->pid_ns_for_children != NULL ?
            current->pid_ns_for_children : current->pid_ns;
        if (flags & CLONE_THREAD_) {
            keys_task_thread(task);
            task->pid_ns = pid_ns_retain(current->pid_ns);
        } else if (flags & CLONE_NEWPID_) {
            struct pid_namespace *ns = pid_ns_new(into, task->user_ns, &err);
            if (ns == NULL)
                goto fail_free_fs;
            atomic_store(&ns->init_pid, task->pid);
            task->pid_ns = ns;
            err = _ENOMEM;
        } else {
            // Nothing is forked into a namespace whose init is gone.
            if (into != NULL && atomic_load(&into->dead))
                goto fail_free_fs;
            task->pid_ns = pid_ns_retain(into);
            pid_t_ nobody = 0;
            if (into != NULL)
                atomic_compare_exchange_strong(&into->init_pid, &nobody, task->pid);
        }
        // Its number in that namespace and in each one above it: 1 for an
        // init, the next one free for anything else.
        if (task->pid_ns != NULL) {
            complex_lockt(&pids_lock, 0);
            err = pid_ns_number_task(task);
            unlock(&pids_lock);
            if (err < 0)
                goto fail_free_fs;
            err = _ENOMEM;
        }
    }

    // The parent's network namespace, or with CLONE_NEWNET one of the child's
    // own: a loopback interface that is down, and nothing else
    // (kernel/net_ns.h).
    if (flags & CLONE_NEWNET_) {
        task->net_ns = net_ns_new(task->user_ns);
        if (task->net_ns == NULL)
            goto fail_free_fs;
    } else {
        task->net_ns = net_ns_retain(current->net_ns);
    }

    // The parent's cgroup namespace, or with CLONE_NEWCGROUP one whose root is
    // the cgroup the child starts in.
    if (flags & CLONE_NEWCGROUP_) {
        task->cgroup_ns = cgroup_ns_new(task->user_ns, into);
        if (task->cgroup_ns == NULL)
            goto fail_free_fs;
    } else {
        task->cgroup_ns = cgroup_ns_retain(current->cgroup_ns);
    }

    // The time namespace the parent's children are made in, or with
    // CLONE_NEWTIME a new one with the same offsets (kernel/time_ns.h). A
    // child in its parent's address space is in its parent's namespace still,
    // and enters the other when it execs.
    {
        struct time_namespace *set_aside = new_time ?
            time_ns_new(time_ns_for_children(current), task->user_ns) :
            time_ns_retain(current->time_ns_for_children);
        if (new_time && set_aside == NULL)
            goto fail_free_fs;
        if (set_aside != NULL && !(flags & CLONE_VM_)) {
            time_ns_settle(set_aside);
            task->time_ns = set_aside;
        } else {
            task->time_ns = time_ns_retain(current->time_ns);
            task->time_ns_for_children = set_aside;
        }
    }

    // The parent's mount namespace, or with CLONE_NEWNS a copy of its tree
    // with the child's root and working directory in the same places there
    // (kernel/mnt_ns.h). task_create_ left the field NULL.
    if (flags & CLONE_NEWNS_) {
        struct mnt_namespace *parent_ns = mnt_ns_current();
        struct mnt_namespace *ns = mnt_ns_copy(parent_ns, task->user_ns);
        if (ns == NULL)
            goto fail_free_fs;
        err = mnt_ns_move_fs(task->fs, parent_ns, ns, true);
        if (err < 0) {
            mnt_ns_release(ns);
            goto fail_free_fs;
        }
        err = _ENOMEM;
        task->mnt_ns = ns;
    } else {
        task->mnt_ns = mnt_ns_retain(current->mnt_ns);
    }

    if (flags & CLONE_NEWUTS_) {
        task->uts_ns = uts_ns_copy(task->uts_ns);
        if (task->uts_ns == NULL)
            goto fail_free_fs;
        task->uts_ns->user_ns = user_ns_retain(task->user_ns);
    } else {
        uts_ns_retain(task->uts_ns);
    }

    // A new IPC namespace starts empty; otherwise the child sees its parent's
    // objects.
    if (flags & CLONE_NEWIPC_) {
        task->ipc_ns = ipc_ns_new(task->user_ns);
        if (task->ipc_ns == NULL)
            goto fail_free_uts;
    } else {
        ipc_ns_retain(task->ipc_ns);
    }

    if (flags & CLONE_SIGHAND_) {
        task->sighand->refcount++;
    } else {
        task->sighand = sighand_copy(task->sighand);
        if (task->sighand == NULL)
            goto fail_free_ipc;
    }

    struct tgroup *old_group = task->group;
    struct tgroup *new_group = NULL;
    if (!(flags & CLONE_THREAD_)) {
        lock(&old_group->lock, 0);
        new_group = tgroup_copy(old_group);
        unlock(&old_group->lock);
        if (new_group == NULL) {
            err = _ENOMEM;
            goto fail_free_sighand;
        }
    } else {
        // New threads do not inherit the parent's alternate signal stack
        task->altstack = 0;
        task->altstack_size = 0;
    }

    complex_lockt(&pids_lock, 0);
    lock(&old_group->lock, 0);
    // The exit signal is set before the new process becomes a leader anyone's
    // wait can see, as Linux's copy_process sets it before the child joins the
    // task list: wait asks it which waits the child is for (wait_eligible), and
    // a leader still carrying task_create_'s 0 is a clone child -- a sibling
    // thread's waitpid(-1) caught in that window got ECHILD for a fork in
    // flight.
    //
    // A CLONE_PARENT child is its creator's sibling, and announces itself to
    // the parent they share the way its creator's process does: Linux takes
    // current->group_leader's exit signal and ignores the one in the flags.
    // A process cloned with SIGUSR1 that made a sibling asking for SIGCHLD
    // made a clone child all the same, and the reverse a SIGCHLD child.
    if (new_group != NULL && (flags & CLONE_PARENT_))
        task->exit_signal = current->group->leader->exit_signal;
    else
        task->exit_signal = flags & CSIGNAL_;
    if (new_group != NULL) {
        list_add(&old_group->pgroup, &new_group->pgroup);
        list_add(&old_group->session, &new_group->session);
        task->group = new_group;
        task->group->leader = task;
        task->tgid = task->pid;
        tgroup_parent_note(task);
    }
    // Linux's copy_seccomp, and where Linux has it: in the hold that makes
    // the child visible to a sibling's SECCOMP_FILTER_FLAG_TSYNC, which walks
    // the thread list under pids_lock. The child was copied from its creator
    // a good while ago (task_create_), and a TSYNC that ran in between gave
    // every thread it could see the new filter and never saw this one: it
    // went on to run with the old chain, a thread of a process whose TSYNC
    // had returned success (tests/manual/seccomp_tsync_clone.c, 2 rounds in
    // 60). What the creator has now is what the child starts with.
    if (task->seccomp_filter != current->seccomp_filter) {
        struct seccomp_filter *stale = task->seccomp_filter;
        seccomp_filter_retain(current->seccomp_filter);
        __atomic_store_n(&task->seccomp_filter, current->seccomp_filter, __ATOMIC_RELEASE);
        seccomp_filter_release(stale);
    }
    __atomic_store_n(&task->seccomp_mode,
            __atomic_load_n(&current->seccomp_mode, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    if (current->no_new_privs)
        task->no_new_privs = true;
    list_add(&task->group->threads, &task->group_links);
    // Its cgroup, as it is now. One killed since the fork began (cgroup.kill)
    // did not see this process to kill it.
    bool cgroup_killed = cgroup_fork_locked(new_group, task, cgroup_kills);
    unlock(&old_group->lock);
    unlock(&pids_lock);
    if (cgroup_killed)
        send_signal_to_process(task, SIGKILL_, SIGINFO_NIL);

    if (flags & CLONE_SETTLS_) {
        if (task->abi == GUEST_ABI_AMD64) {
            // On amd64, CLONE_SETTLS passes the new thread's FS base directly,
            // and like ARCH_SET_FS leaves the FS selector 0.
            task->cpu.tls_ptr = tls_addr;
            task->cpu.amd64_sreg[AMD64_SREG_FS] = 0;
        } else if (task->abi == GUEST_ABI_ARM64) {
            // On arm64, CLONE_SETTLS passes the new thread's TPIDR_EL0
            // directly, same shape as amd64's FS base — NOT an i386
            // user_desc pointer, which is what task_set_thread_area
            // would try to read tls_addr as.
            task->cpu.arm64_tpidr = tls_addr;
        } else if (task->abi == GUEST_ABI_RISCV64) {
            // On riscv64, CLONE_SETTLS passes the new thread's tp value
            // directly; tp is an ordinary GPR (x4), not an out-of-band
            // register like arm64's TPIDR_EL0.
            task->cpu.riscv64_regs[riscv64_tp] = tls_addr;
        } else if (task->abi == GUEST_ABI_PPC64) {
            // On ppc64, the thread pointer is r13.
            task->cpu.ppc64_gpr[13] = tls_addr;
        } else {
            // i386: a struct user_desc in the caller's memory for an entry
            // the child already has (Linux's do_set_thread_area with
            // can_allocate 0, so -1 is EINVAL). The child's GS or FS follows
            // the entry if it selects it, as it does for glibc and musl.
            err = task_set_thread_area(task, -1, (addr_t) tls_addr, false);
            if (err < 0)
                goto fail_unlink_group;
        }
    }

    err = _EFAULT;
    // Each is told the child's tid as its own pid namespace has it: a new
    // namespace's init reads 1 in its own memory, and its parent the number
    // the machine gave it (kernel/pid_ns.h).
    if (flags & CLONE_CHILD_SETTID_) {
        pid_t_ child_view = task_pid_shown(task, task->pid);
        if (user_put_task(task, ctid_addr, child_view))
            goto fail_unlink_group;
    }
    if (flags & CLONE_PARENT_SETTID_) {
        pid_t_ parent_view = current_pid_shown(task->pid);
        if (user_put(ptid_addr, parent_view))
            goto fail_unlink_group;
    } else if (flags & CLONE_PIDFD_) {
        // Reuses the parent_tid slot to instead receive a pidfd for the new
        // task, installed in the *caller's* fd table -- copy_task runs in
        // the calling (parent) thread's context before the child starts, so
        // `current` here is the parent and f_install (which operates on
        // current->files) lands the fd in the right table. Mutual exclusion
        // with CLONE_PARENT_SETTID/CLONE_THREAD already checked in
        // sys_clone_common.
        struct fd *pidfd = pidfd_create(task);
        if (IS_ERR(pidfd)) {
            err = PTR_ERR(pidfd);
            goto fail_unlink_group;
        }
        // Linux unconditionally sets close-on-exec on a CLONE_PIDFD fd (same
        // as pidfd_open); see kernel/pidfd.c's sys_pidfd_open for why an
        // uncloseexeced self-pidfd deadlocks do_exit.
        fd_t pidfd_num = f_install(pidfd, O_CLOEXEC_);
        if (pidfd_num < 0) {
            err = pidfd_num;
            goto fail_unlink_group;
        }
        // Nowhere to put it: EFAULT, and the descriptor goes back. It holds
        // a reference to the new task, and with it still installed the wait
        // below for the task's references to drain never ended -- the caller
        // spun in here for good, unkillable.
        if (user_put(ptid_addr, pidfd_num)) {
            f_close(pidfd_num);
            err = _EFAULT;
            goto fail_unlink_group;
        }
    }
    if (flags & CLONE_CHILD_CLEARTID_)
        task->clear_tid = ctid_addr;

    // remember to do CLONE_SYSVSEM
    return 0;

fail_unlink_group:
    // Undo the session/pgroup/threads linkage performed above before the task is
    // destroyed. The normal exit path unlinks these (kernel/exit.c:73,552-554)
    // before the group object is freed; skipping it here lets task_free_final()
    // free new_group while its pgroup/session nodes are still linked into the
    // live pid-rooted lists -- a use-after-free. Reached only from failures that
    // occur after the linkage (CLONE_SETTLS / CLONE_*_SETTID above).
    complex_lockt(&pids_lock, 0);
    lock(&old_group->lock, 0);
    if (new_group != NULL)
        lock(&new_group->lock, 0);
    list_remove(&task->group_links);
    if (new_group != NULL) {
        unlock(&new_group->lock);
        list_remove(&new_group->pgroup);
        list_remove(&new_group->session);
    }
    unlock(&old_group->lock);
    unlock(&pids_lock);
fail_free_sighand:
    while(task_ref_cnt_get(task, 0)) { // Wait for now, task is in one or more critical sections
        nanosleep(&lock_pause, NULL);
    }
    // The half-created task stays visible in the pid table until
    // sys_clone_common's task_destroy, and the ref-drain wait above doesn't
    // stop a NEW reader from grabbing a task reference afterward. Cross-task
    // readers reach these resources through the task: procfs and
    // user_read_task/user_write_task retain task->mm / task->files / task->fs
    // under general_lock, and signal senders read task->sighand under
    // pids_lock. Detach each pointer under the lock its readers use BEFORE
    // releasing it -- releasing while still attached let a concurrent
    // /proc/<pid>/stat read retain the mm as it was freed, walk freed page
    // tables, and double-free it, corrupting the malloc freelist (the
    // app-wide mm_copy heap-corruption crash, issue #463). Same invariant
    // exec.c (elf_exec) and exit.c (do_exit) already follow.
    complex_lockt(&pids_lock, 0);
    struct sighand *dead_sighand = task->sighand;
    task->sighand = NULL;
    unlock(&pids_lock);
    sighand_release(dead_sighand);
fail_free_ipc:
    lock(&task->general_lock, 0);
    struct ipc_namespace *dead_ipc_early = task->ipc_ns;
    task->ipc_ns = NULL;
    unlock(&task->general_lock);
    ipc_ns_release(dead_ipc_early);
fail_free_uts:
    lock(&task->general_lock, 0);
    struct uts_namespace *dead_uts = task->uts_ns;
    task->uts_ns = NULL;
    unlock(&task->general_lock);
    uts_ns_release(dead_uts);
fail_free_fs:
    lock(&task->general_lock, 0);
    struct fs_info *dead_fs = task->fs;
    if (dead_fs != NULL)
        fs_info_leave(dead_fs);
    task->fs = NULL;
    struct mnt_namespace *dead_mnt_early = task->mnt_ns;
    task->mnt_ns = NULL;
    struct user_namespace *dead_user_early = task->user_ns;
    task->user_ns = NULL;
    struct pid_namespace *dead_pid_early = task->pid_ns;
    task->pid_ns = NULL;
    struct net_namespace *dead_net_early = task->net_ns;
    task->net_ns = NULL;
    struct cgroup_namespace *dead_cgroup_early = task->cgroup_ns;
    task->cgroup_ns = NULL;
    struct time_namespace *dead_time_early = task->time_ns, *dead_time_aside_early = task->time_ns_for_children;
    task->time_ns = task->time_ns_for_children = NULL;
    unlock(&task->general_lock);
    time_ns_release(dead_time_early);
    time_ns_release(dead_time_aside_early);
    cgroup_ns_release(dead_cgroup_early);
    net_ns_release(dead_net_early);
    fs_info_release(dead_fs);
    mnt_ns_release(dead_mnt_early);
    user_ns_release(dead_user_early);
    pid_ns_forget_init(dead_pid_early, task->pid);
    pid_ns_release(dead_pid_early);
fail_free_files:
    lock(&task->general_lock, 0);
    struct fdtable *dead_files = task->files;
    task->files = NULL;
    unlock(&task->general_lock);
    fdtable_release(dead_files);
fail_free_mem:
    lock(&task->general_lock, 0);
    struct mm *dead_mm = task->mm;
    task->mm = NULL;
    task->mem = NULL;
    task->cpu.mmu = NULL;
    unlock(&task->general_lock);
    mm_release(dead_mm);
    return err;
}

// Tear down a task that was fully created (copy_task or fork+exec succeeded)
// but whose host thread could not be started (task_start failure). The task
// has never executed a single instruction, so no exit notification is owed
// to anyone: unlink it from the pid table and from every group list exactly
// as copy_task's fail_unlink_group would, then release the resources do_exit
// would have released (task_free_final only frees the task/group structs).
// The pid leaves the table before the resource release so no /proc walk or
// signal sender can observe a half-torn-down task.
void task_never_ran_destroy(struct task *task) {
    struct tgroup *parent_group = task->parent != NULL ? task->parent->group : task->group;
    complex_lockt(&pids_lock, 0);
    lock(&parent_group->lock, 0);
    if (task->group != parent_group)
        lock(&task->group->lock, 0);
    list_remove(&task->group_links);
    if (task->group != parent_group) {
        unlock(&task->group->lock);
        // non-CLONE_THREAD: the fresh tgroup's session/pgroup nodes are
        // linked into the live pid-rooted lists (see copy_task)
        list_remove(&task->group->pgroup);
        list_remove(&task->group->session);
    }
    unlock(&parent_group->lock);
    task_unlink_locked(task);
    // Detach resources before releasing them, under the locks their readers
    // use (see the matching comment in copy_task's error path): a procfs
    // reader that took a task reference before task_unlink_locked can still
    // retain task->mm/files/fs via general_lock after the unlink, and the
    // old release-then-NULL order let it retain a freed object.
    struct sighand *dead_sighand = task->sighand;
    task->sighand = NULL;
    unlock(&pids_lock);
    lock(&task->general_lock, 0);
    struct fs_info *dead_fs = task->fs;
    if (dead_fs != NULL)
        fs_info_leave(dead_fs);
    task->fs = NULL;
    struct uts_namespace *dead_uts = task->uts_ns;
    task->uts_ns = NULL;
    struct ipc_namespace *dead_ipc = task->ipc_ns;
    task->ipc_ns = NULL;
    struct mnt_namespace *dead_mnt = task->mnt_ns;
    task->mnt_ns = NULL;
    struct user_namespace *dead_user = task->user_ns;
    task->user_ns = NULL;
    struct pid_namespace *dead_pid = task->pid_ns;
    task->pid_ns = NULL;
    struct net_namespace *dead_net = task->net_ns;
    task->net_ns = NULL;
    struct cgroup_namespace *dead_cgroup = task->cgroup_ns;
    task->cgroup_ns = NULL;
    struct time_namespace *dead_time = task->time_ns, *dead_time_aside = task->time_ns_for_children;
    task->time_ns = task->time_ns_for_children = NULL;
    struct fdtable *dead_files = task->files;
    task->files = NULL;
    struct mm *dead_mm = task->mm;
    task->mm = NULL;
    task->mem = NULL;
    task->cpu.mmu = NULL;
    unlock(&task->general_lock);
    // do_exit frees a task's queued signals, and a task that never ran never
    // gets there. One can still have some: sys_clone_common_ queues a traced
    // child's SIGSTOP before task_start.
    if (dead_sighand != NULL) {
        lock(&dead_sighand->lock, 0);
        struct sigqueue *sigqueue, *sigqueue_tmp;
        list_for_each_entry_safe(&task->queue, sigqueue, sigqueue_tmp, queue) {
            list_remove(&sigqueue->queue);
            free(sigqueue);
        }
        task->pending = 0;
        unlock(&dead_sighand->lock);
    }
    // Any of them can be gone already: a restored thread-group leader that
    // had exited before the save is rebuilt the way do_exit left it, holding
    // none of them (kernel/checkpoint.c), and a failed restore takes it apart
    // here like any task that never ran.
    if (dead_sighand != NULL)
        sighand_release(dead_sighand);
    if (dead_fs != NULL)
        fs_info_release(dead_fs);
    if (dead_uts != NULL)
        uts_ns_release(dead_uts);
    if (dead_ipc != NULL)
        ipc_ns_release(dead_ipc);
    mnt_ns_release(dead_mnt);
    user_ns_release(dead_user);
    pid_ns_forget_init(dead_pid, task->pid);
    pid_ns_release(dead_pid);
    net_ns_release(dead_net);
    cgroup_ns_release(dead_cgroup);
    time_ns_release(dead_time);
    time_ns_release(dead_time_aside);
    if (dead_files != NULL)
        fdtable_release(dead_files);
    if (dead_mm != NULL)
        mm_release(dead_mm);
    task_destroy_unlinked(task, 3);
}

// Decode unimplemented clone flags into a readable '|'-joined list. The runtime
// FIXME below is the primary signal for prioritizing clone-flag support from
// real-world logs, so it should report *which* feature a program wanted (e.g.
// CLONE_NEWUSER|CLONE_NEWPID = unprivileged container setup) instead of a bare
// hex residual. Any bit we have no name for is appended as hex.
static void clone_flag_names(dword_t flags, char *buf, size_t bufsize) {
    static const struct { dword_t bit; const char *name; } table[] = {
        {CLONE_PIDFD_, "CLONE_PIDFD"},
        {CLONE_PARENT_, "CLONE_PARENT"},
        {CLONE_NEWNS_, "CLONE_NEWNS"},
        {CLONE_NEWCGROUP_, "CLONE_NEWCGROUP"},
        {CLONE_NEWUTS_, "CLONE_NEWUTS"},
        {CLONE_NEWIPC_, "CLONE_NEWIPC"},
        {CLONE_NEWUSER_, "CLONE_NEWUSER"},
        {CLONE_NEWPID_, "CLONE_NEWPID"},
        {CLONE_NEWNET_, "CLONE_NEWNET"},
        {CLONE_IO_, "CLONE_IO"},
    };
    size_t len = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(table)/sizeof(table[0]); i++) {
        if (!(flags & table[i].bit))
            continue;
        int n = snprintf(buf + len, bufsize - len, "%s%s", len ? "|" : "", table[i].name);
        if (n < 0 || (size_t) n >= bufsize - len)
            return;
        len += (size_t) n;
        flags &= ~table[i].bit;
    }
    if (flags != 0)
        snprintf(buf + len, bufsize - len, "%s%#x", len ? "|" : "", flags);
}

// Drop one reference to a vfork_info, destroying it on the last one.
//
// acq_rel rather than release: a release-only decrement gives the thread that
// happens to perform the final decrement no happens-before edge with the other
// side's decrement, so it could destroy the struct without observing that
// side's writes to it. That matters more than usual here because the object
// being freed contains the mutex both sides were using.
static void vfork_info_release(struct vfork_info *vfork) {
    if (atomic_fetch_sub_explicit(&vfork->refcount, 1, memory_order_acq_rel) == 1) {
        cond_destroy(&vfork->cond);
        free(vfork);
    }
}

static dword_t sys_clone_common_(dword_t flags, guest_addr_t stack, guest_addr_t ptid,
        guest_addr_t tls, guest_addr_t ctid, bool clear_sighand, bool new_time, struct cgroup *into);

// plain clone(2) has no way to ask for the last three
static dword_t sys_clone_common_wrap(dword_t flags, guest_addr_t stack, guest_addr_t ptid,
        guest_addr_t tls, guest_addr_t ctid) {
    return sys_clone_common_(flags, stack, ptid, tls, ctid, false, false, NULL);
}

static dword_t sys_clone_common_(dword_t flags, guest_addr_t stack, guest_addr_t ptid,
        guest_addr_t tls, guest_addr_t ctid, bool clear_sighand, bool new_time, struct cgroup *into) {
    STRACE("clone(0x%x, 0x%x, 0x%x, 0x%x, 0x%x)", flags, stack, ptid, tls, ctid);
    // Creating any namespace but a user namespace needs CAP_SYS_ADMIN in
    // the caller's own user namespace -- or comes with a new user namespace,
    // in which the child holds it.
    if (((flags & (CLONE_NEWUTS_ | CLONE_NEWIPC_ | CLONE_NEWNS_ | CLONE_NEWPID_ | CLONE_NEWNET_ |
                    CLONE_NEWCGROUP_)) || new_time) &&
            !(flags & CLONE_NEWUSER_) && !ns_capable(current_user_ns(), CAP_SYS_ADMIN_))
        return _EPERM;
    int refused = sysctl_ns_check(flags, new_time);
    if (refused < 0)
        return refused;
    // A user namespace is a credential of the whole process and of nobody
    // else's view of the filesystem (copy_process).
    if ((flags & CLONE_NEWUSER_) && (flags & (CLONE_FS_ | CLONE_THREAD_)))
        return _EINVAL;
    // A pid namespace's first process is a process; one a caller has already
    // set aside for its children (unshare) is where they go, threads
    // excepted; and a namespace's init makes no siblings for itself, whose
    // parent would be outside (copy_process).
    if ((flags & CLONE_NEWPID_) && (flags & CLONE_THREAD_))
        return _EINVAL;
    if ((flags & CLONE_PARENT_) && current->pid_ns != NULL &&
            atomic_load(&current->pid_ns->init_pid) == current->tgid)
        return _EINVAL;
    if (current->pid_ns_for_children != NULL && (flags & (CLONE_NEWPID_ | CLONE_THREAD_)))
        return _EINVAL;
    // A new mount namespace has a root and working directory of its own in
    // it, which a shared fs_struct cannot be (copy_process: EINVAL).
    if ((flags & (CLONE_NEWNS_ | CLONE_FS_)) == (CLONE_NEWNS_ | CLONE_FS_))
        return _EINVAL;
    // CLONE_SYSVSEM shares the parent's SEM_UNDO list, whose semaphores a new
    // IPC namespace cannot reach, so Linux refuses the pair (copy_namespaces).
    if ((flags & (CLONE_NEWIPC_ | CLONE_SYSVSEM_)) == (CLONE_NEWIPC_ | CLONE_SYSVSEM_))
        return _EINVAL;
    // The low byte of flags (or clone3's separate exit_signal field, folded in
    // by sys_clone3_guest) becomes task->exit_signal and is later handed to
    // send_signal() uninspected when the child exits. Out-of-range values
    // (e.g. stress-ng's clone stressor passing garbage here) would otherwise
    // reach sig_mask()'s assert and abort the whole process.
    if ((flags & CSIGNAL_) >= NUM_SIGS)
        return _EINVAL;
    dword_t unimpl_flags = flags & ~CSIGNAL_ & ~IMPLEMENTED_FLAGS;
    if (unimpl_flags) {
        char names[256];
        clone_flag_names(unimpl_flags, names, sizeof(names));
        FIXME("unimplemented clone flags %s (requested %#x) from %s[%d]",
              names, flags, current->comm, current->pid);
        return _EINVAL;
    }
    if (flags & CLONE_SIGHAND_ && !(flags & CLONE_VM_))
        return _EINVAL;
    if (flags & CLONE_THREAD_ && !(flags & CLONE_SIGHAND_))
        return _EINVAL;
    // CLONE_PARENT with no parent to attach to (only possible for the
    // initial/init task) -- matches real Linux's EINVAL here.
    if (flags & CLONE_PARENT_ && current->parent == NULL)
        return _EINVAL;
    // CLONE_PIDFD reuses the parent_tid argument slot (to instead receive a
    // pidfd) and needs a stable, separately-waitable pid -- both restrictions
    // match real Linux's clone(2).
    if (flags & CLONE_PIDFD_ && flags & CLONE_PARENT_SETTID_)
        return _EINVAL;
    if (flags & CLONE_PIDFD_ && flags & CLONE_THREAD_)
        return _EINVAL;

    // RLIMIT_NPROC caps how many processes ONE USER may have, so a runaway
    // fork loop cannot take the whole system down with it. It was stored and
    // reported and never consulted, so `ulimit -u` was decorative. Threads do
    // not count against it -- Linux charges the limit in copy_process, which
    // CLONE_THREAD reaches too, but the count it compares against is of
    // processes; keeping threads out of both sides is the same answer with
    // less bookkeeping. root is exempt, as there: real uid 0 (INIT_USER),
    // or the capability in the initial user namespace.
    //
    // Counted per user namespace and charged at every level above, as Linux's
    // ucounts do (task_nproc_exceeded): a namespace's processes count against
    // its owner's limit outside, as that limit was when it was made.
    if (!(flags & CLONE_THREAD_)) {
        if (current->uid != 0 && !current_capable(CAP_SYS_RESOURCE_) &&
                !current_capable(CAP_SYS_ADMIN_) &&
                task_nproc_exceeded(current, rlimit(RLIMIT_NPROC_)))
            return _EAGAIN;
    }

    struct task *task = task_create_(current);
    if (task == NULL)
        return _ENOMEM;
    if (flags & CLONE_PARENT_) {
        // Reparent to the caller's own parent, so the new task becomes
        // current's sibling instead of its child. task_create_ always links
        // to its `parent` argument's children list *and* uses that argument
        // as the template for the new task's inherited state (uid/gid/caps/
        // etc, via `*task = *parent`) -- re-link the family-tree bookkeeping
        // here instead of passing current->parent to task_create_, so the
        // new task still inherits current's (possibly since-diverged) state,
        // not the grandparent's.
        complex_lockt(&pids_lock, 0);
        list_remove(&task->siblings);
        // The youngest of its new siblings, so last, as for any child.
        list_add_tail(&current->parent->children, &task->siblings);
        task->parent = current->parent;
        unlock(&pids_lock);
    }
    int err = copy_task(task, flags, stack, ptid, tls, ctid, new_time, into);
    if (err < 0) {
        // FIXME: there is a window between task_create_ and task_destroy where
        // some other thread could get a pointer to the task.
        // FIXME: task_destroy doesn't free all aspects of the task, which
        // could cause leaks
        // Debug hook (issue #463): widen the copy_task-failure window to make
        // the procfs-reader-vs-error-path race reproducible on demand.
        const char *fail_delay = getenv("ISH_DEBUG_CLONE_FAIL_DELAY_US");
        if (fail_delay != NULL)
            usleep((unsigned) atoi(fail_delay));
        complex_lockt(&pids_lock, 0);
        task_destroy(task, 3);
        unlock(&pids_lock);
        
        return err;
    }
    task->cpu.eax = 0;
    if (task->abi == GUEST_ABI_AMD64)
        task->cpu.amd64_regs[amd64_rax] = 0;
    if (task->abi == GUEST_ABI_ARM64)
        // The child returns 0 from clone in X0. Without this, the child
        // resumes with the parent's copied X0 (the clone flags argument)
        // as its "pid", and both sides run the parent path — the actual
        // first-fork failure mode observed bringing up busybox sh.
        task->cpu.arm64_regs[arm64_x0] = 0;
    if (task->abi == GUEST_ABI_RISCV64)
        // Same rule: the child returns 0 from clone in a0.
        task->cpu.riscv64_regs[riscv64_a0] = 0;
    if (task->abi == GUEST_ABI_PPC64) {
        // r3, and a success: CR0[SO] clear, whatever the parent's was.
        task->cpu.ppc64_gpr[3] = 0;
        task->cpu.ppc64_cr[0] &= ~1u;
    }

    struct vfork_info *vfork = NULL;
    if (flags & CLONE_VFORK_) {
        vfork = malloc(sizeof(struct vfork_info));
        if (vfork == NULL) {
            task_never_ran_destroy(task);
            return _ENOMEM;
        }
        lock_init(&vfork->lock, "sys_clone\0");
        cond_init(&vfork->cond);
        vfork->done = false;
        // One reference for us, one for the child; the child's is released by
        // vfork_notify() at its exec or exit. See struct vfork_info in task.h
        // for why this cannot be a stack allocation.
        atomic_init(&vfork->refcount, 2);
        task->vfork = vfork;
    }

    // task might be destroyed by the time we finish, so save the pid
    pid_t pid = task->pid;
    if (amd64_trace_is_lineage_tgid(current->tgid)) {
        printk("tracked kernel child: parent=%d tgid=%d abi=%d child=%d child_tgid=%d flags=%#x\n",
               current->pid, current->tgid, current->abi, pid, task->tgid, flags);
    }
    bool trace_child = false;
    int ptrace_event = 0;
    if (current->ptrace.traced && !(flags & CLONE_UNTRACED_)) {
        // A fork is what ends with SIGCHLD; everything else that is not a
        // vfork is a clone, thread or not (Linux's kernel_clone).
        dword_t trace_option;
        if (flags & CLONE_VFORK_) {
            trace_option = PTRACE_O_TRACEVFORK_;
            ptrace_event = PTRACE_EVENT_VFORK_;
        } else if ((flags & CSIGNAL_) != SIGCHLD_) {
            trace_option = PTRACE_O_TRACECLONE_;
            ptrace_event = PTRACE_EVENT_CLONE_;
        } else {
            trace_option = PTRACE_O_TRACEFORK_;
            ptrace_event = PTRACE_EVENT_FORK_;
        }

        if (!(current->ptrace.options & trace_option))
            ptrace_event = 0;
    }
    // CLONE_PTRACE asks for the child to be traced by whoever traces the caller,
    // whatever was asked for of its forks; the tracer is then told of the child by
    // its first stop, and of no event. Untraced, it says nothing.
    if (ptrace_event != 0 || ((flags & CLONE_PTRACE_) && current->ptrace.traced))
        trace_child = ptrace_attach_fork_child(task, current);

    // CLONE_CLEAR_SIGHAND: the child's dispositions start at SIG_DFL rather
    // than as a copy of the parent's. Done here, before the task runs, so no
    // signal can be delivered against an inherited handler.
    //
    // SIG_IGN survives. Linux's flush_signal_handlers is called with
    // force_default 0, which resets a handler only when it is not SIG_IGN --
    // "ignored" is an inherited property a child is meant to keep, and the
    // measurement agrees. Flags, mask and restorer are cleared either way.
    if (clear_sighand && task->sighand != NULL) {
        lock(&task->sighand->lock, 0);
        for (int sig = 0; sig < NUM_SIGS; sig++) {
            struct sigaction_ *ka = &task->sighand->action[sig];
            if (ka->handler != SIG_IGN_)
                ka->handler = SIG_DFL_;
            ka->flags = 0;
            ka->restorer = 0;
            ka->mask = 0;
        }
        unlock(&task->sighand->lock);
    }

    // A child the tracer is now attached to starts life owing it a stop, which
    // is the tracer's first report of the new task. Linux's ptrace_init_task
    // decides which: a tracer that seized is owed a PTRACE_EVENT_STOP
    // (JOBCTL_TRAP_STOP), any other a SIGSTOP. Both are set before the task
    // runs at all, and task_thread takes them before its first instruction.
    //
    // A seized child used to get the SIGSTOP too. strace -f takes a seized
    // tracee's SIGSTOP for a real signal and injects it, so every child it
    // followed printed "--- SIGSTOP {si_code=SI_KERNEL} ---", really stopped,
    // and sent its parent a SIGCHLD with CLD_STOPPED. No signal could have
    // replaced it: glibc blocks every signal around pthread_create's and
    // posix_spawn's clone, and the child starts with that mask.
    //
    // The SIGSTOP is a bare pending bit in Linux, with no siginfo queued, so
    // the tracer reads SI_USER from pid 0. Measured on 6.12.
    //
    // This was sent after task_start, and a child whose first act was _exit
    // could, rarely, be gone before it arrived. Its tracer then never heard of
    // it -- or, waiting on the pid the event named, reaped it from under its
    // real parent, whose own waitpid then failed. Seen once in 2000 traced
    // vforks, and once in 15 runs of tests/manual/ptrace_eventmsg.c.
    if (trace_child) {
        if (task->ptrace.seized) {
            // Nothing else can see the task yet but its tracer, which learns
            // the pid only from the event below.
            task->ptrace.trap_stop = true;
        } else {
            struct siginfo_ stop_info = { .sig = SIGSTOP_, .code = SI_USER_ };
            signal_queue_before_start(task, SIGSTOP_, stop_info);
        }
    }

    if (task_start(task) < 0) {
        // Host thread limit or memory exhaustion: the child never ran.
        // Unwind completely and give the guest a clean EAGAIN, matching
        // Linux clone() at the thread/rlimit ceiling. (Previously this
        // failure was silently swallowed — see task_start — leaving a
        // ghost task linked in the pid table and thread-group lists.)
        task->vfork = NULL;
        task_never_ran_destroy(task);
        if (flags & CLONE_VFORK_) {
            // Sole owner: the child never ran, so it will never reach
            // vfork_notify() to release the reference taken on its behalf.
            // Going through vfork_info_release() here would leave the count at
            // 1 and leak the allocation.
            cond_destroy(&vfork->cond);
            free(vfork);
        }
        return _EAGAIN;
    }
    if (trace_child && ptrace_event != 0) {
        struct siginfo_ info = {
            .sig = SIGTRAP_,
            .code = SI_KERNEL_,
            .kill.pid = current_pid_shown(current->pid),
            .kill.uid = current->uid,
        };
        ptrace_event_stop(SIGTRAP_, &info, ptrace_event, pid);
    }

    if (flags & CLONE_VFORK_) {
        // Linux makes this wait killable but not interruptible, and the
        // distinction is load-bearing: until the child execs or _exits it is
        // running on the parent's stack, so a parent that stopped waiting and
        // resumed guest code would execute over frames the child is still
        // using. Only a signal that will terminate us qualifies, and after one
        // of those we run no guest instructions at all -- handle_interrupt()
        // calls receive_signals() before the JIT is re-entered.
        //
        // A signal our tracer will see first is not one of those, whatever its
        // disposition: the tracer can suppress it (signal_stops_for_tracer).
        // Linux only turns a fatal signal into a SIGKILL for an untraced task
        // (complete_signal), so a tracee's vfork wait ends for SIGKILL alone.
        // PTRACE_INTERRUPT's trap was a SIGTRAP then, whose disposition is
        // terminate, and it ended the wait too; it is a flag now
        // (ptrace.trap_stop), which this wait never looks at. Measured with the
        // child blocked
        // on a pipe: after PTRACE_INTERRUPT, or a SIGINT the tracer then
        // resumed without, the parent stopped at once, returned from vfork
        // before the child had finished, and died of SIGSEGV on the stack they
        // shared. Linux 6.12 reported no stop until the child had exited.
        // It runs nothing meanwhile, so a frozen cgroup's parent of a vfork
        // child counts as frozen here, as on Linux.
        cgroup_task_quiet();
        lock(&vfork->lock, 0);
        while (!vfork->done && !signal_fatal_pending()) {
            // send_signal() wakes even an ignore-signals wait, through
            // task->waiting_cond, so a signal that arrives mid-wait gets the
            // scan above re-run rather than sitting unnoticed until the child
            // finishes.
            wait_for_ignore_signals(&vfork->cond, &vfork->lock, NULL);
        }
        bool fatal = !vfork->done;
        unlock(&vfork->lock);
        cgroup_task_active();

        // Deliberately NOT clearing task->vfork: that is the only handle the
        // child has on this struct, and on the fatal path above the child is
        // still running and has not released its reference yet. Clearing it
        // here would strand that reference and leak the allocation in exactly
        // the case this wait exists to handle. The stack-allocated version had
        // to unhook it because the struct died with this frame; the heap
        // allocation is what lifts that requirement.
        //
        // We also leave the child alone. Linux does not kill a vfork child
        // whose parent takes a fatal signal -- the child runs on to its exec or
        // _exit with the shared mm kept alive by its own reference, which is
        // equally true here (mem is refcounted). Killing it would additionally
        // be racy: the child may have already completed its execve and be
        // blocked on vfork->lock on its way to setting done, in which case it
        // no longer shares our stack and is a legitimately running new program.
        vfork_info_release(vfork);

        // PTRACE_EVENT_VFORK_DONE: the child has exec'd or exited and let go of
        // the memory it shared with us. gdb takes its breakpoints out of a
        // vfork parent and puts them back only on this event, running nothing
        // but the vforking thread until then. AOK never sent it, so under gdb
        // a breakpoint after a vfork never fired, and a threaded program that
        // vforked hung with its other threads held stopped.
        //
        // Linux reports it to any tracer that asked for it, whether or not the
        // child was traced, with the child's pid -- and not when a fatal
        // signal ended the wait.
        if (!fatal && current->ptrace.traced &&
                (current->ptrace.options & PTRACE_O_TRACEVFORKDONE_)) {
            struct siginfo_ info = {
                .sig = SIGTRAP_,
                .code = SI_KERNEL_,
                .kill.pid = current_pid_shown(current->pid),
                .kill.uid = current->uid,
            };
            ptrace_event_stop(SIGTRAP_, &info, PTRACE_EVENT_VFORK_DONE_, pid);
        }
    }

    // The child's number where the caller is (kernel/pid_ns.h).
    return current_pid_shown(pid);
}

// A child of `current` with fork semantics, for a caller that will exec into
// it immediately. Exists so natively-implemented programs (kernel/native.h)
// can start a real guest task -- there is one host process, so a native
// program's child cannot be a host process and has to be an AOK task.
//
// copy_task is static here and the error unwinding is fiddly, so this is
// exported rather than reimplemented at the call site.
//
// The mm copy is wasted work when the caller execs straight away, exactly as
// it is for a guest's own fork+exec; correctness first.
struct task *task_fork_for_exec(void) {
    struct task *task = task_create_(current);
    if (task == NULL)
        return NULL;
    // SIGCHLD_ as the exit signal, exactly as a guest fork() passes it in the
    // low byte of clone's flags. This was 0, meaning "tell nobody when this
    // task dies", and that was invisible for as long as every caller reaped
    // its child with a blocking waitpid -- which is what native_spawn's own
    // helpers and native bash both do.
    //
    // A native SHELL does not. zsh waits for a job by sleeping in sigsuspend
    // until its SIGCHLD handler reaps, so with no exit signal the child
    // finished, became a zombie, and the parent slept forever: the shell
    // printed the output of its first external command and then hung.
    int err = copy_task(task, SIGCHLD_, 0, 0, 0, 0, false, NULL);
    if (err < 0) {
        complex_lockt(&pids_lock, 0);
        task_destroy(task, 3);
        unlock(&pids_lock);
        return NULL;
    }
    return task;
}

dword_t sys_clone(dword_t flags, addr_t stack, addr_t ptid, addr_t tls, addr_t ctid) {
    return sys_clone_common_wrap(flags, stack, ptid, tls, ctid);
}

dword_t sys_clone_guest(qword_t flags, guest_addr_t stack, guest_addr_t ptid,
        guest_addr_t tls, guest_addr_t ctid) {
    if ((flags >> 32) != 0)
        return _ENOSYS;
    return sys_clone_common_wrap((dword_t) flags, stack, ptid, tls, ctid);
}

struct clone_args_ {
    qword_t flags;
    qword_t pidfd;
    qword_t child_tid;
    qword_t parent_tid;
    qword_t exit_signal;
    qword_t stack;
    qword_t stack_size;
    qword_t tls;
    qword_t set_tid;
    qword_t set_tid_size;
    qword_t cgroup;
};

dword_t sys_clone3_guest(guest_addr_t uargs_addr, dword_t size) {
    STRACE("clone3(%#x, %u)", uargs_addr, size);

    struct clone_args_ args = {};
    if (size > 4096)
        return _E2BIG;
    if (size < offsetof(struct clone_args_, tls) + sizeof(args.tls))
        return _EINVAL;
    // Fields this kernel does not know, from a program built for a later one,
    // have to be zero: they would be a request it cannot meet, and does not
    // see (copy_struct_from_user).
    for (dword_t off = sizeof(args); off < size;) {
        byte_t rest[256];
        dword_t n = size - off < sizeof(rest) ? size - off : (dword_t) sizeof(rest);
        if (user_read(uargs_addr + off, rest, n))
            return _EFAULT;
        for (dword_t i = 0; i < n; i++) {
            if (rest[i] != 0)
                return _E2BIG;
        }
        off += n;
    }
    if (user_read(uargs_addr, &args, size < sizeof(args) ? size : sizeof(args)))
        return _EFAULT;

    // CLONE_CLEAR_SIGHAND (bit 32, Linux 5.5+) asks the kernel to reset the
    // child's signal handlers to SIG_DFL as part of the clone, instead of the
    // caller iterating and resetting each one itself afterwards. glibc's
    // posix_spawn sets it unconditionally (used by systemd's
    // posix_spawn_wrapper for every service start) and relies on it
    // ENTIRELY -- the spawned child issues no rt_sigaction of its own.
    //
    // This was accepted and treated as a no-op, on the reasoning that a new
    // task gets a fresh sighand anyway. It does, but a fresh sighand is a
    // COPY of the parent's dispositions, which is the very thing this flag
    // exists to undo: a child spawned from a process with handlers installed
    // inherited them and ran the parent's handler code with none of the
    // parent's state behind it.
    // Bit 32; clone3's flags field is 64 bits wide precisely so this fits.
    #define CLONE_CLEAR_SIGHAND_ (1ULL << 32)
    bool clear_sighand = (args.flags & CLONE_CLEAR_SIGHAND_) != 0;
    // Clearing dispositions that the child SHARES with its parent would
    // clobber the parent's; Linux refuses the combination.
    if (clear_sighand && (args.flags & CLONE_SIGHAND_))
        return _EINVAL;
    // CLONE_INTO_CGROUP (5.7): the child starts in the cgroup whose directory
    // `cgroup` is a descriptor for. Without it that field is not looked at.
    #define CLONE_INTO_CGROUP_ (1ULL << 33)
    if ((args.flags & CLONE_INTO_CGROUP_) && (args.cgroup > INT_MAX || size < sizeof(args)))
        return _EINVAL;
    if (args.flags & ~(CLONE_CLEAR_SIGHAND_ | CLONE_INTO_CGROUP_ | UINT32_MAX))
        return _EINVAL;
    if (args.set_tid != 0 || args.set_tid_size != 0)
        return _ENOSYS;

    dword_t flags = (dword_t) args.flags;
    dword_t exit_signal = (dword_t) args.exit_signal;
    if ((args.exit_signal >> 32) != 0)
        return _EINVAL;
    // The signal has a field of its own here, so its place in clone's flags
    // is free, and CLONE_NEWTIME is in it. The rest of it, and the flag that
    // means nothing, are kept for later ones.
    bool new_time = (flags & CLONE_NEWTIME_) != 0;
    if (flags & ((CSIGNAL_ & ~CLONE_NEWTIME_) | CLONE_DETACHED_))
        return _EINVAL;
    if (exit_signal >= NUM_SIGS)
        return _EINVAL;
    flags = (flags & ~CSIGNAL_) | exit_signal;

    // A thread, or a sibling, ends without a signal; and a stack has a size.
    if ((flags & (CLONE_THREAD_ | CLONE_PARENT_)) && exit_signal != 0)
        return _EINVAL;
    if ((args.stack == 0) != (args.stack_size == 0))
        return _EINVAL;
    qword_t child_stack = args.stack + args.stack_size;
    // clone3's `pidfd` field is CLONE_PIDFD's output slot -- sys_clone_common
    // already implements CLONE_PIDFD by writing the new pidfd's fd number to
    // whatever `ptid` address it's given (the same argument plain clone(2)
    // repurposes for CLONE_PARENT_SETTID vs CLONE_PIDFD; see its comment).
    // Reuse that here instead of rejecting clone3(CLONE_PIDFD) outright --
    // glibc's pidfd_spawn (systemd's posix_spawn_wrapper for every service
    // start) probes clone3+CLONE_PIDFD support before ever calling it for
    // real, so an unconditional ENOSYS here made every service spawn fail.
    guest_addr_t ptid = (flags & CLONE_PIDFD_) ? (guest_addr_t) args.pidfd : (guest_addr_t) args.parent_tid;
    struct cgroup *into = NULL;
    if (args.flags & CLONE_INTO_CGROUP_) {
        struct fd *fd = f_get((fd_t) args.cgroup);
        int err = fd == NULL ? _EBADF : cgroup2_fork_into(fd, (flags & CLONE_THREAD_) != 0, &into);
        if (err < 0)
            return err;
    }
    dword_t res = sys_clone_common_(flags, child_stack, ptid, args.tls, args.child_tid, clear_sighand,
            new_time, into);
    if (into != NULL) {
        cgroup_note_joined(into);
        cgroup_release(into);
    }
    return res;
}

dword_t sys_clone3(addr_t uargs_addr, dword_t size) {
    return sys_clone3_guest(uargs_addr, size);
}

// Whether the caller already has what unshare(2) was asked to split off its
// thread group, signal handlers or address space to itself. None of the three
// can be split off a running process, and Linux does not try either
// (check_unshare_flags): it succeeds when there is nothing to split and
// refuses with EINVAL when there is.
static int unshare_check_shared(dword_t flags) {
    if (!(flags & (CLONE_THREAD_ | CLONE_SIGHAND_ | CLONE_VM_)))
        return 0;
    int err = 0;
    complex_lockt(&pids_lock, 0);
    struct list *threads = &current->group->threads;
    if (threads->next != threads->prev)
        err = _EINVAL;
    else if ((flags & (CLONE_SIGHAND_ | CLONE_VM_)) && current->sighand->refcount > 1)
        err = _EINVAL;
    else if ((flags & CLONE_VM_) && current->mm->refcount > 1) {
        // The count also includes a /proc reader holding the mm for a moment,
        // so look for another task actually running in it, as Linux's
        // current_is_single_threaded does: a CLONE_VM child that is not a
        // thread, or a vfork child that has not yet exec'd.
        struct pid *entry;
        list_for_each_entry(&alive_pids_list, entry, alive) {
            struct task *task = entry->task;
            if (task != NULL && task != current && task->mm == current->mm) {
                err = _EINVAL;
                break;
            }
        }
    }
    unlock(&pids_lock);
    return err;
}

static bool current_is_only_thread(void) {
    complex_lockt(&pids_lock, 0);
    struct list *threads = &current->group->threads;
    bool alone = threads->next == threads->prev;
    unlock(&pids_lock);
    return alone;
}

// Leaving the SEM_UNDO list is what exit does to it (Linux: "CLONE_SYSVSEM is
// equivalent to sys_exit()"). The list here belongs to the whole process, so
// it is applied now only when the caller is the process's only thread; with
// others left sharing it Linux merely detaches the caller, and the others
// keep it -- which AOK's per-process list already amounts to.
static void sysv_undo_leave(void) {
    if (current_is_only_thread())
        sysv_sem_exit(current->ipc_ns, current->group);
}

dword_t sys_unshare(dword_t flags) {
    STRACE("unshare(%#x)", flags);

    // Linux widens the request before it looks at it: an address space takes
    // the signal handlers with it, and those take the thread group.
    if (flags & CLONE_VM_)
        flags |= CLONE_SIGHAND_;
    if (flags & CLONE_SIGHAND_)
        flags |= CLONE_THREAD_;

    // A mount namespace takes the fs_struct with it: the root and working
    // directory it holds are places in the old tree (ksys_unshare).
    if (flags & CLONE_NEWNS_)
        flags |= CLONE_FS_;
    // A user namespace is the whole process's, and takes the fs_struct too.
    if (flags & CLONE_NEWUSER_)
        flags |= CLONE_THREAD_ | CLONE_FS_;
    const dword_t supported = CLONE_THREAD_ | CLONE_SIGHAND_ | CLONE_VM_ |
        CLONE_FILES_ | CLONE_FS_ | CLONE_SYSVSEM_ | CLONE_NEWUTS_ | CLONE_NEWIPC_ | CLONE_NEWNS_ |
        CLONE_NEWUSER_ | CLONE_NEWPID_ | CLONE_NEWNET_ | CLONE_NEWCGROUP_ | CLONE_NEWTIME_;
    // (CLONE_IO is no namespace, and Linux's unshare refuses it as malformed.)
    if (flags & ~supported)
        return _EINVAL;
    int err = unshare_check_shared(flags);
    if (err < 0)
        return err;
    if ((flags & (CLONE_NEWUTS_ | CLONE_NEWIPC_ | CLONE_NEWNS_ | CLONE_NEWPID_ | CLONE_NEWNET_ |
                    CLONE_NEWCGROUP_ | CLONE_NEWTIME_)) &&
            !(flags & CLONE_NEWUSER_) && !ns_capable(current_user_ns(), CAP_SYS_ADMIN_))
        return _EPERM;
    err = sysctl_ns_check(flags, (flags & CLONE_NEWTIME_) != 0);
    if (err < 0)
        return err;

    // Everything that can fail to allocate is allocated before anything
    // changes, so a failure leaves the caller as it was. The user namespace
    // first: the others made by this call belong to it.
    struct user_namespace *new_user = NULL;
    if (flags & CLONE_NEWUSER_) {
        new_user = user_ns_new();
        if (IS_ERR(new_user))
            return (int) PTR_ERR(new_user);
    }
    struct user_namespace *owner = new_user != NULL ? new_user : current_user_ns();
    // A pid namespace for the caller's CHILDREN: the caller stays who it is,
    // where it is, and the next process it forks is the new namespace's init
    // (unshare_pid_namespace). Made last of all below, since nothing after
    // it can fail.
    struct pid_namespace *new_pid = NULL;
    if (flags & CLONE_NEWPID_) {
        // (One made already, for the children to come, allows no second: copy_pid_ns.)
        int pid_err = _EINVAL;
        if (current->pid_ns_for_children == NULL)
            new_pid = pid_ns_new(current->pid_ns, owner, &pid_err);
        if (new_pid == NULL) {
            user_ns_release(new_user);
            return pid_err;
        }
    }
    struct mnt_namespace *old_mnt = mnt_ns_current(), *new_mnt = NULL;
    if (flags & CLONE_NEWNS_) {
        new_mnt = mnt_ns_copy(old_mnt, owner);
        if (new_mnt == NULL) {
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return _ENOMEM;
        }
    }
    struct uts_namespace *new_uts = NULL;
    if (flags & CLONE_NEWUTS_) {
        new_uts = uts_ns_copy(current->uts_ns);
        if (new_uts == NULL) {
            mnt_ns_release(new_mnt);
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return _ENOMEM;
        }
        new_uts->user_ns = user_ns_retain(owner);
    }
    struct ipc_namespace *new_ipc = NULL;
    if (flags & CLONE_NEWIPC_) {
        new_ipc = ipc_ns_new(owner);
        if (new_ipc == NULL) {
            if (new_uts != NULL)
                uts_ns_release(new_uts);
            mnt_ns_release(new_mnt);
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return _ENOMEM;
        }
    }

    if (flags & CLONE_FILES_) {
        err = fdtable_unshare_current();
        if (err < 0) {
            if (new_uts != NULL)
                uts_ns_release(new_uts);
            ipc_ns_release(new_ipc);
            mnt_ns_release(new_mnt);
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return err;
        }
    }

    if ((flags & CLONE_FS_) && current->fs->users != 1) {
        struct fs_info *old_fs = current->fs;
        struct fs_info *new_fs = fs_info_copy(old_fs);
        if (new_fs == NULL) {
            if (new_uts != NULL)
                uts_ns_release(new_uts);
            ipc_ns_release(new_ipc);
            mnt_ns_release(new_mnt);
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return _ENOMEM;
        }
        lock(&current->general_lock, 0);
        fs_info_leave(old_fs);
        current->fs = new_fs;
        unlock(&current->general_lock);
        fs_info_release(old_fs);
    }

    // Into the copy of the tree: the root and working directory, now this
    // task's alone, move to where they are there.
    if (new_mnt != NULL) {
        err = mnt_ns_move_fs(current->fs, old_mnt, new_mnt, true);
        if (err < 0) {
            if (new_uts != NULL)
                uts_ns_release(new_uts);
            ipc_ns_release(new_ipc);
            mnt_ns_release(new_mnt);
            user_ns_release(new_user);
            pid_ns_release(new_pid);
            return err;
        }
        lock(&current->general_lock, 0);
        struct mnt_namespace *dead_mnt = current->mnt_ns;
        current->mnt_ns = new_mnt;
        unlock(&current->general_lock);
        mnt_ns_release(dead_mnt);
    }

    // Into the user namespace: every capability, there and nowhere else.
    if (new_user != NULL) {
        lock(&current->general_lock, 0);
        struct user_namespace *old_user = current->user_ns;
        user_ns_enter(current, new_user);
        atomic_store(&current->group->exec_in_user_ns, false);
        unlock(&current->general_lock);
        user_ns_release(old_user);
    }

    // A network namespace: allocated here, where nothing after it can fail.
    // The caller's sockets stay in the one they were made in.
    if (flags & CLONE_NEWNET_) {
        struct net_namespace *new_net = net_ns_new(owner);
        if (new_net != NULL) {
            lock(&current->general_lock, 0);
            struct net_namespace *old_net = current->net_ns;
            current->net_ns = new_net;
            unlock(&current->general_lock);
            net_ns_release(old_net);
        }
    }
    // A cgroup namespace at the cgroup the caller is in now, the same way.
    if (flags & CLONE_NEWCGROUP_) {
        struct cgroup_namespace *new_cgroup = cgroup_ns_new(owner, NULL);
        if (new_cgroup != NULL) {
            lock(&current->general_lock, 0);
            struct cgroup_namespace *old_cgroup = current->cgroup_ns;
            current->cgroup_ns = new_cgroup;
            unlock(&current->general_lock);
            cgroup_ns_release(old_cgroup);
        }
    }
    // A time namespace for the caller's children, or for the caller when it
    // execs; its own clocks stay as they are.
    if (flags & CLONE_NEWTIME_) {
        struct time_namespace *new_time = time_ns_new(time_ns_for_children(current), owner);
        if (new_time != NULL) {
            lock(&current->general_lock, 0);
            struct time_namespace *old_aside = current->time_ns_for_children;
            current->time_ns_for_children = new_time;
            unlock(&current->general_lock);
            time_ns_release(old_aside);
        }
    }
    if (new_pid != NULL) {
        lock(&current->general_lock, 0);
        struct pid_namespace *old_for_children = current->pid_ns_for_children;
        current->pid_ns_for_children = new_pid;
        unlock(&current->general_lock);
        pid_ns_release(old_for_children);
    }

    // A new IPC namespace leaves the SEM_UNDO list, because its semaphores
    // are out of reach from there.
    if (flags & (CLONE_SYSVSEM_ | CLONE_NEWIPC_))
        sysv_undo_leave();

    if (new_uts != NULL) {
        lock(&current->general_lock, 0);
        struct uts_namespace *old_uts = current->uts_ns;
        current->uts_ns = new_uts;
        unlock(&current->general_lock);
        uts_ns_release(old_uts);
    }
    if (new_ipc != NULL) {
        lock(&current->general_lock, 0);
        struct ipc_namespace *old_ipc = current->ipc_ns;
        current->ipc_ns = new_ipc;
        unlock(&current->general_lock);
        ipc_ns_release(old_ipc);
    }
    return 0;
}

// kcmp(2): tell whether two processes share a kernel resource. systemd is
// the motivating caller -- it uses KCMP_FILE to dedup its fd store and its
// serialization fds across daemon-reexec, and PID 1 logged an
// "arm64 stub syscall 272" ERROR line for every single probe (dozens per
// reload). Linux's return contract for the comparison types is an ORDERING,
// not a boolean: 0 if equal, 1 if the first sorts lower, 2 if higher (the
// kernel obfuscates the pointers before comparing; the ordering just has to
// be consistent within a type, which raw pointers give us).
#define KCMP_FILE_ 0
#define KCMP_VM_ 1
#define KCMP_FILES_ 2
#define KCMP_FS_ 3
#define KCMP_SIGHAND_ 4
#define KCMP_IO_ 5
#define KCMP_SYSVSEM_ 6
#define KCMP_EPOLL_TFD_ 7

static int kcmp_ptr(const void *a, const void *b) {
    if (a == b)
        return 0;
    return a < b ? 1 : 2;
}

static struct fd *kcmp_file(struct task *task, fd_t f) {
    struct fdtable *files = NULL;
    if (task_lock_unless_exiting(task)) {
        if (task->files != NULL)
            files = fdtable_retain(task->files);
        unlock(&task->general_lock);
    }
    if (files == NULL)
        return NULL;
    lock(&files->lock, 0);
    struct fd *fd = fdtable_get(files, f);
    unlock(&files->lock);
    fdtable_release(files);
    return fd;
}

dword_t sys_kcmp(pid_t_ pid1, pid_t_ pid2, dword_t type, dword_t idx1, dword_t idx2) {
    STRACE("kcmp(%d, %d, %d, %d, %d)", pid1, pid2, type, idx1, idx2);
    complex_lockt(&pids_lock, 0);
    struct task *t1 = pid_get_task(pid1);
    struct task *t2 = pid_get_task(pid2);
    if (t1 == NULL || t2 == NULL) {
        unlock(&pids_lock);
        return _ESRCH;
    }
    // Linux: both must be processes the caller may inspect
    // (PTRACE_MODE_READ_REALCREDS), EPERM otherwise -- what two processes
    // share is theirs to tell.
    if (!task_ptrace_may_access(t1, PTRACE_MODE_READ_ | PTRACE_MODE_REALCREDS_) ||
            !task_ptrace_may_access(t2, PTRACE_MODE_READ_ | PTRACE_MODE_REALCREDS_)) {
        unlock(&pids_lock);
        return _EPERM;
    }
    int res;
    switch (type) {
        case KCMP_FILE_: {
            // Same struct fd == same open file description; the pointers are
            // only compared, never dereferenced. Without pids_lock, which a
            // table's lock is not to be waited for under, and with the tables
            // held: one that is exiting has none any more, or is closing it.
            task_ref_cnt_mod(t1, 1);
            task_ref_cnt_mod(t2, 1);
            unlock(&pids_lock);
            struct fd *f1 = kcmp_file(t1, (fd_t) idx1);
            struct fd *f2 = kcmp_file(t2, (fd_t) idx2);
            task_ref_cnt_mod(t1, -1);
            task_ref_cnt_mod(t2, -1);
            if (f1 == NULL || f2 == NULL)
                res = _EBADF;
            else
                res = kcmp_ptr(f1, f2);
            return res;
        }
        case KCMP_VM_: res = kcmp_ptr(t1->mem, t2->mem); break;
        case KCMP_FILES_: res = kcmp_ptr(t1->files, t2->files); break;
        case KCMP_FS_: res = kcmp_ptr(t1->fs, t2->fs); break;
        case KCMP_SIGHAND_: res = kcmp_ptr(t1->sighand, t2->sighand); break;
        // No io_context / sysvsem-undo / epoll-tfd introspection modeled;
        // EOPNOTSUPP matches a kernel built without the facility.
        case KCMP_IO_:
        case KCMP_SYSVSEM_:
        case KCMP_EPOLL_TFD_:
            res = _EOPNOTSUPP;
            break;
        default:
            res = _EINVAL;
            break;
    }
    unlock(&pids_lock);
    return res;
}

dword_t sys_fork(void) {
    return sys_clone(SIGCHLD_, 0, 0, 0, 0);
}

dword_t sys_vfork(void) {
    return sys_clone(CLONE_VFORK_ | CLONE_VM_ | SIGCHLD_, 0, 0, 0, 0);
}

void vfork_notify(struct task *task) {
    if (task == NULL || task->pid > MAX_PID)
        return;

    // Callers already own the task lifetime here, and do_exit() can invoke us
    // while still holding task->general_lock. Re-locking it here self-deadlocks
    // the exiting task and wedges any later pids_lock users behind it. So the
    // handle is claimed with an exchange instead of under a lock.
    //
    // Claiming it (rather than just reading it) is what makes us idempotent,
    // which is required: a vfork child that execs and later exits calls us
    // TWICE, from exec.c and then from exit.c, and must release the child's
    // single reference exactly once.
    struct vfork_info *vfork = atomic_exchange(&task->vfork, NULL);
    if (vfork == NULL)
        return;

    lock(&vfork->lock, 0);
    vfork->done = true;
    notify(&vfork->cond);
    unlock(&vfork->lock);

    vfork_info_release(vfork);
}

// setns(2). `fd` is either a /proc/<pid>/ns/* descriptor, naming one
// namespace (a nonzero `flags` must be its type), or a pidfd, whose process's
// namespaces of every kind `flags` lists are joined together -- all of them
// or, if any check fails, none.
//
// What joining each does, as on Linux:
//
//   mount    the root and working directory become its root (a way out of a
//            chroot, which is why it also needs CAP_SYS_CHROOT)
//   user     the caller holds every capability in it, and keeps its ids. One
//            cannot enter the namespace one is in (EINVAL) -- it would hand
//            its owner's capabilities back -- so the way is only ever down.
//   pid      the caller stays what it is; its children are made there
//            (pid_ns_for_children). Its own namespace or one below it only.
//   network  sockets made from here on are in it; the ones it has stay
//   cgroup   where it looks at the hierarchy from; it stays in its cgroup
//   time     its own clocks and its children's, at once. A thread cannot, with
//            others in the address space (EUSERS).
//
// Each kind takes CAP_SYS_ADMIN over the user namespace that owns the target,
// and in the user namespace the caller will be in afterwards -- the one being
// joined, when one is. The checks run in Linux's order (kernel/nsproxy.c and
// each kind's install): the descriptor, the flags, the target process, and
// then per kind -- user, mnt, uts, ipc, pid, cgroup, net, time. atop joins
// pid 1's UTS namespace to read the host name, and got ENOSYS from a stub
// here; nsenter into a sandbox joins all of them.
dword_t sys_setns(fd_t fd_no, dword_t flags) {
    STRACE("setns(%d, %#x)", fd_no, flags);
    const dword_t all_kinds = CLONE_NEWNS_ | CLONE_NEWCGROUP_ | CLONE_NEWUTS_ | CLONE_NEWIPC_ |
        CLONE_NEWUSER_ | CLONE_NEWPID_ | CLONE_NEWNET_ | CLONE_NEWTIME_;
    struct fd *fd = f_get(fd_no);
    if (fd == NULL)
        return _EBADF;

    struct uts_namespace *uts = NULL;
    struct ipc_namespace *ipc = NULL;
    // The mount, user, pid, network, cgroup and time namespaces to join: NULL is the
    // initial one, which needs no reference; any other is held from here.
    struct mnt_namespace *mnt = NULL;
    struct user_namespace *user = NULL;
    struct pid_namespace *pid = NULL;
    struct net_namespace *net = NULL;
    struct cgroup_namespace *cgroup = NULL;
    struct time_namespace *time = NULL;
    unsigned nstype;
    void *ns;
    int err = 0;
    if (proc_ns_fd_info(fd, &nstype, &ns)) {
        if (flags != 0 && flags != nstype)
            return _EINVAL;
        flags = nstype;
        if (nstype == CLONE_NEWUTS_ && ns != NULL)
            uts = uts_ns_retain(ns);
        if (nstype == CLONE_NEWIPC_ && ns != NULL)
            ipc = ipc_ns_retain(ns);
        if (nstype == CLONE_NEWNS_ && ns != NULL)
            mnt = mnt_ns_retain(ns);
        if (nstype == CLONE_NEWUSER_)
            user = user_ns_retain(ns);
        if (nstype == CLONE_NEWPID_)
            pid = pid_ns_retain(ns);
        if (nstype == CLONE_NEWNET_)
            net = net_ns_retain(ns);
        if (nstype == CLONE_NEWCGROUP_)
            cgroup = cgroup_ns_retain(ns);
        if (nstype == CLONE_NEWTIME_)
            time = time_ns_retain(ns);
    } else {
        // Anything that is neither a namespace fd nor a pidfd is EINVAL too.
        if (flags == 0 || (flags & ~all_kinds))
            return _EINVAL;
        struct task *task = pidfd_task_ref(fd_no, &err);
        if (task == NULL)
            return err == _EBADF ? _EINVAL : err;
        if (!task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_REALCREDS_)) {
            task_ref_cnt_mod(task, -1);
            return _EPERM;
        }
        // One snapshot of the target's namespaces. A process already in its
        // exit (or a zombie) has released them, and has none to join.
        bool gone = true;
        // Not a plain lock: see task_lock_unless_exiting.
        if (task_lock_unless_exiting(task)) {
            if (!task->exiting && task->uts_ns != NULL && task->ipc_ns != NULL) {
                gone = false;
                if (flags & CLONE_NEWUTS_)
                    uts = uts_ns_retain(task->uts_ns);
                if (flags & CLONE_NEWIPC_)
                    ipc = ipc_ns_retain(task->ipc_ns);
                if (flags & CLONE_NEWNS_)
                    mnt = mnt_ns_retain(task->mnt_ns);
                if (flags & CLONE_NEWUSER_)
                    user = user_ns_retain(task->user_ns);
                // (The one it is in, not the one its children are made in.)
                if (flags & CLONE_NEWPID_)
                    pid = pid_ns_retain(task->pid_ns);
                if (flags & CLONE_NEWNET_)
                    net = net_ns_retain(task->net_ns);
                if (flags & CLONE_NEWCGROUP_)
                    cgroup = cgroup_ns_retain(task->cgroup_ns);
                // (The one it is in here too.)
                if (flags & CLONE_NEWTIME_)
                    time = time_ns_retain(task->time_ns);
            }
            unlock(&task->general_lock);
        }
        task_ref_cnt_mod(task, -1);
        if (gone)
            return _ESRCH;
    }

    // The user namespace the caller will be in once this is done, and whether
    // it will hold CAP_SYS_ADMIN and CAP_SYS_CHROOT there: asked of what it
    // holds now, which over a namespace it may join is everything.
    struct user_namespace *cred_ns = current_user_ns();
    if (flags & CLONE_NEWUSER_) {
        if (user == cred_ns)
            err = _EINVAL;
        else if (!current_is_only_thread() || current->fs->users != 1)
            err = _EINVAL;
        else if (!ns_capable(user, CAP_SYS_ADMIN_))
            err = _EPERM;
        else
            cred_ns = user;
    }
    bool admin = ns_capable(cred_ns, CAP_SYS_ADMIN_);
    if (err == 0 && (flags & CLONE_NEWNS_)) {
        if (!ns_capable(mnt != NULL ? mnt->user_ns : NULL, CAP_SYS_ADMIN_) || !admin ||
                !ns_capable(cred_ns, CAP_SYS_CHROOT_))
            err = _EPERM;
        // Whatever else is asked for with it. This refused a shared fs_struct
        // only when the mount namespace was asked for alone, as Linux did:
        // given other kinds as well, Linux validates a private copy of the
        // fs_struct -- which nobody shares, so the test passes -- and then
        // writes the new root and working directory into the real, shared
        // one (commit_nsset), leaving the process it is shared with in its
        // old mount namespace with a root in this one. CVE-2026-99844; the
        // 6.12.107 measured here still does it. Refused outright instead.
        else if (current->fs->users != 1)
            err = _EINVAL;
    }
    if (err == 0 && (flags & CLONE_NEWUTS_) &&
            (!ns_capable(uts != NULL ? uts->user_ns : NULL, CAP_SYS_ADMIN_) || !admin))
        err = _EPERM;
    if (err == 0 && (flags & CLONE_NEWIPC_) &&
            (!ns_capable(ipc != NULL ? ipc->user_ns : NULL, CAP_SYS_ADMIN_) || !admin))
        err = _EPERM;
    if (err == 0 && (flags & CLONE_NEWPID_)) {
        if (!ns_capable(pid != NULL ? pid->user_ns : NULL, CAP_SYS_ADMIN_) || !admin)
            err = _EPERM;
        // The one the caller is in, or one below it: there is no way up, and
        // none across.
        else if (!pid_ns_in(pid, current->pid_ns))
            err = _EINVAL;
    }
    if (err == 0 && (flags & CLONE_NEWCGROUP_) &&
            (!ns_capable(cgroup != NULL ? cgroup->user_ns : NULL, CAP_SYS_ADMIN_) || !admin))
        err = _EPERM;
    if (err == 0 && (flags & CLONE_NEWNET_) &&
            (!ns_capable(net != NULL ? net->user_ns : NULL, CAP_SYS_ADMIN_) || !admin))
        err = _EPERM;
    if (err == 0 && (flags & CLONE_NEWTIME_)) {
        if (!current_is_only_thread())
            err = _EUSERS;
        else if (!ns_capable(time != NULL ? time->user_ns : NULL, CAP_SYS_ADMIN_) || !admin)
            err = _EPERM;
    }

    // Into the mount namespace first, the one step here that can fail: the
    // root and working directory both become its root (mntns_install).
    if (err == 0 && (flags & CLONE_NEWNS_))
        err = mnt_ns_move_fs(current->fs, mnt_ns_current(), mnt, false);
    if (err < 0) {
        if (uts != NULL)
            uts_ns_release(uts);
        if (ipc != NULL)
            ipc_ns_release(ipc);
        mnt_ns_release(mnt);
        user_ns_release(user);
        pid_ns_release(pid);
        net_ns_release(net);
        cgroup_ns_release(cgroup);
        time_ns_release(time);
        return err;
    }
    if (flags & CLONE_NEWUSER_) {
        lock(&current->general_lock, 0);
        struct user_namespace *old_user = current->user_ns;
        user_ns_enter(current, user); // the reference taken above
        atomic_store(&current->group->exec_in_user_ns, false);
        unlock(&current->general_lock);
        user_ns_release(old_user);
    }
    if (flags & CLONE_NEWNS_) {
        lock(&current->general_lock, 0);
        struct mnt_namespace *old_mnt = current->mnt_ns;
        current->mnt_ns = mnt; // the reference taken above, or NULL
        unlock(&current->general_lock);
        mnt_ns_release(old_mnt);
    }
    if (flags & CLONE_NEWPID_) {
        // Its own namespace is where its children are made when nothing is
        // set aside, which is how that is written down.
        lock(&current->general_lock, 0);
        struct pid_namespace *old_for_children = current->pid_ns_for_children;
        if (pid == current->pid_ns) {
            current->pid_ns_for_children = NULL;
            pid_ns_release(pid);
        } else {
            current->pid_ns_for_children = pid; // the reference taken above
        }
        unlock(&current->general_lock);
        pid_ns_release(old_for_children);
    }
    if (flags & CLONE_NEWNET_) {
        lock(&current->general_lock, 0);
        struct net_namespace *old_net = current->net_ns;
        current->net_ns = net; // the reference taken above, or NULL
        unlock(&current->general_lock);
        net_ns_release(old_net);
    }
    if (flags & CLONE_NEWCGROUP_) {
        lock(&current->general_lock, 0);
        struct cgroup_namespace *old_cgroup = current->cgroup_ns;
        current->cgroup_ns = cgroup; // the reference taken above, or NULL
        unlock(&current->general_lock);
        cgroup_ns_release(old_cgroup);
    }
    if (flags & CLONE_NEWTIME_) {
        time_ns_settle(time);
        lock(&current->general_lock, 0);
        struct time_namespace *old_time = current->time_ns, *old_aside = current->time_ns_for_children;
        current->time_ns = time; // the reference taken above, or NULL
        current->time_ns_for_children = NULL;
        unlock(&current->general_lock);
        time_ns_release(old_time);
        time_ns_release(old_aside);
    }
    // Linux leaves the SEM_UNDO list on any IPC setns, even into the
    // namespace the caller is already in.
    if (flags & CLONE_NEWIPC_)
        sysv_undo_leave();
    if (uts != NULL) {
        lock(&current->general_lock, 0);
        struct uts_namespace *old_uts = current->uts_ns;
        current->uts_ns = uts;
        unlock(&current->general_lock);
        uts_ns_release(old_uts);
    }
    if (ipc != NULL) {
        lock(&current->general_lock, 0);
        struct ipc_namespace *old_ipc = current->ipc_ns;
        current->ipc_ns = ipc;
        unlock(&current->general_lock);
        ipc_ns_release(old_ipc);
    }
    return 0;
}
