#if __linux__
// pull in RUSAGE_THREAD
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/resource.h>
#elif __APPLE__
// pull in thread_info and friends
#include <mach/mach.h>
#else
#error
#endif

#include <limits.h>
#include <stdint.h>
#include <time.h>
#include <string.h>
#include <pthread.h>
#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"
#include "platform/platform.h"
#include "util/sync.h"

static bool resource_valid(int resource) {
    return resource >= 0 && resource < RLIMIT_NLIMITS_;
}

static int rlimit_get(struct task *task, int resource, struct rlimit_ *limit) {
    if (!resource_valid(resource))
        return _EINVAL;
    struct tgroup *group = task->group;
    lock(&group->lock, 0);
    *limit = group->limits[resource];
    unlock(&group->lock);
    return 0;
}

// Linux's do_prlimit. The old limit and the new are one step: two threads that
// each swapped a new one in were given the same old one, and a hard limit just
// lowered could be put back up by a call that had looked at it before.
//
// The rule about raising a hard limit is about the target's ceiling, not the
// caller's: prlimit64 can name another process.
static int rlimit_set(struct task *task, int resource, struct rlimit_ limit, struct rlimit_ *old) {
    if (!resource_valid(resource))
        return _EINVAL;
    // A soft limit above the hard one is EINVAL. Accepting it let any process
    // raise its soft limit past a hard limit an administrator had set -- and
    // the soft limit is the one enforced, so the hard limit meant nothing.
    if (limit.cur > limit.max)
        return _EINVAL;
    // No table is ever larger than fs.nr_open, root's no more than another's.
    if (resource == RLIMIT_NOFILE_ && limit.max > (rlim_t_) fs_nr_open_value())
        return _EPERM;
    bool may_raise = current_capable(CAP_SYS_RESOURCE_);
    struct tgroup *group = task->group;
    lock(&group->lock, 0);
    if (limit.max > group->limits[resource].max && !may_raise) {
        unlock(&group->lock);
        return _EPERM;
    }
    if (old != NULL)
        *old = group->limits[resource];
    group->limits[resource] = limit;
    unlock(&group->lock);
    // A CPU limit is watched by the process's CPU sampler; see
    // rlimit_cpu_due_locked.
    if (resource == RLIMIT_CPU_ && limit.cur != RLIM_INFINITY_)
        cpu_limit_watch(group);
    // The stack bound is cached in the address space, because the page-fault
    // path cannot take group->lock (see struct mem's stack_top comment), so a
    // change to RLIMIT_STACK has to be pushed there. gnulib's "working
    // sigaltstack" probe does exactly this -- drops the limit to 1 MB and then
    // overflows on purpose -- so honouring it only at exec would miss the
    // case this exists for.
    //
    // Pushed for every target, not just the caller, since Linux applies it at
    // once: it reads the rlimit at fault time. Until build 556 a third party's
    // change waited for the target's next exec. That covered prlimit64 on
    // another process, and also on the caller's own tgid from a non-leader
    // thread, which resolves to the leader and so never looked like `current`.
    //
    // RLIMIT_MEMLOCK is cached there as well, and for the same reason: a
    // locked stack may not grow past it (struct mem's memlock_limit_pages).
    if (resource == RLIMIT_MEMLOCK_) {
        bool unlimited = limit.cur == RLIM_INFINITY_;
        if (task == current) {
            if (current->mm != NULL)
                mem_set_memlock_limit(&current->mm->mem, (uint64_t) limit.cur, unlimited);
        } else if (task_lock_unless_exiting(task)) {
            // As for RLIMIT_STACK below.
            if (task->mm != NULL)
                mem_set_memlock_limit(&task->mm->mem, (uint64_t) limit.cur, unlimited);
            unlock(&task->general_lock);
        }
    }
    if (resource == RLIMIT_STACK_) {
        uint64_t bytes = limit.cur == RLIM_INFINITY_ ? 0 : (uint64_t) limit.cur;
        if (task == current) {
            if (current->mm != NULL)
                mem_set_stack_bounds(&current->mm->mem, 0, bytes);
        } else {
            // general_lock keeps task->mm alive for the store: exit releases
            // it and exec replaces it under the same lock. The store itself
            // is one atomic, so a fault on another CPU needs nothing more.
            // exec re-reads the limit after installing the new space (see
            // elf_exec), so a change racing an exec is not lost either way.
            // Not a plain lock: prlimit64 holds a reference on the target,
            // which an exiting target waits for with this lock held
            // (task_lock_unless_exiting, kernel/task.c).
            if (task_lock_unless_exiting(task)) {
                if (task->mm != NULL)
                    mem_set_stack_bounds(&task->mm->mem, 0, bytes);
                unlock(&task->general_lock);
            }
        }
    }
    return 0;
}

// The soft limit alone, which is one word and takes no lock: every write asks
// for RLIMIT_FSIZE's.
rlim_t_ rlimit(int resource) {
    if (!resource_valid(resource))
        die("invalid resource %d", resource);
    return __atomic_load_n(&current->group->limits[resource].cur, __ATOMIC_RELAXED);
}

struct rlimit_ rlimit_both(int resource) {
    struct rlimit_ limit;
    if (rlimit_get(current, resource, &limit) != 0)
        die("invalid resource %d", resource);
    return limit;
}

// RLIMIT_CPU: Linux's check_process_timers. At the hard limit the process is
// sent SIGKILL; at the soft limit, SIGXCPU, and the soft limit goes up by a
// second so the next SIGXCPU comes a second of CPU later -- which getrlimit
// then reports, as it does on Linux. When soft and hard are equal (bash's
// `ulimit -t`) the hard check comes first and SIGKILL is all there is.
//
// Nothing enforced it: a 1 s limit was still not reached after 4 s of CPU.
// The process's CPU sampler (kernel/time.c, the one ITIMER_PROF uses) asks
// this, and sends what it answers; a guest thread's own timer tick is not
// enough, because the amd64 engine can run a tight loop that makes syscalls
// without ever taking one. Call with group->lock held; returns the signal
// due, or 0.
int rlimit_cpu_due_locked(struct tgroup *group, uint64_t used_ns) {
    rlim_t_ soft = group->limits[RLIMIT_CPU_].cur;
    rlim_t_ hard = group->limits[RLIMIT_CPU_].max;
    if (soft == RLIM_INFINITY_)
        return 0;
    // Seconds, and a limit too large to count in nanoseconds is one nothing
    // will reach.
    const uint64_t max_s = UINT64_MAX / 1000000000ull;
    if (hard != RLIM_INFINITY_ && hard <= max_s && used_ns >= hard * 1000000000ull)
        return SIGKILL_;
    if (soft <= max_s && used_ns >= soft * 1000000000ull) {
        group->limits[RLIMIT_CPU_].cur = soft + 1;
        return SIGXCPU_;
    }
    return 0;
}

int rlimit_set_own(int resource, struct rlimit_ limit) {
    return rlimit_set(current, resource, limit, NULL);
}

static int do_getrlimit32(int resource, struct rlimit32_ *rlimit32) {
    STRACE("getlimit(%d)", resource);
    struct rlimit_ rlimit;
    int err = rlimit_get(current, resource, &rlimit);
    if (err < 0)
        return err;
    STRACE(" {cur=%#llx, max=%#llx}", (unsigned long long) rlimit.cur, (unsigned long long) rlimit.max);

    rlimit32->max = rlimit.max;
    rlimit32->cur = rlimit.cur;
    return 0;
}

dword_t sys_getrlimit32(dword_t resource, addr_t rlim_addr) {
    struct rlimit32_ rlimit;
    int err = do_getrlimit32(resource, &rlimit);
    if (err < 0)
        return err;
    if (user_put(rlim_addr, rlimit))
        return _EFAULT;
    return 0;
}

dword_t sys_getrlimit64_guest(dword_t resource, guest_addr_t rlim_addr) {
    struct rlimit_ rlimit;
    int err = rlimit_get(current, resource, &rlimit);
    if (err < 0)
        return err;
    if (user_put(rlim_addr, rlimit))
        return _EFAULT;
    return 0;
}

dword_t sys_getrlimit64(dword_t resource, addr_t rlim_addr) {
    return sys_getrlimit64_guest(resource, rlim_addr);
}

dword_t sys_old_getrlimit32(dword_t resource, addr_t rlim_addr) {
    struct rlimit32_ rlimit;
    int err = do_getrlimit32(resource, &rlimit);
    if (err < 0)
        return err;

    // This version of the call is for programs that aren't aware of rlim_t
    // being 64 bit. RLIM_INFINITY looks like -1 when truncated to 32 bits.
    if (rlimit.cur > INT_MAX)
        rlimit.cur = INT_MAX;
    if (rlimit.max > INT_MAX)
        rlimit.max = INT_MAX;

    if (user_put(rlim_addr, rlimit))
        return _EFAULT;
    return 0;
}

dword_t sys_setrlimit32(dword_t resource, addr_t rlim_addr) {
    struct rlimit_ rlimit;
    if (user_get(rlim_addr, rlimit))
        return _EFAULT;
    STRACE("setrlimit(%d, {cur=%#llx, max=%#llx})", resource, (unsigned long long) rlimit.cur, (unsigned long long) rlimit.max);
    return rlimit_set(current, resource, rlimit, NULL);
}

dword_t sys_setrlimit64(dword_t resource, addr_t rlim_addr) {
    return sys_setrlimit64_guest(resource, rlim_addr);
}

dword_t sys_setrlimit64_guest(dword_t resource, guest_addr_t rlim_addr) {
    struct rlimit_ rlimit;
    if (user_get(rlim_addr, rlimit))
        return _EFAULT;
    return rlimit_set(current, resource, rlimit, NULL);
}

dword_t sys_prlimit64(pid_t_ pid, dword_t resource, addr_t new_limit_addr, addr_t old_limit_addr) {
    return sys_prlimit64_guest(pid, resource, new_limit_addr, old_limit_addr);
}

dword_t sys_prlimit64_guest(pid_t_ pid, dword_t resource, guest_addr_t new_limit_addr, guest_addr_t old_limit_addr) {
    STRACE("prlimit64(%d, %d)", pid, resource);
    // In Linux's order: the new limit is read before anything is asked, and the
    // old one written once the new is in force.
    struct rlimit_ limit, old;
    if (new_limit_addr != 0) {
        if (user_get(new_limit_addr, limit))
            return _EFAULT;
        STRACE(" new={cur=%#llx, max=%#llx}", (unsigned long long) limit.cur, (unsigned long long) limit.max);
    }
    // Any nonzero pid was EINVAL -- including the caller's OWN pid, which is
    // the form glibc's prlimit(2) wrapper and the read-and-write-in-one-call
    // idiom both use, and what `prlimit --pid N` passes.
    struct task *task = current;
    bool release = false;
    if (pid != 0 && pid != current->pid) {
        // See sched_task_for: pid_get_task_ref locks internally.
        task = pid_get_task_ref(pid);
        if (task == NULL)
            return _ESRCH;
        release = true;
        // Another process's limits are readable and writable only by a
        // caller whose real ids are ALL of the target's -- real, effective
        // and saved uid and gid -- or with CAP_SYS_RESOURCE: Linux's
        // check_prlimit_permission. Comparing the real uid alone let a user
        // change the limits of a setuid program it had started, which runs
        // as someone else, and make it fail wherever it chose.
        if (!current_capable(CAP_SYS_RESOURCE_) &&
                (current->uid != task->uid || current->uid != task->euid ||
                 current->uid != task->suid || current->gid != task->gid ||
                 current->gid != task->egid || current->gid != task->sgid)) {
            task_ref_cnt_mod(task, -1);
            return _EPERM;
        }
    }
    int err = new_limit_addr != 0 ? rlimit_set(task, resource, limit, &old) : rlimit_get(task, resource, &old);
    if (release)
        task_ref_cnt_mod(task, -1);
    if (err < 0)
        return err;
    if (old_limit_addr != 0) {
        STRACE(" old={cur=%#llx, max=%#llx}", (unsigned long long) old.cur, (unsigned long long) old.max);
        if (user_put(old_limit_addr, old))
            return _EFAULT;
    }
    return 0;
}

// The largest resident page count that could possibly be true: every page of
// host RAM. Cached -- get_mem_usage() is a host call and this is a constant for
// the life of the process, while getrusage is not especially rare.
//
// This is a plausibility bound, not a fix for what produces an implausible
// sample. That is a lock-free page-table walk that can read a leaf array
// another thread is freeing (see the comment in task_maxrss_kb, and
// docs/build_554_musts.md). What the bound does is stop one torn read becoming
// a permanent, latched, user-visible lie.
static size_t maxrss_plausible_pages(void) {
    static size_t cached;
    if (cached == 0) {
        uint64_t total = get_mem_usage().total;        // bytes of host RAM
        cached = total > 0 ? (size_t) (total / PAGE_SIZE) : (size_t) -1;
    }
    return cached;
}

// Peak resident size in KB: the address space's own high-water mark (VmHWM,
// mem_rss_pages_peak), folded into the one kept on the mm and the task, so a
// later read never reports less than an earlier one saw -- which is what "max"
// means -- and an exec, which replaces the mm, does not forget the old one. It
// was the mapped-page count at whenever someone asked, which counted pages the
// process never used and missed any peak nobody sampled.
size_t task_maxrss_kb(struct task *task) {
    // The address space is PINNED for the walk, and reading task->mm without
    // doing so was a use-after-free that killed the emulator.
    //
    // do_exit does `mm_release(task->mm); task->mm = NULL;` with neither
    // pids_lock nor anything else held, and mm_release's refcount can reach
    // zero and enter mem_destroy -- which frees every page-table chunk and
    // NULLs pgdir_root and pgdir_root_bitmap -- while task->mm still points at
    // the dying mm. A sampler that read the pointer in that window walked a
    // half-destroyed page table.
    //
    // MEASURED: the guest regression suite killed the whole emulator on the
    // devuan-arm64 leg with SIGSEGV at address 0x50, stack
    // mem_next_chunk_root <- mem_page_count_walk <- mem_mapped_page_count <-
    // task_maxrss_kb <- rusage_fill_task_counters <- rusage_get_task <-
    // rusage_get_group_of <- cpu_time_now_of <- itimer_vprof_sampler_notify <-
    // timer_thread. An ITIMER_PROF sampler firing on another thread's task
    // while that task exits.
    //
    // trylock, and skip the fresh sample if it fails, for the reason
    // fs/proc/root.c's collect_mem_page_stats documents: do_exit spins in
    // exit_wait_backoff() while holding general_lock, so blocking here can
    // deadlock. And SKIP THE LOCK ENTIRELY if this thread already holds it,
    // which is do_exit's own call a few lines before it releases the mm --
    // that one is safe by construction and must not be turned into a
    // trylock failure, or the exit-time sample that latches the final peak
    // would be lost.
    // The lock is held ACROSS the walk rather than used to take a reference,
    // and that is deliberate. Retaining the mm and releasing it afterwards
    // would make this thread the last referrer whenever the task exits in
    // between -- and mm_release then runs mem_destroy right here, on the timer
    // thread, which has no `current` and must never tear an address space down
    // (a ->close waiting on a guest process would never be woken). Holding
    // general_lock instead keeps task->mm alive without ever owning a
    // reference to it, because do_exit holds the same lock across
    // `mm_release(task->mm); task->mm = NULL;`.
    bool held_by_us = current == task &&
        pthread_equal(task->general_lock.owner, pthread_self());
    if (!held_by_us && trylock(&task->general_lock) != 0)
        return task->maxrss_kb;     // mid-exit; the latched value is the answer
    struct mm *mm = task->mm;
    if (mm != NULL) {
        size_t pages = mem_rss_pages_peak(&mm->mem);
        // This used to be a lock-free page-table walk, and it is a high-water
        // mark -- a latch. One torn read of a page table another thread was
        // mutating became the permanent answer for the life of the address
        // space, and then, because a forked child used to inherit it, for
        // every descendant too. The counter cannot tear that way, but the
        // bound below costs nothing and stays.
        //
        // Seen on device: ru_maxrss reporting 2,819,362,696 KB -- 2.7 TB --
        // from a process whose real peak was about 4 MB, reproducibly for
        // every process in one shell's subtree and never in a fresh one.
        //
        // Refuse to latch a sample that cannot be real. The bound has to be
        // PHYSICAL memory, not the address space: a 64-bit guest's page_limit
        // is astronomical, so bounding by it accepts everything and catches
        // nothing -- which is exactly what a first attempt at this did, and it
        // let 2.7 TB through again on the next device run. Resident memory, by
        // definition, cannot exceed the memory that exists.
        if (pages <= maxrss_plausible_pages() && pages > mm->rss_pages_hwm)
            mm->rss_pages_hwm = pages;
        size_t kb = mm->rss_pages_hwm * (PAGE_SIZE / 1024);
        if (kb > task->maxrss_kb)
            task->maxrss_kb = kb;
    }
    if (!held_by_us)
        unlock(&task->general_lock);
    // With the address space already gone (do_exit), or not lockable because
    // the task is mid-exit, the latched value is all there is -- and it is the
    // right answer.
    return task->maxrss_kb;
}

// Everything getrusage reports that is not CPU time. Only utime/stime were
// ever filled, so every other field came back 0 -- and 0 is a value Linux
// cannot produce for a process that has run at all: `time -v` printed a peak
// RSS of 0 KB, Python's resource module reported no faults, and wait4
// supervisors measuring a child's memory saw nothing.
//
// ru_majflt stays 0 on purpose. A major fault means the page had to come from
// storage; AOK's guest memory is host memory throughout, so no fault here ever
// does, and inventing them would be worse than reporting none.
static void rusage_fill_task_counters(struct rusage_ *rusage, struct task *task) {
    if (task == NULL)
        return;
    rusage->minflt = (dword_t) task->minflt;
    rusage->nvcsw = (dword_t) task->nvcsw;
    // Linux counts these in 512-byte blocks, from the same file-backed traffic
    // /proc/<pid>/io reports as read_bytes/write_bytes.
    rusage->inblock = (dword_t) (atomic_load_explicit(&task->io.read_bytes, memory_order_relaxed) / 512);
    rusage->oublock = (dword_t) (atomic_load_explicit(&task->io.write_bytes, memory_order_relaxed) / 512);
    rusage->maxrss = (dword_t) task_maxrss_kb(task);
}

static void timeval_add_(struct timeval_ *to, const struct timeval_ *more) {
    to->sec += more->sec;
    to->usec += more->usec;
    if (to->usec >= 1000000) {
        to->usec -= 1000000;
        to->sec++;
    }
}

// A host thread's time is what the task has used since this machine was started
// or restored; the rest came with the image.
static void cpu_usage_add_before(struct rusage_ *rusage, struct task *task) {
    timeval_add_(&rusage->utime, &task->cpu_before_utime);
    timeval_add_(&rusage->stime, &task->cpu_before_stime);
}

// The calling host thread's user and system time, and nothing else.
static struct rusage_ cpu_usage_self(void) {
    struct rusage_ rusage;
    memset(&rusage, 0, sizeof(rusage));

#if __linux__
    struct rusage usage;
    if (getrusage(RUSAGE_THREAD, &usage) != 0) {
        // Handle error appropriately, e.g., log an error or set default values
        perror("getrusage failed");
        return rusage;
    }
    rusage.utime.sec = usage.ru_utime.tv_sec;
    rusage.utime.usec = usage.ru_utime.tv_usec;
    rusage.stime.sec = usage.ru_stime.tv_sec;
    rusage.stime.usec = usage.ru_stime.tv_usec;
#elif __APPLE__
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    // pthread_mach_thread_np, not mach_thread_self: the latter hands back a
    // new send right every call, and this never gave it back. do_exit asks
    // here for every thread that exits, so each guest thread ever created left
    // one dead port name behind -- and iOS kills an app that holds too many.
    // On the M4 iPad the regression suite's churn reached the limit about four
    // roots in: EXC_RESOURCE, "Exceeded system-wide per-process Port Limit
    // (114882 ports)", the app gone mid-run. /proc/ish/host_ports counts them;
    // tests/manual/host_port_leak.c is the witness.
    if (thread_info(pthread_mach_thread_np(pthread_self()), THREAD_BASIC_INFO,
                (thread_info_t) &info, &count) != KERN_SUCCESS) {
        // Handle error appropriately
        printk("ERROR: thread_info failed (rusage_get_current()\n");
        return rusage;
    }
    rusage.utime.sec = info.user_time.seconds;
    rusage.utime.usec = info.user_time.microseconds;
    rusage.stime.sec = info.system_time.seconds;
    rusage.stime.usec = info.system_time.microseconds;
    // An older kernel's thread_info leaves out the calling thread's current
    // run on the CPU (host_thread_cpu_ns_self, kernel/task.c): count it, as
    // user time, so getrusage and times() agree with the thread's own clock.
    uint64_t own_usec = host_thread_cpu_ns_self() / 1000;
    uint64_t sys_usec = (uint64_t) rusage.stime.sec * 1000000 + (uint64_t) rusage.stime.usec;
    uint64_t user_usec = (uint64_t) rusage.utime.sec * 1000000 + (uint64_t) rusage.utime.usec;
    if (own_usec > user_usec + sys_usec) {
        user_usec = own_usec - sys_usec;
        rusage.utime.sec = user_usec / 1000000;
        rusage.utime.usec = user_usec % 1000000;
    }
#endif
    if (current != NULL)
        cpu_usage_add_before(&rusage, current);
    return rusage;
}

struct rusage_ rusage_get_current(void) {
    struct rusage_ rusage = cpu_usage_self();
    rusage_fill_task_counters(&rusage, current);
    return rusage;
}

// A live thread other than the caller: its user and system time, and nothing
// else. cpu_usage_self() can only report the *calling* host thread's own usage
// (getrusage(RUSAGE_THREAD) and mach_thread_self() are both self-only) --
// summing across a whole thread group needs a way to query a different
// thread's host pthread from here.
static struct rusage_ cpu_usage_other(struct task *task) {
    struct rusage_ rusage;
    memset(&rusage, 0, sizeof(rusage));
#if __linux__
    // pthread_getcpuclockid's clock only reports combined user+system time --
    // unlike getrusage(RUSAGE_THREAD), there's no Linux API to read another
    // thread's split utime/stime from outside that thread. Attribute the
    // combined figure to utime; this undercounts stime for live sibling
    // threads specifically (the calling thread and already-exited siblings,
    // see the rusage_add call sites in kernel/exit.c, are still split
    // correctly), which is still far closer to correct than ignoring them.
    clockid_t clock_id;
    if (pthread_getcpuclockid(task->thread, &clock_id) != 0)
        return rusage;
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0)
        return rusage;
    rusage.utime.sec = ts.tv_sec;
    rusage.utime.usec = ts.tv_nsec / 1000;
#elif __APPLE__
    // pthread_mach_thread_np converts a pthread_t from any thread in this
    // process into its Mach thread port, so thread_info works cross-thread --
    // Mach ports are valid process-wide, not just for the calling thread.
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    mach_port_t port = pthread_mach_thread_np(task->thread);
    if (thread_info(port, THREAD_BASIC_INFO, (thread_info_t) &info, &count) != KERN_SUCCESS)
        return rusage;
    rusage.utime.sec = info.user_time.seconds;
    rusage.utime.usec = info.user_time.microseconds;
    rusage.stime.sec = info.system_time.seconds;
    rusage.stime.usec = info.system_time.microseconds;
#endif
    cpu_usage_add_before(&rusage, task);
    return rusage;
}

// Usage for a live thread other than the caller.
struct rusage_ rusage_get_task(struct task *task) {
    if (task == current)
        return rusage_get_current();
    struct rusage_ rusage = cpu_usage_other(task);
    // The non-CPU counters live on the task and are readable from here; only
    // the user/system split needs the host thread.
    rusage_fill_task_counters(&rusage, task);
    return rusage;
}

void siginfo_child_times(struct siginfo_ *info, struct task *task) {
    struct rusage_ usage;
    if (task->exit_rusage_counted) {    // a leader gone before its threads
        usage.utime = task->exit_utime;
        usage.stime = task->exit_stime;
    } else {
        usage = task == current ? cpu_usage_self() : cpu_usage_other(task);
    }
    info->child.utime = clock_from_timeval(usage.utime);
    info->child.stime = clock_from_timeval(usage.stime);
}

static void timeval_add(struct timeval_ *dst, struct timeval_ *src) {
    dst->sec += src->sec;
    dst->usec += src->usec;
    if (dst->usec >= 1000000) {
        dst->usec -= 1000000;
        dst->sec++;
    }
}

void rusage_add(struct rusage_ *dst, struct rusage_ *src) {
    timeval_add(&dst->utime, &src->utime);
    timeval_add(&dst->stime, &src->stime);
    // Everything but the CPU times used to be dropped here, so even once the
    // per-task counters existed a RUSAGE_SELF (which sums the process's
    // threads) or a RUSAGE_CHILDREN total came back at zero again.
    dst->minflt += src->minflt;
    dst->majflt += src->majflt;
    dst->nvcsw += src->nvcsw;
    dst->nivcsw += src->nivcsw;
    dst->inblock += src->inblock;
    dst->oublock += src->oublock;
    dst->nsignals += src->nsignals;
    // maxrss is a peak, not a total: Linux reports the largest any one of them
    // reached, and summing would claim a footprint that never existed.
    if (src->maxrss > dst->maxrss)
        dst->maxrss = src->maxrss;
}

// Process-wide usage: real Linux's getrusage(RUSAGE_SELF) and
// clock_gettime(CLOCK_PROCESS_CPUTIME_ID) both sum every thread in the
// process, not just the caller. group->rusage already accumulates each
// thread's final usage as it exits (see kernel/exit.c); add every
// currently-live thread's usage on top of that baseline.
//
// Under group->lock alone: a thread joins and leaves group->threads under both
// it and pids_lock, and hands its usage over to group->rusage under it
// (do_exit). It used to take pids_lock as well, and hold it while it asked the
// host about each thread -- half a microsecond apiece -- so every process on
// the machine that asked for its CPU time waited for the others, and so did
// every fork, exit and look-up of a pid.
//
// Takes an explicit group rather than assuming current->group, so it can be
// called from a context with no meaningful `current` (e.g. the setitimer
// VIRTUAL/PROF sampler, which runs on its own bare timer thread).
//
// With `counters` false, only utime and stime are summed and filled. That is
// the half /proc/<pid>/stat prints, and the other half is not free: the
// maxrss sample in rusage_fill_task_counters trylocks each thread and walks
// its address space's page table, and ps, top and htop read that file for
// every process on every refresh.
//
// `children` adds what the process's reaped descendants used, which is
// Linux's RUSAGE_BOTH.
static struct rusage_ group_usage(struct tgroup *group, bool counters,
        bool children) {
    lock(&group->lock, 0);
    struct rusage_ rusage;
    memset(&rusage, 0, sizeof(rusage));
    if (counters) {
        rusage = group->rusage;
    } else {
        rusage.utime = group->rusage.utime;
        rusage.stime = group->rusage.stime;
    }
    struct task *t;
    list_for_each_entry(&group->threads, t, group_links) {
        // An exiting thread is on this list for a long stretch AFTER do_exit
        // has already rolled its final usage into group->rusage above --
        // adding a live sample on top counted the same CPU twice, and the
        // inflated figure collapsed back as soon as exit_tgroup() unlinked it.
        // getrusage(RUSAGE_SELF) and CLOCK_PROCESS_CPUTIME_ID therefore ran
        // BACKWARDS across a pthread_join, by exactly the joined thread's own
        // CPU time (measured: 2 violations in 200 join-then-fork cycles on the
        // devuan-arm64 guest, each drop within 1% of the worker's 60ms). A
        // guest computing a delta from two such reads gets a negative number.
        if (t->exit_rusage_counted)
            continue;
        struct rusage_ live;
        memset(&live, 0, sizeof(live));
        // The mirror image at the other end of a thread's life: a clone is
        // linked into this list by copy_task() well before task_start() gives
        // it a host thread, and until then task->thread still holds the
        // CREATING thread's pthread (task_create_ copies the whole struct).
        // Sampling it added the creator's entire accumulated CPU time a second
        // time, then retracted it once the real thread started -- 141 backward
        // steps in 300 pthread_create/join cycles, each the size of the
        // creating thread's own balance. Same guard get_emulated_per_cpu_usage
        // uses on the /proc/stat side; `current` is exempt because
        // rusage_get_task reads the calling thread directly and never touches
        // task->thread (which is how pid 1, whose host thread predates
        // task_start, still reports its own CPU).
        if (t == current || t->host_thread_started) {
            if (counters)
                live = rusage_get_task(t);
            else
                live = t == current ? cpu_usage_self() : cpu_usage_other(t);
            if (!counters)
                live.minflt = (dword_t) t->minflt;  // /proc/PID/stat has it too
        } else if (counters) {
            // No CPU of its own yet, but the non-CPU counters are readable
            // and are what pid 1 contributes on the sampler-thread path.
            rusage_fill_task_counters(&live, t);
        }
        rusage_add(&rusage, &live);
    }
    if (children)
        rusage_add(&rusage, &group->children_rusage);
    unlock(&group->lock);
    return rusage;
}

struct rusage_ rusage_get_group_both(struct tgroup *group) {
    return group_usage(group, true, true);
}

struct rusage_ rusage_get_group_of(struct tgroup *group) {
    return group_usage(group, true, false);
}

struct rusage_ rusage_get_group_cpu_of(struct tgroup *group) {
    return group_usage(group, false, false);
}

// One thread's own user and system time: /proc/<pid>/task/<tid>/stat. Asked
// of its host thread only when the group walk above would ask it -- never
// before task_start has given the task a host thread of its own, when
// task->thread is still its creator's and the creator's whole balance would
// show up here and then vanish. And not once do_exit has rolled the thread's
// final usage into group->rusage: that is when it recorded exit_utime and
// exit_stime, and from then on those are the answer, as a zombie's times are
// on Linux. The host thread is on its way out by then, and a pthread_t that
// has exited can come to name a different thread.
struct rusage_ rusage_get_thread_cpu(struct task *task) {
    struct rusage_ rusage;
    memset(&rusage, 0, sizeof(rusage));
    lock(&task->group->lock, 0);
    if (task->exit_rusage_counted) {
        rusage.utime = task->exit_utime;
        rusage.stime = task->exit_stime;
    } else if (task == current) {
        rusage = cpu_usage_self();
    } else if (task->host_thread_started) {
        rusage = cpu_usage_other(task);
    }
    unlock(&task->group->lock);
    return rusage;
}

// Not asked through `current`, which the writer of an image sets to the task it
// is writing without being its thread.
void task_usage_ckpt_save(struct task *task, bool whole_group, struct task_usage_ckpt *out) {
    struct task *saved = current;
    current = NULL;
    *out = (struct task_usage_ckpt) {
        .minflt = task->minflt,
        .nvcsw = task->nvcsw,
        .maxrss_kb = task->maxrss_kb,
    };
    if (task->group != NULL) {
        struct rusage_ own = rusage_get_thread_cpu(task);
        out->utime = own.utime;
        out->stime = own.stime;
        struct rusage_ all = whole_group ? rusage_get_group_cpu_of(task->group) : (struct rusage_) {0};
        lock(&task->group->lock, 0);
        out->exited = whole_group ? all : task->group->rusage;
        out->children = task->group->children_rusage;
        memcpy(out->io_dead, &task->group->io_dead, sizeof(out->io_dead));
        unlock(&task->group->lock);
    }
    memcpy(out->io, &task->io, sizeof(out->io));
    current = saved;
}

// `ended`: a zombie, or a main thread that has gone before the others, whose own
// time is in its process's already.
void task_usage_ckpt_load(struct task *task, bool ended, const struct task_usage_ckpt *in) {
    _Static_assert(sizeof(in->io) == sizeof(task->io), "struct task_usage_ckpt's io[]");
    task->minflt = in->minflt;
    task->nvcsw = in->nvcsw;
    task->maxrss_kb = in->maxrss_kb;
    memcpy(&task->io, in->io, sizeof(in->io));
    task->cpu_before_utime = in->utime;
    task->cpu_before_stime = in->stime;
    // Its cgroup's own count came with the image too.
    task->cgroup_cpu_user = (uint64_t) in->utime.sec * 1000000 + in->utime.usec;
    task->cgroup_cpu_system = (uint64_t) in->stime.sec * 1000000 + in->stime.usec;
    lock(&task->group->lock, 0);
    if (ended) {
        task->exit_utime = in->utime;
        task->exit_stime = in->stime;
        task->exit_rusage_counted = true;
    }
    if (task->group->leader == task) {
        task->group->rusage = in->exited;
        task->group->children_rusage = in->children;
        memcpy(&task->group->io_dead, in->io_dead, sizeof(in->io_dead));
    }
    unlock(&task->group->lock);
}

struct rusage_ rusage_get_group(void) {
    return rusage_get_group_of(current->group);
}

int write_guest_rusage_abi(enum guest_abi abi, guest_addr_t addr, const struct rusage_ *rusage) {
    // Generic 64-bit rusage layout is shared by amd64 and arm64 (callers
    // pass current->abi, so arm64 was getting the i386 32-bit layout).
    if (guest_abi_is_64bit(abi)) {
        struct amd64_rusage_ guest = {
            .utime = {.sec = rusage->utime.sec, .usec = rusage->utime.usec},
            .stime = {.sec = rusage->stime.sec, .usec = rusage->stime.usec},
            .maxrss = rusage->maxrss,
            .ixrss = rusage->ixrss,
            .idrss = rusage->idrss,
            .isrss = rusage->isrss,
            .minflt = rusage->minflt,
            .majflt = rusage->majflt,
            .nswap = rusage->nswap,
            .inblock = rusage->inblock,
            .oublock = rusage->oublock,
            .msgsnd = rusage->msgsnd,
            .msgrcv = rusage->msgrcv,
            .nsignals = rusage->nsignals,
            .nvcsw = rusage->nvcsw,
            .nivcsw = rusage->nivcsw,
        };
        if (user_put(addr, guest))
            return _EFAULT;
    } else {
        if (user_put(addr, *rusage))
            return _EFAULT;
    }
    return 0;
}

dword_t sys_getrusage_guest(dword_t who, guest_addr_t rusage_addr) {
    struct rusage_ rusage;
    switch (who) {
        case RUSAGE_THREAD_:
            // Just the calling host thread's own usage.
            rusage = rusage_get_current();
            break;
        case RUSAGE_SELF_:
            rusage = rusage_get_group();
            break;
        case RUSAGE_CHILDREN_:
            lock(&current->group->lock, 0);
            rusage = current->group->children_rusage;
            unlock(&current->group->lock);
            break;
        default:
            return _EINVAL;
    }
    if (write_guest_rusage_abi(current->abi, rusage_addr, &rusage))
        return _EFAULT;
    return 0;
}

dword_t sys_getrusage(dword_t who, addr_t rusage_addr) {
    return sys_getrusage_guest(who, rusage_addr);
}

int_t sys_sched_getaffinity(pid_t_ pid, dword_t cpusetsize, addr_t cpuset_addr) {
    return sys_sched_getaffinity_guest(pid, cpusetsize, cpuset_addr);
}

static uint64_t sched_cpus_all(void) {
    int cpus = get_cpu_count_allowed();
    return cpus >= 64 ? UINT64_MAX : ((uint64_t) 1 << cpus) - 1;
}

uint64_t sched_cpus_allowed(struct task *task) {
    uint64_t all = sched_cpus_all();
    // (None left of it: a save from a machine that had more.)
    uint64_t mask = atomic_load_explicit(&task->cpu_mask, memory_order_relaxed) & all;
    return mask != 0 ? mask : all;
}

int sched_cpus_allowed_count(struct task *task) {
    int cpus = get_cpu_count_allowed();
    return cpus > 64 ? cpus : __builtin_popcountll(sched_cpus_allowed(task));
}

int_t sys_sched_getaffinity_guest(pid_t_ pid, dword_t cpusetsize, guest_addr_t cpuset_addr) {
    STRACE("sched_getaffinity(%d, %d, %#x)", pid, cpusetsize, cpuset_addr);

    // Handle pid check separately for clarity
    uint64_t allowed;
    if (pid != 0) {
        struct task *task = pid_get_task_ref(pid);
        if (task == NULL)
            return _ESRCH;
        allowed = sched_cpus_allowed(task);
        task_ref_cnt_mod(task, -1);
    } else {
        allowed = sched_cpus_allowed(current);
    }

    // The CPUs a task may run on, 0..N-1: on iOS fewer than /proc/cpuinfo and
    // /sys list, as under a cpuset (see get_cpu_count_allowed). The Go runtime
    // sizes GOMAXPROCS from this, and nproc reports it.
    long cpus = get_cpu_count_allowed();

    // The real kernel returns a cpumask whose length is a multiple of the
    // guest's sizeof(long): 8 bytes on amd64, 4 on i386. Returning a
    // non-conforming size (the old cpus/8+1, e.g. a single byte) is mishandled
    // by musl's __get_nprocs -- which backs nproc and sysconf(_SC_NPROCESSORS_*)
    // on Alpine -- causing it to report a single CPU. glibc masks this by
    // falling back to /proc, so it only surfaced on the amd64/musl guest. Match
    // the kernel's sizing so the count is correct everywhere.
    size_t unit = guest_abi_is_64bit(current->abi) ? sizeof(uint64_t) : sizeof(uint32_t);
    size_t bytes_for_cpus = (size_t) (cpus + 7) / 8;
    size_t mask_size = ((bytes_for_cpus + unit - 1) / unit) * unit;
    if (mask_size == 0)
        mask_size = unit;
    if (cpusetsize < mask_size)
        return _EINVAL;

    char cpuset[mask_size];
    memset(cpuset, 0, mask_size);

    // Set bits for each CPU
    for (long i = 0; i < cpus; i++)
        if (cpus > 64 || (allowed >> i & 1))
            bit_set((size_t) i, cpuset);

    // Write to user space, handle error separately
    if (user_write(cpuset_addr, cpuset, mask_size))
        return _EFAULT;

    // Return the number of bytes written
    return (int_t) mask_size;
}

int_t sys_sched_setaffinity(pid_t_ pid, dword_t cpusetsize, addr_t cpuset_addr) {
    return sys_sched_setaffinity_guest(pid, cpusetsize, cpuset_addr);
}

// Kept, and told to whoever asks. It was taken and forgotten, so `taskset -c 0`
// changed nothing `nproc` or a runtime's own count could see.
int_t sys_sched_setaffinity_guest(pid_t_ pid, dword_t cpusetsize, guest_addr_t cpuset_addr) {
    STRACE("sched_setaffinity(%d, %d, %#llx)", pid, cpusetsize, (unsigned long long) cpuset_addr);
    // CPUs past the last are left out, and so are the bytes for them.
    uint64_t mask = 0;
    size_t size = cpusetsize < sizeof(mask) ? cpusetsize : sizeof(mask);
    if (size != 0 && user_read(cpuset_addr, &mask, size))
        return _EFAULT;
    struct task *task = current;
    if (pid == 0)
        task_ref_cnt_mod(task, 1);
    else if ((task = pid_get_task_ref(pid)) == NULL)
        return _ESRCH;
    int_t err = 0;
    if (current->euid != task->euid && current->euid != task->uid && !current_capable(CAP_SYS_NICE_))
        err = _EPERM;
    // (With more CPUs than the mask has room for, all of them it stays.)
    else if (get_cpu_count_allowed() <= 64 && (mask &= sched_cpus_all()) == 0)
        err = _EINVAL;
    else
        atomic_store_explicit(&task->cpu_mask, get_cpu_count_allowed() <= 64 ? mask : 0, memory_order_relaxed);
    task_ref_cnt_mod(task, -1);
    return err;
}

// AOK does not act on nice at all -- there is no scheduler here to bias. What
// it must do is REMEMBER it. getpriority returned a flat 0 on the raw syscall,
// and the raw syscall's convention is 20-nice, so libc decoded that as
// niceness 20 -- a value Linux cannot produce (the range is -20..19). `nice`,
// `renice` and every runtime that reads its own niceness back saw a process
// that was somehow below the lowest possible priority, and setpriority
// accepted anything and changed nothing, so `renice 5 $$` reported success and
// the next read still said 20.
#define PRIO_PROCESS_ 0
#define PRIO_PGRP_    1
#define PRIO_USER_    2

static bool prio_target_matches(struct task *task, int_t which, pid_t_ who) {
    // Only what the caller's pid namespace holds, by the numbers and ids its
    // namespaces know (kernel/pid_ns.h, kernel/user_ns.h).
    if (!task_visible(task))
        return false;
    switch (which) {
        case PRIO_PROCESS_:
            return who == 0 ? task == current : task->pid == current_pid_global(who);
        case PRIO_PGRP_:
            return task->group->pgid == (who == 0 ? current->group->pgid : current_pid_global(who));
        case PRIO_USER_:
            // The REAL uid, as Linux matches it.
            return task->uid == (who == 0 ? current->uid : current_make_kuid((uid_t_) who));
    }
    return false;
}

static bool prio_which_valid(int_t which) {
    return which >= PRIO_PROCESS_ && which <= PRIO_USER_;
}

int_t sys_getpriority(int_t which, pid_t_ who) {
    STRACE("getpriority(%d, %d)", which, who);
    if (!prio_which_valid(which))
        return _EINVAL;
    int_t best = 0;
    bool found = false;
    lock(&pids_lock, 0);
    for (dword_t p = 1; p < MAX_PID; p++) {
        struct task *task = pid_get_task_global(p);
        if (task == NULL || !prio_target_matches(task, which, who))
            continue;
        if (!found || task->nice < best)
            best = task->nice;
        found = true;
    }
    unlock(&pids_lock);
    if (!found)
        return _ESRCH;
    // Linux reports the highest priority (lowest nice) of everything matched,
    // biased by 20 so the raw syscall never returns a negative for a call that
    // succeeded. libc subtracts it back out.
    return 20 - best;
}

static bool sched_nice_allowed(struct task *task, int_t nice);

int_t sys_setpriority(int_t which, pid_t_ who, int_t prio) {
    STRACE("setpriority(%d, %d, %d)", which, who, prio);
    if (!prio_which_valid(which))
        return _EINVAL;
    // Linux clamps rather than refusing: setpriority(..., 99) succeeds and
    // leaves the process at 19.
    if (prio > 19)
        prio = 19;
    if (prio < -20)
        prio = -20;

    int_t err = 0;
    bool found = false;
    bool privileged = current_capable(CAP_SYS_NICE_);
    lock(&pids_lock, 0);
    for (dword_t p = 1; p < MAX_PID; p++) {
        struct task *task = pid_get_task_global(p);
        if (task == NULL || !prio_target_matches(task, which, who))
            continue;
        found = true;
        // Somebody else's process is not yours to renice.
        if (!privileged && task->uid != current->uid && task->uid != current->euid) {
            err = _EPERM;
            continue;
        }
        // Raising priority -- lowering the nice value -- needs CAP_SYS_NICE,
        // or an RLIMIT_NICE that covers it.
        // Linux answers EACCES here, not EPERM.
        if (!privileged && prio < task->nice && !sched_nice_allowed(task, prio)) {
            err = _EACCES;
            continue;
        }
        task->nice = prio;
    }
    unlock(&pids_lock);
    if (!found)
        return _ESRCH;
    return err;
}

#define SCHED_OTHER_ 0
#define SCHED_FIFO_  1
#define SCHED_RR_    2
#define SCHED_BATCH_ 3
#define SCHED_IDLE_  5
#define SCHED_DEADLINE_ 6
#define SCHED_RESET_ON_FORK_ 0x40000000

// struct sched_attr, sched_setattr's and sched_getattr's. The first 48 bytes
// are its first version, and the two util fields its second.
struct sched_attr_ {
    dword_t size;
    dword_t policy;
    qword_t flags;
    sdword_t nice;
    dword_t priority;
    qword_t runtime, deadline, period;
    dword_t util_min, util_max;
};
#define SCHED_ATTR_SIZE_VER0_ 48
#define SCHED_ATTR_SIZE_VER1_ 56
static_assert(sizeof(struct sched_attr_) == SCHED_ATTR_SIZE_VER1_, "sched_attr layout");

#define SCHED_FLAG_RESET_ON_FORK_ 0x01
#define SCHED_FLAG_KEEP_POLICY_   0x08
#define SCHED_FLAG_KEEP_PARAMS_   0x10
#define SCHED_FLAG_UTIL_CLAMP_    0x60
#define SCHED_FLAG_ALL_           0x7f

static bool sched_policy_realtime(int_t policy) {
    return policy == SCHED_FIFO_ || policy == SCHED_RR_;
}

// Resolve a pid argument the way the sched_* calls take one: 0 means the
// caller. Returns a task with a reference taken (release with
// task_ref_cnt_mod(-1)), or NULL with *err set.
static struct task *sched_task_for(pid_t_ pid, int_t *err) {
    *err = 0;
    if (pid < 0) {
        *err = _EINVAL;
        return NULL;
    }
    if (pid == 0 || pid == current->pid) {
        task_ref_cnt_mod(current, 1);
        return current;
    }
    // NOT under pids_lock: pid_get_task_ref takes it itself, and it is not
    // recursive. (pid_get_task, the non-ref form, is the one that requires the
    // caller to hold it -- the header comment covers both and means the
    // second.)
    struct task *task = pid_get_task_ref(pid);
    if (task == NULL)
        *err = _ESRCH;
    return task;
}

// Linux's is_nice_reduction: may a task whose RLIMIT_NICE is this have this
// niceness without privilege? The limit is 20 - nice, 40 for -20 to 1 for 19.
static bool sched_nice_allowed(struct task *task, int_t nice) {
    struct rlimit_ limit;
    return rlimit_get(task, RLIMIT_NICE_, &limit) >= 0 && (rlim_t_) (20 - nice) <= limit.cur;
}

// Linux's user_check_sched_setscheduler: does the change need CAP_SYS_NICE?
static bool sched_change_privileged(struct task *task, int_t policy, bool reset_on_fork,
        const struct sched_attr_ *attr) {
    int_t old = task->sched_policy & ~SCHED_RESET_ON_FORK_;
    if ((policy == SCHED_OTHER_ || policy == SCHED_BATCH_) &&
            attr->nice < task->nice && !sched_nice_allowed(task, attr->nice))
        return true;
    if (sched_policy_realtime(policy)) {
        struct rlimit_ limit;
        if (rlimit_get(task, RLIMIT_RTPRIO_, &limit) < 0)
            limit.cur = 0;
        if (policy != old && limit.cur == 0)
            return true;
        if ((int_t) attr->priority > task->sched_rt_priority && attr->priority > limit.cur)
            return true;
    }
    if (policy == SCHED_DEADLINE_)
        return true;
    // SCHED_IDLE counts as below nice 19, so leaving it is a raise -- measured:
    // SCHED_IDLE then SCHED_BATCH is EPERM.
    if (old == SCHED_IDLE_ && policy != SCHED_IDLE_ && !sched_nice_allowed(task, task->nice))
        return true;
    if (current->euid != task->euid && current->euid != task->uid)
        return true;
    return (task->sched_policy & SCHED_RESET_ON_FORK_) && !reset_on_fork;
}

// Linux's __checkparam_dl: the runtime at least 1 us, within the deadline,
// that within the period, and the top bit of neither set.
static bool sched_deadline_params_ok(const struct sched_attr_ *attr) {
    qword_t period = attr->period != 0 ? attr->period : attr->deadline;
    return attr->deadline != 0 && attr->runtime >= 1024 &&
        !(attr->deadline >> 63) && !(period >> 63) &&
        period >= attr->deadline && attr->deadline >= attr->runtime;
}

// Linux's __sched_setscheduler, for all three calls that set a policy.
// `policy` is -1 to keep the one the task has.
//
// AOK runs every task on a host thread and does not schedule them itself, so a
// policy is recorded rather than acted on, as a nice value is. Recording it is
// still the point: SCHED_BATCH and SCHED_IDLE were once refused outright with
// EINVAL, so `chrt -b`, `chrt -i`, background indexers demoting themselves and
// anything setting SCHED_RESET_ON_FORK (pipewire clients, the chromium
// sandbox) got a hard failure from a call Linux always accepts.
//
// The realtime policies are recorded for whoever Linux would give them to:
// CAP_SYS_NICE, or RLIMIT_RTPRIO, which is 0 for everyone until something
// raises it. They used to be EPERM for root too, because nothing here can
// preempt and accepting one promises a latency AOK cannot keep. But root is
// never refused on Linux, so nothing that asks as root handles it: a systemd
// service with CPUSchedulingPolicy=rr did not start at all. A program with no
// privilege asks and is refused, as there, and goes on without.
//
// SCHED_DEADLINE is different: Linux promises the time or refuses, by admission
// control. AOK has none to promise, and EBUSY is that refusal.
static int_t sched_set(struct task *task, int_t policy, const struct sched_attr_ *attr) {
    bool reset_on_fork;
    if (policy < 0) {
        reset_on_fork = (task->sched_policy & SCHED_RESET_ON_FORK_) != 0;
        policy = task->sched_policy & ~SCHED_RESET_ON_FORK_;
    } else {
        reset_on_fork = (attr->flags & SCHED_FLAG_RESET_ON_FORK_) != 0;
        if (policy > SCHED_DEADLINE_ || policy == 4)
            return _EINVAL;
    }
    if (attr->flags & ~(qword_t) SCHED_FLAG_ALL_)
        return _EINVAL;
    // A non-realtime policy takes priority 0 and nothing else; a realtime one
    // takes 1..99. Measured on Linux 6.12: SCHED_BATCH with priority 1 is
    // EINVAL, SCHED_FIFO with priority 0 is EINVAL.
    if (attr->priority > 99 || (policy == SCHED_DEADLINE_ && !sched_deadline_params_ok(attr)) ||
            sched_policy_realtime(policy) != (attr->priority != 0))
        return _EINVAL;
    if (sched_change_privileged(task, policy, reset_on_fork, attr) &&
            !current_capable(CAP_SYS_NICE_))
        return _EPERM;
    // No utilization clamping, as on a kernel built without CONFIG_UCLAMP_TASK
    // (Debian's is).
    if (attr->flags & SCHED_FLAG_UTIL_CLAMP_)
        return _EOPNOTSUPP;
    if (policy == SCHED_DEADLINE_)
        return _EBUSY;
    // Keeping the parameters keeps the policy as well: Linux's __setscheduler
    // sets the two together or not at all (measured on 6.12).
    if (attr->flags & SCHED_FLAG_KEEP_PARAMS_)
        policy = task->sched_policy & ~SCHED_RESET_ON_FORK_;
    task->sched_policy = policy | (reset_on_fork ? SCHED_RESET_ON_FORK_ : 0);
    if (!(attr->flags & SCHED_FLAG_KEEP_PARAMS_)) {
        task->sched_rt_priority = (int_t) attr->priority;
        if (policy == SCHED_OTHER_ || policy == SCHED_BATCH_)
            task->nice = attr->nice;
    }
    return 0;
}

// See kernel/resource.h: Linux's sched_fork.
void sched_reset_for_child(struct task *task) {
    if (!(task->sched_policy & SCHED_RESET_ON_FORK_))
        return;
    task->sched_policy &= ~SCHED_RESET_ON_FORK_;
    if (sched_policy_realtime(task->sched_policy)) {
        task->sched_policy = SCHED_OTHER_;
        task->sched_rt_priority = 0;
        task->nice = 0;
    } else if (task->nice < 0) {
        task->nice = 0;
    }
}

int_t sys_sched_setattr(pid_t_ pid, addr_t attr_addr, dword_t flags) {
    return sys_sched_setattr_guest(pid, attr_addr, flags);
}

// Linux's sched_copy_attr. A caller built for a longer struct than this one is
// taken if what is past the end is zero, and otherwise told E2BIG with the
// length this kernel knows written into its `size`.
static int_t sched_attr_read(guest_addr_t attr_addr, struct sched_attr_ *attr) {
    dword_t size;
    *attr = (struct sched_attr_) {};
    if (user_get(attr_addr, size))
        return _EFAULT;
    if (size == 0)
        size = SCHED_ATTR_SIZE_VER0_;
    bool too_big = size < SCHED_ATTR_SIZE_VER0_ || size > PAGE_SIZE;
    for (dword_t at = sizeof(*attr); !too_big && at < size; at++) {
        byte_t extra;
        if (user_get(attr_addr + at, extra))
            return _EFAULT;
        too_big = extra != 0;
    }
    if (too_big) {
        size = sizeof(*attr);
        // The answer is E2BIG whether or not this can be written.
        if (user_put(attr_addr, size))
            return _E2BIG;
        return _E2BIG;
    }
    if (user_read(attr_addr, attr, size < sizeof(*attr) ? size : sizeof(*attr)))
        return _EFAULT;
    if ((attr->flags & SCHED_FLAG_UTIL_CLAMP_) && size < SCHED_ATTR_SIZE_VER1_)
        return _EINVAL;
    if (attr->nice < -20)
        attr->nice = -20;
    if (attr->nice > 19)
        attr->nice = 19;
    return 0;
}

int_t sys_sched_setattr_guest(pid_t_ pid, guest_addr_t attr_addr, dword_t flags) {
    STRACE("sched_setattr(%d, %#llx, %#x)", pid, (unsigned long long) attr_addr, flags);
    if (attr_addr == 0 || pid < 0 || flags != 0)
        return _EINVAL;
    struct sched_attr_ attr;
    int_t err = sched_attr_read(attr_addr, &attr);
    if (err < 0)
        return err;
    if ((int_t) attr.policy < 0)
        return _EINVAL;
    struct task *task = sched_task_for(pid, &err);
    if (task == NULL)
        return err;
    if (attr.flags & SCHED_FLAG_KEEP_PARAMS_) {
        attr.nice = task->nice;
        attr.priority = (dword_t) task->sched_rt_priority;
    }
    err = sched_set(task, attr.flags & SCHED_FLAG_KEEP_POLICY_ ? -1 : (int_t) attr.policy, &attr);
    task_ref_cnt_mod(task, -1);
    return err;
}

int_t sys_sched_getattr(pid_t_ pid, addr_t attr_addr, dword_t size, dword_t flags) {
    return sys_sched_getattr_guest(pid, attr_addr, size, flags);
}

int_t sys_sched_getattr_guest(pid_t_ pid, guest_addr_t attr_addr, dword_t size, dword_t flags) {
    STRACE("sched_getattr(%d, %#llx, %u, %#x)", pid, (unsigned long long) attr_addr, size, flags);
    if (attr_addr == 0 || pid < 0 || size > PAGE_SIZE || size < SCHED_ATTR_SIZE_VER0_ || flags != 0)
        return _EINVAL;
    int_t err;
    struct task *task = sched_task_for(pid, &err);
    if (task == NULL)
        return err;
    struct sched_attr_ attr = {
        .size = size < sizeof(attr) ? size : sizeof(attr),
        .policy = (dword_t) (task->sched_policy & ~SCHED_RESET_ON_FORK_),
        .flags = task->sched_policy & SCHED_RESET_ON_FORK_ ? SCHED_FLAG_RESET_ON_FORK_ : 0,
    };
    // One or the other: a realtime task's nice is not reported.
    if (sched_policy_realtime((int_t) attr.policy))
        attr.priority = (dword_t) task->sched_rt_priority;
    else
        attr.nice = task->nice;
    task_ref_cnt_mod(task, -1);
    if (user_write(attr_addr, &attr, attr.size))
        return _EFAULT;
    return 0;
}

int_t sys_sched_getparam(pid_t_ pid, addr_t param_addr) {
    return sys_sched_getparam_guest(pid, param_addr);
}

int_t sys_sched_getparam_guest(pid_t_ pid, guest_addr_t param_addr) {
    int_t err;
    if (param_addr == 0)
        return _EINVAL;
    struct task *task = sched_task_for(pid, &err);
    if (task == NULL)
        return err;
    int_t sched_priority = task->sched_rt_priority;
    task_ref_cnt_mod(task, -1);
    if (user_put(param_addr, sched_priority))
        return _EFAULT;
    return 0;
}

// sched_setscheduler and sched_setparam (Linux's do_sched_setscheduler): a
// negative pid or no pointer, then the copy, then the lookup, and only then
// what the policy makes of the priority. The nice value stays as it is.
static int_t sched_set_legacy(pid_t_ pid, int_t policy, guest_addr_t param_addr) {
    if (param_addr == 0 || pid < 0)
        return _EINVAL;
    int_t sched_priority;
    if (user_get(param_addr, sched_priority))
        return _EFAULT;
    int_t err;
    struct task *task = sched_task_for(pid, &err);
    if (task == NULL)
        return err;
    struct sched_attr_ attr = {.nice = task->nice, .priority = (dword_t) sched_priority};
    if (policy >= 0 && (policy & SCHED_RESET_ON_FORK_)) {
        attr.flags |= SCHED_FLAG_RESET_ON_FORK_;
        policy &= ~SCHED_RESET_ON_FORK_;
    }
    err = sched_set(task, policy, &attr);
    task_ref_cnt_mod(task, -1);
    return err;
}

int_t sys_sched_setparam(pid_t_ pid, addr_t param_addr) {
    return sys_sched_setparam_guest(pid, param_addr);
}

int_t sys_sched_setparam_guest(pid_t_ pid, guest_addr_t param_addr) {
    return sched_set_legacy(pid, -1, param_addr);
}

int_t sys_sched_rr_get_interval(pid_t_ pid, addr_t tp_addr) {
    return sys_sched_rr_get_interval_guest(pid, tp_addr);
}

static int_t rr_interval_out(enum guest_abi abi, pid_t_ pid, guest_addr_t tp_addr) {
    if (pid < 0)
        return _EINVAL;
    if (pid != 0) {
        struct task *task = pid_get_task_ref(pid);
        if (task == NULL)
            return _ESRCH;
        task_ref_cnt_mod(task, -1);
    }
    // Default RR quantum is 100ms (same as Linux SCHED_RR default)
    if (guest_abi_is_64bit(abi)) {
        struct timespec64_ tp = { .sec = 0, .nsec = 100000000 };
        if (user_put(tp_addr, tp))
            return _EFAULT;
    } else {
        struct timespec_ tp = { .sec = 0, .nsec = 100000000 };
        if (user_put(tp_addr, tp))
            return _EFAULT;
    }
    return 0;
}

int_t sys_sched_rr_get_interval_guest(pid_t_ pid, guest_addr_t tp_addr) {
    return rr_interval_out(current->abi, pid, tp_addr);
}

int_t sys_sched_rr_get_interval_time64(pid_t_ pid, addr_t tp_addr) {
    return rr_interval_out(GUEST_ABI_AMD64, pid, tp_addr);
}

// nice(2), which i386 has as a call of its own. It answers 0, not the new value,
// and refuses with EPERM where setpriority says EACCES.
int_t sys_nice(int_t increment) {
    STRACE("nice(%d)", increment);
    if (increment > 40)
        increment = 40;
    if (increment < -40)
        increment = -40;
    int_t nice = current->nice + increment;
    if (nice > 19)
        nice = 19;
    if (nice < -20)
        nice = -20;
    if (increment < 0 && !current_capable(CAP_SYS_NICE_) && !sched_nice_allowed(current, nice))
        return _EPERM;
    current->nice = nice;
    return 0;
}

int_t sys_sched_getscheduler(pid_t_ pid) {
    STRACE("sched_getscheduler(%d)", pid);
    int_t err;
    struct task *task = sched_task_for(pid, &err);
    if (task == NULL)
        return err;
    // Including the SCHED_RESET_ON_FORK flag, which is what Linux returns.
    int_t policy = task->sched_policy;
    task_ref_cnt_mod(task, -1);
    return policy;
}
int_t sys_sched_setscheduler(pid_t_ pid, int_t policy, addr_t param_addr) {
    return sys_sched_setscheduler_guest(pid, policy, param_addr);
}

int_t sys_sched_setscheduler_guest(pid_t_ pid, int_t policy, guest_addr_t param_addr) {
    STRACE("sched_setscheduler(%d, %#x)", pid, policy);
    if (policy < 0)
        return _EINVAL;
    return sched_set_legacy(pid, policy, param_addr);
}

// A constant table on Linux -- it says what the policy's range IS, not what
// this caller may set. Reporting EINVAL for SCHED_FIFO made a runtime that
// asks the range before deciding whether to try conclude the policy does not
// exist, which is a different thing from not being allowed to use it.
int_t sys_sched_get_priority_max(int_t policy) {
    STRACE("sched_get_priority_max(%d)", policy);
    switch (policy) {
        case SCHED_OTHER_: case SCHED_BATCH_: case SCHED_IDLE_: case SCHED_DEADLINE_: return 0;
        case SCHED_FIFO_: case SCHED_RR_: return 99;
        default: return _EINVAL;
    }
}

int_t sys_sched_get_priority_min(int_t policy) {
    STRACE("sched_get_priority_min(%d)", policy);
    switch (policy) {
        case SCHED_OTHER_: case SCHED_BATCH_: case SCHED_IDLE_: case SCHED_DEADLINE_: return 0;
        case SCHED_FIFO_: case SCHED_RR_: return 1;
        default: return _EINVAL;
    }
}

// I/O priorities: AOK's host schedules its own I/O, so like a nice value one is
// kept and told back, by the same rules. ionice, and backup tools that put
// themselves in the idle class, read back what they set.
#define IOPRIO_WHO_PROCESS_ 1
#define IOPRIO_WHO_USER_ 3
#define IOPRIO_CLASS_SHIFT_ 13
enum { IOPRIO_CLASS_NONE_, IOPRIO_CLASS_RT_, IOPRIO_CLASS_BE_, IOPRIO_CLASS_IDLE_ };

// The one process, or the first, from *next on, of a group or a user, by
// setpriority's rules (whose `which` starts from 0). With pids_lock held.
static struct task *ioprio_target(int_t which, pid_t_ who, dword_t *next) {
    if (which == IOPRIO_WHO_PROCESS_ && *next == 1) {
        *next = MAX_PID;
        struct task *task = who == 0 ? current : pid_get_task_global(current_pid_global(who));
        return task != NULL && task_visible(task) ? task : NULL;
    }
    while (*next < MAX_PID) {
        struct task *task = pid_get_task_global((*next)++);
        if (task != NULL && prio_target_matches(task, which - IOPRIO_WHO_PROCESS_, who))
            return task;
    }
    return NULL;
}

int_t sys_ioprio_set(int_t which, pid_t_ who, int_t ioprio) {
    STRACE("ioprio_set(%d, %d, %#x)", which, who, ioprio);
    int class = ioprio >> IOPRIO_CLASS_SHIFT_, level = ioprio & ((1 << IOPRIO_CLASS_SHIFT_) - 1);
    switch (class) {
        case IOPRIO_CLASS_RT_:
        case IOPRIO_CLASS_BE_:
            if (class == IOPRIO_CLASS_RT_ && !current_capable(CAP_SYS_ADMIN_) && !current_capable(CAP_SYS_NICE_))
                return _EPERM;
            if (level >= 8)
                return _EINVAL;
            break;
        case IOPRIO_CLASS_IDLE_:
            break;
        case IOPRIO_CLASS_NONE_:
            if (level != 0)
                return _EINVAL;
            break;
        default:
            return _EINVAL;
    }
    if (which < IOPRIO_WHO_PROCESS_ || which > IOPRIO_WHO_USER_)
        return _EINVAL;
    bool privileged = current_capable(CAP_SYS_NICE_);
    int_t err = _ESRCH;
    lock(&pids_lock, 0);
    dword_t next = 1;
    for (struct task *task; (task = ioprio_target(which, who, &next)) != NULL; ) {
        // It stops at one that is not the caller's to change.
        err = privileged || task->uid == current->euid || task->uid == current->uid ? 0 : _EPERM;
        if (err < 0)
            break;
        atomic_store_explicit(&task->ioprio, (uint16_t) ioprio, memory_order_relaxed);
    }
    unlock(&pids_lock);
    return err;
}

// Of one process, what was set. Of several, the best any of them has, and one
// that never said has what its nice value comes to.
int_t sys_ioprio_get(int_t which, pid_t_ who) {
    STRACE("ioprio_get(%d, %d)", which, who);
    if (which < IOPRIO_WHO_PROCESS_ || which > IOPRIO_WHO_USER_)
        return _EINVAL;
    int_t best = _ESRCH;
    lock(&pids_lock, 0);
    dword_t next = 1;
    for (struct task *task; (task = ioprio_target(which, who, &next)) != NULL; ) {
        int_t ioprio = atomic_load_explicit(&task->ioprio, memory_order_relaxed);
        if (which != IOPRIO_WHO_PROCESS_ && ioprio >> IOPRIO_CLASS_SHIFT_ == IOPRIO_CLASS_NONE_)
            ioprio = IOPRIO_CLASS_BE_ << IOPRIO_CLASS_SHIFT_ | (task->nice + 20) / 5;
        if (best < 0 || ioprio < best)
            best = ioprio;
    }
    unlock(&pids_lock);
    return best;
}
