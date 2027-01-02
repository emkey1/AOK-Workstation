#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <inttypes.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif
#include "kernel/net_ns.h"
#include "kernel/ns_ckpt.h"
#include "kernel/pid_ns.h"
#include "kernel/time_ns.h"
#include "kernel/user_ns.h"
#include "emu/memory.h"
#include "kernel/ipc_ns.h"
#include "kernel/uts.h"
#include "kernel/mnt_ns.h"
#include "kernel/rseq.h"
#include "kernel/calls.h"
#include "fs/proc.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/mmap_cache.h"
#include "fs/tty.h"
#include "fs/poll.h"
#include "kernel/fs.h"
#include "kernel/fanotify.h"
#include "kernel/vdso.h"
#include "platform/platform.h"
#include "kernel/swap.h"
#include "kernel/cgroup.h"
#include "kernel/seccomp.h"
#include "util/sync.h"

// A process's directory is named as the pid namespace of its /proc numbers it:
// the namespace's own init is "1" (kernel/pid_ns.h).
static void proc_pid_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%d", current_pid_shown(entry->pid));
}

static char proc_task_state_char_from_snapshot(pid_t_ pid, bool zombie, bool io_block, bool stopped, bool traced_stop) {
    return (zombie ? 'Z' :
            traced_stop ? 't' :
            stopped ? 'T' :
            io_block && pid != current->pid ? 'S' :
            'R');
}

// A line of /proc/<pid>/status that gives one of a task's ids in each pid
// namespace the task has a number in, from the reader's down to its own
// (NStgid, NSpid, NSpgid, NSsid): one number for a task in the reader's
// namespace, "<pid> 1" for the init of one made below it.
void proc_show_ns_ids(struct proc_data *buf, const char *key, struct task *task, pid_t_ id) {
    struct pid_namespace *below[PID_NS_MAX_LEVEL + 1];
    unsigned depth = 0;
    struct pid_namespace *reader = current_pid_ns();
    for (struct pid_namespace *ns = task->pid_ns; ns != NULL && ns != reader && depth <= PID_NS_MAX_LEVEL; ns = ns->parent)
        below[depth++] = ns;
    proc_printf(buf, "%s:\t%d", key, pid_ns_shown(reader, id));
    while (depth > 0)
        proc_printf(buf, "\t%d", pid_ns_shown(below[--depth], id));
    proc_printf(buf, "\n");
}

struct task *proc_get_task(struct proc_entry *entry) {
    // Zombies included. An exited-but-unreaped process still has a /proc entry
    // on Linux -- that is where ps gets the "Z" it shows and where a monitor
    // notices something died and was never reaped. AOK answered ENOENT for the
    // whole directory, so a zombie was invisible to every tool. The handlers
    // below were already written for one (proc_task_state_char_from_snapshot
    // takes a `zombie` flag and returns 'Z'); they simply never received it.
    struct task *task = pid_get_task_zombie_global_ref(entry->pid);
    // The number has gone to another task since this entry was looked up:
    // Linux's struct pid would be a dead one, and every handler says ESRCH.
    if (task != NULL && entry->bound && task->start_time_ticks != entry->task_start) {
        task_ref_cnt_mod(task, -1);
        return NULL;
    }
    return task;
}
void proc_put_task(struct task *task) {
    if (task != NULL)
        task_ref_cnt_mod(task, -1);
}

// It has ended and is waited for: a zombie, or the main thread of a process whose
// other threads run on, which Linux shows as one and AOK does not call one, since
// there is nothing to wait for yet.
static bool proc_task_ended(struct task *task) {
    return task->zombie || (task->exiting && atomic_load_explicit(&task->exit_finished, memory_order_acquire));
}
// It is ending right now, and what a handler would read is being let go of.
static bool proc_task_going(struct task *task) {
    return task->exiting && !proc_task_ended(task);
}
// The same of a thread that is not its process's main one, which is gone when it
// has ended, and its process may be with it.
static bool proc_thread_going(struct task *task) {
    return proc_task_going(task) && !task_is_leader(task);
}

// How many threads its process has, the ended main one among them. Caller holds
// pids_lock.
static unsigned long proc_thread_count(struct task *task) {
    return list_size(&task->group->threads) + (proc_task_ended(task->group->leader) ? 1 : 0);
}

// Every handler below holds a reference on its task (proc_get_task), so none
// of them may block on the task's general_lock: do_exit holds it while it waits
// for those references to go. task_lock_unless_exiting() waits out any other
// holder and gives up only on the exit itself, which the handlers report as
// the process having gone. See kernel/task.c.
static struct mm *proc_task_mm_retain(struct task *task) {
    struct mm *mm = NULL;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (task->mm != NULL) {
        mm = task->mm;
        mm_retain(mm);
    }
    unlock(&task->general_lock);
    return mm;
}

// The same, for the files that are about the image they were opened on (maps,
// smaps, environ, auxv, mem): NULL, and *stale set, once the task has exec'd
// since. Linux pins the mm at the open and reads nothing from one that has
// been torn down -- measured on 6.12, maps, smaps and environ opened before
// an exec read 0 bytes after it -- which is also what keeps a descriptor
// opened on a program from showing the set-id program that replaced it.
// Compared under general_lock, where exec swaps the mm and counts it.
static struct mm *proc_entry_mm_retain(struct proc_entry *entry, struct task *task, bool *stale) {
    struct mm *mm = NULL;
    *stale = false;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (entry != NULL && entry->bound && task->mm_gen != entry->mm_gen) {
        *stale = true;
    } else if (task->mm != NULL) {
        mm = task->mm;
        mm_retain(mm);
    }
    unlock(&task->general_lock);
    return mm;
}

static struct fdtable *proc_task_files_retain(struct task *task) {
    struct fdtable *files = NULL;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (task->files != NULL)
        files = fdtable_retain(task->files);
    unlock(&task->general_lock);
    return files;
}

static struct fs_info *proc_task_fs_retain(struct task *task) {
    struct fs_info *fs = NULL;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (task->fs != NULL)
        fs = fs_info_retain(task->fs);
    unlock(&task->general_lock);
    return fs;
}

static int proc_pid_copy_user_range(struct task *task, struct mem *mem, guest_addr_t start,
                                    size_t size, struct proc_data *buf) {
    if (mem == NULL || size == 0)
        return 0;

    char *data = malloc(size);
    if (data == NULL)
        return _ENOMEM;

    if (user_read_task_mem(task, mem, start, data, size) == 0)
        proc_buf_append(buf, data, size);
    free(data);
    return 0;
}

// Read [start, end) into `page` a page segment at a time, stopping at the first
// segment that cannot be read -- access_remote_vm()'s rule, so a range running
// into unmapped memory yields its readable prefix rather than nothing. With a
// NULL `buf` the bytes go no further than `page` (at most `limit` of them);
// otherwise every segment is appended to `buf`. Returns the bytes read.
static size_t proc_pid_read_prefix(struct task *task, struct mem *mem, guest_addr_t start,
                                   guest_addr_t end, char *page, size_t limit,
                                   struct proc_data *buf) {
    size_t done = 0;
    guest_addr_t at = start;
    while (at < end && (buf != NULL || done < limit)) {
        size_t chunk = PAGE_SIZE - (size_t) (at & (PAGE_SIZE - 1));
        if (chunk > end - at)
            chunk = (size_t) (end - at);
        if (buf == NULL && chunk > limit - done)
            chunk = limit - done;
        char *dest = buf != NULL ? page : page + done;
        if (user_read_task_mem(task, mem, at, dest, chunk) != 0)
            break;
        if (buf != NULL)
            proc_buf_append(buf, page, chunk);
        done += chunk;
        at += chunk;
    }
    return done;
}

// /proc/<pid>/cmdline, by fs/proc/base.c's get_mm_cmdline():
//
//   - Nothing before exec has laid out an environment (env_end == 0), and
//     nothing for an empty or inverted argument range.
//   - [arg_start, arg_end) exactly -- each argument and its one NUL.
//   - Unless the byte at arg_end - 1 is not a NUL: a setproctitle() wrote over
//     the terminator, and the answer is the first string at arg_start with its
//     NUL, one page at most, and never past env_end. That string may run on
//     into the environment, but only when the environment starts where the
//     arguments end; otherwise arg_end is the limit.
//
// All three are measured on Linux 6.12 by tests/manual/proc_cmdline_environ.c,
// which also covers what this replaced: a title containing ':' was cut at its
// first NUL, a rule Linux does not have, and the addresses were held in the
// 32-bit addr_t, so a PR_SET_MM range above 4 GiB (systemd's rename_process
// maps one) read as ENOMEM.
static int proc_pid_copy_cmdline(struct task *task, struct mem *mem, guest_addr_t arg_start,
                                 guest_addr_t arg_end, guest_addr_t env_start,
                                 guest_addr_t env_end, struct proc_data *buf) {
    if (mem == NULL || env_end == 0 || arg_start >= arg_end)
        return 0;
    if (env_start != arg_end || env_end < env_start)
        env_start = env_end = arg_end;

    char *page = malloc(PAGE_SIZE);
    if (page == NULL)
        return _ENOMEM;
    char last;
    if (user_read_task_mem(task, mem, arg_end - 1, &last, 1) == 0 && last != '\0') {
        size_t got = proc_pid_read_prefix(task, mem, arg_start, env_end, page, PAGE_SIZE, NULL);
        size_t len = strnlen(page, got);
        if (len < got)
            len++; // the NUL that ended it
        proc_buf_append(buf, page, len);
    } else {
        proc_pid_read_prefix(task, mem, arg_start, arg_end, page, 0, buf);
    }
    free(page);
    return 0;
}

// /proc/<pid>/environ: [env_start, env_end), by environ_read()'s rules.
static int proc_pid_copy_environ(struct task *task, struct mem *mem, guest_addr_t env_start,
                                 guest_addr_t env_end, struct proc_data *buf) {
    if (mem == NULL || env_end == 0 || env_start >= env_end)
        return 0;
    char *page = malloc(PAGE_SIZE);
    if (page == NULL)
        return _ENOMEM;
    proc_pid_read_prefix(task, mem, env_start, env_end, page, 0, buf);
    free(page);
    return 0;
}

// An address space's size and resident set as status, stat and statm report
// them -- one source, so the three files cannot disagree, as Linux derives
// them all from mm's counters. See "usage counters" in emu/memory.c: VmSize
// is every page of the address space, reservations and PROT_NONE included;
// VmRSS the pages used and still in memory; the peaks are high-water marks.
//
// All four are reads of counters, so top and htop reading this once per
// process per refresh cost nothing. Only VmSwap still walks, and only with swap
// on: the pages whose frames the pager has taken, which is the entries minus
// the entries whose frames are in memory.
struct proc_mem_usage {
    size_t vm, vm_peak, locked, rss, rss_peak, swap;
    size_t pte_bytes;
};

static struct proc_mem_usage proc_mem_usage(struct mem *mem) {
    struct proc_mem_usage u = {0};
    if (mem == NULL)
        return u;
    u.vm = mem_vm_pages_now(mem);
    u.vm_peak = mem_vm_pages_peak(mem);
    // VmLck: the pages of locked mappings, Linux's locked_vm -- mapped, not
    // necessarily resident, and never a special mapping. A counter, like the
    // two above; it was printed as 0 whatever the process had locked.
    u.locked = mem_locked_page_count(mem);
    u.rss = mem_rss_pages_now(mem);
    u.rss_peak = mem_rss_pages_peak(mem);
    u.pte_bytes = mem_page_table_bytes(mem);
    if (swap_enabled())
        u.swap = mem_swapped_page_count(mem);
    return u;
}

// A synthetic kernel thread has no task behind it (kernel/task.c explains
// why it exists at all). Only the files a process listing actually reads are
// answered: `ps` wants cmdline and stat, and comm/status are cheap and would
// look broken by their absence. Everything else falls through to the normal
// path and reports ESRCH, which is the truth -- there is no process there.
//
// The empty cmdline is the entire point: that is how a listing decides to
// render a name in brackets, and the bracket is what the container heuristics
// look for.
static int proc_kthread_stat(pid_t_ pid, const char *name, struct proc_data *buf) {
    // Fields in the order /proc/PID/stat has them, with zeros for everything
    // that would be a lie to invent. State R and ppid 0 match Linux's kthreadd.
    proc_printf(buf, "%d (%s) S 0 0 0 0 -1 %u 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0 "
                     "%llu 0 0 0 0 0 0 0 2147483647 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                pid, name, 0x00200040u /* PF_KTHREAD|PF_NOFREEZE */, ~0ull);
    return 0;
}

static int proc_kthread_status(pid_t_ pid, const char *name, struct proc_data *buf) {
    proc_printf(buf, "Name:\t%s\n", name);
    proc_printf(buf, "State:\tS (sleeping)\n");
    proc_printf(buf, "Tgid:\t%d\n", pid);
    proc_printf(buf, "Pid:\t%d\n", pid);
    proc_printf(buf, "PPid:\t0\n");
    proc_printf(buf, "Uid:\t0\t0\t0\t0\n");
    proc_printf(buf, "Gid:\t0\t0\t0\t0\n");
    proc_printf(buf, "Threads:\t1\n");
    // Linux has them ignore every signal.
    proc_printf(buf, "SigPnd:\t%016x\nShdPnd:\t%016x\nSigBlk:\t%016x\n", 0, 0, 0);
    proc_printf(buf, "SigIgn:\tffffffffffffffff\nSigCgt:\t%016x\n", 0);
    return 0;
}

// The thread directory, /proc/<pid>/task/<tid>/, defined with the task
// listing further down.
static struct proc_dir_entry proc_pid_task;

// Clock ticks (USER_HZ = 100), wide enough that no CPU total wraps.
static unsigned long long proc_ticks_from_timeval(struct timeval_ tv) {
    return (unsigned long long) tv.sec * 100 + tv.usec / 10000;
}

// A zombie is still shown: it is what ps reports as state Z, and the only way
// a monitor learns something exited and was never reaped. So is one that is on
// its way there, which with a large address space to unmap takes a while: who
// waits for state Z by reading this was told ESRCH, as if the process had been
// waited for already. It has no memory to show by then, and stat, statm, status
// and comm need none. The files that do (exe, maps, mem, fd) keep the stricter
// guard -- Linux has nothing to show for those either.
static int proc_pid_stat_show(struct proc_entry *entry, struct proc_data *buf) {
    const char *kname;
    if (pid_is_kthread((dword_t) entry->pid, &kname))
        return proc_kthread_stat(entry->pid, kname, buf);
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_thread_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }

    // utime and stime, fields 14 and 15, are the WHOLE PROCESS: every live
    // thread plus every thread that has already exited. So they are in
    // /proc/<tid>/stat for any thread of it, as Linux's tgid entries are
    // (do_task_stat with whole=1). Only /proc/<pid>/task/<tid>/stat is one
    // thread. Every view used to report the one thread its id named, so a
    // process whose work ran on a worker thread showed none of it: Thunar's
    // GLib worker spun a whole core while ps, top, htop and btop all put
    // Thunar at 0%.
    //
    // Before the main locks: both helpers take group->lock.
    bool thread_view = entry->parent == &proc_pid_task;
    struct rusage_ cpu = thread_view ? rusage_get_thread_cpu(task)
                                     : rusage_get_group_cpu_of(task->group);
    unsigned long long utime_ticks = proc_ticks_from_timeval(cpu.utime);
    unsigned long long stime_ticks = proc_ticks_from_timeval(cpu.stime);
    // Fields 16 and 17, in both views: the process's waited-for children,
    // what getrusage(RUSAGE_CHILDREN) reports. They were a hardcoded 0.
    unsigned long long cutime_ticks = 0, cstime_ticks = 0;
    unsigned long children_minflt = 0;

    struct mm *mm = proc_task_mm_retain(task);
    struct proc_mem_usage usage = proc_mem_usage(mm ? &mm->mem : NULL);
    pid_t_ pid = 0;
    char comm[sizeof(task->comm) + 1];
    char proc_state = 'R';
    pid_t_ parent_pid = 0;
    pid_t_ pgid = 0;
    pid_t_ sid = 0;
    dword_t tty_dev = 0;
    int tty_fg_group = 0;
    long thread_count = 0;
    guest_addr_t stack_start = 0;
    guest_addr_t start_brk = 0;
    guest_addr_t argv_start = 0;
    guest_addr_t argv_end = 0;
    guest_addr_t env_start = 0;
    guest_addr_t env_end = 0;
    sigset_t_ pending = 0;
    sigset_t_ blocked = 0;
    int exit_signal = 0;
    bool zombie = false;
    bool io_block = false;

    // Linux blanks the addresses below for a reader who may not inspect the
    // process (do_task_stat's `permitted`): with the layout randomized they
    // are what an attacker would need to know.
    bool permitted = task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_FSCREDS_);
    bool locked = task_lock_unless_exiting(task);
    if (mm != NULL && permitted) {
        // All six whole: a 64-bit guest's addresses do not fit addr_t.
        stack_start = mm->stack_start;
        start_brk = mm->start_brk;
        argv_start = mm->argv_start;
        argv_end = mm->argv_end;
        env_start = mm->env_start;
        env_end = mm->env_end;
    }
    // As uptime in the reader's time namespace: how long ago it started is
    // the difference of the two.
    uint64_t start_time_ticks = task->start_time_ticks + (uint64_t) (time_ns_uptime_offset() / 10000000);
    pid = task->pid;
    strncpy(comm, task->comm, sizeof(task->comm));
    comm[sizeof(task->comm)] = '\0';
    if (locked)
        unlock(&task->general_lock);

    complex_lockt(&pids_lock, 1);
    lock(&task->group->lock, 0);
    bool stopped = task->group->stopped;
    pgid = task->group->pgid;
    sid = task->group->sid;
    children_minflt = task->group->children_rusage.minflt;
    cutime_ticks = proc_ticks_from_timeval(task->group->children_rusage.utime);
    cstime_ticks = proc_ticks_from_timeval(task->group->children_rusage.stime);
    struct tty *tty = task->group->tty;
    if (tty != NULL) {
        lock(&tty->lock, 0);
        tty_dev = dev_make(tty->driver->major, tty_shown_num(tty));
        tty_fg_group = tty->fg_group;
        unlock(&tty->lock);
    } else {
        tty_dev = 0;
        tty_fg_group = -1;
    }
    unlock(&task->group->lock);

    // program reads this using read-like syscall, so we are in blocking area,
    // which means its io_block is set to true. When a proc reads an
    // information about itself, but it shouldn't be marked as blocked.
    // Parent PROCESS, not the forking thread: Linux's task_ppid_nr() is
    // task_tgid_nr(real_parent). See sys_getppid() for why ->pid is wrong here,
    // and task_process_parent for why a thread's own ->parent is.
    struct task *parent = task_process_parent(task);
    // (0 for a parent the pid namespace of this /proc does not hold.)
    parent_pid = parent != NULL && task_visible(parent) ? parent->tgid : 0;
    thread_count = (long) proc_thread_count(task);
    pending = task->pending;
    blocked = task->blocked;
    exit_signal = task->exit_signal;
    zombie = proc_task_ended(task);
    io_block = task->io_block;
    unlock(&pids_lock);
    lock(&task->ptrace.lock, 0);
    bool traced_stop = task->ptrace.stopped;
    unlock(&task->ptrace.lock);
    if (mm != NULL)
        mm_release(mm);

    proc_state = proc_task_state_char_from_snapshot(pid, zombie, io_block, stopped, traced_stop);

    // Every pid here as the pid namespace of this /proc numbers it.
    proc_printf(buf, "%d ", current_pid_shown(pid));
    proc_printf(buf, "(%.16s) ", comm);
    proc_printf(buf, "%c ", proc_state);
    proc_printf(buf, "%d ", current_pid_shown(parent_pid));
    proc_printf(buf, "%d ", current_pid_shown(pgid));
    proc_printf(buf, "%d ", current_pid_shown(sid));
    proc_printf(buf, "%d ", tty_dev);
    proc_printf(buf, "%d ", tty_fg_group < 0 ? -1 : current_pid_shown(tty_fg_group));
    proc_printf(buf, "%u ", 0); // flags

    // Page faults. None is major: see rusage_fill_task_counters.
    proc_printf(buf, "%lu ", thread_view ? task->minflt : (unsigned long) cpu.minflt);
    proc_printf(buf, "%lu 0 0 ", children_minflt); // of children, then the major ones

    // values that would be returned from getrusage
    proc_printf(buf, "%llu ", utime_ticks); // user time
    proc_printf(buf, "%llu ", stime_ticks); // system time
    proc_printf(buf, "%llu ", cutime_ticks); // children user time
    proc_printf(buf, "%llu ", cstime_ticks); // children system time

    // priority and nice. 20 + nice under an ordinary policy, -1 - rt_priority
    // under a realtime one.
    proc_printf(buf, "%d ", task->sched_rt_priority != 0 ? -1 - task->sched_rt_priority : 20 + task->nice);
    proc_printf(buf, "%d ", task->nice);
    proc_printf(buf, "%ld ", thread_count);
    proc_printf(buf, "%ld ", 0l); // itimer value (deprecated, always 0)
    proc_printf(buf, "%llu ", (unsigned long long) start_time_ticks); // starttime

    // Fields 23 and 24: VmSize in bytes and VmRSS in pages (proc_mem_usage).
    proc_printf(buf, "%lu ", (unsigned long)(usage.vm * PAGE_SIZE)); // vsize in bytes
    proc_printf(buf, "%ld ", (long)usage.rss); // rss in pages
    proc_printf(buf, "%lu ", (unsigned long)-1); // rss limit (RLIM_INFINITY)

    // bunch of shit that can only be accessed by a debugger
    proc_printf(buf, "%lu ", 0l); // startcode
    proc_printf(buf, "%lu ", 0l); // endcode
    proc_printf(buf, "%llu ", (unsigned long long) stack_start);
    proc_printf(buf, "%lu ", 0l); // kstkesp
    proc_printf(buf, "%lu ", 0l); // kstkeip

    proc_printf(buf, "%lu ", (unsigned long) pending & 0xffffffff);
    proc_printf(buf, "%lu ", (unsigned long) blocked & 0xffffffff);
    /* uint32_t ignored = 0; // Try enabling this at some point.
    uint32_t caught = 0;
    for (int i = 0; i < 32; i++) {
        if (task->sighand->action[i].handler == SIG_IGN_)
            ignored |= 1l << i;
        else if (task->sighand->action[i].handler != SIG_DFL_)
            caught |= 1l << i;
    }
    proc_printf(buf, "%lu ", (unsigned long) ignored);
    proc_printf(buf, "%lu ", (unsigned long) caught); */
    proc_printf(buf, "%lu ", 0l); // ignored
    proc_printf(buf, "%lu ", 0l); // caught

    proc_printf(buf, "%lu ", 0l); // wchan (wtf)
    proc_printf(buf, "%lu ", 0l); // nswap
    proc_printf(buf, "%lu ", 0l); // cnswap
    proc_printf(buf, "%d ", exit_signal);
    proc_printf(buf, "%d ", task_current_cpu(task)); // processor

    // htop and similar procfs consumers expect the modern trailing fields too.
    // We don't track most of these yet, but the record still needs to be
    // complete and correctly tokenized.
    proc_printf(buf, "%d ", task->sched_rt_priority); // rt_priority
    proc_printf(buf, "%d ", task->sched_policy & 0xff); // policy, without its reset-on-fork flag
    proc_printf(buf, "%llu ", 0ull); // delayacct_blkio_ticks
    proc_printf(buf, "%lu ", 0ul); // guest_time
    proc_printf(buf, "%ld ", 0l); // cguest_time
    proc_printf(buf, "%lu ", 0ul); // start_data
    proc_printf(buf, "%lu ", 0ul); // end_data
    proc_printf(buf, "%llu ", (unsigned long long) start_brk); // start_brk
    proc_printf(buf, "%llu ", (unsigned long long) argv_start); // arg_start
    proc_printf(buf, "%llu ", (unsigned long long) argv_end); // arg_end
    proc_printf(buf, "%llu ", (unsigned long long) env_start); // env_start
    proc_printf(buf, "%llu ", (unsigned long long) env_end); // env_end
    proc_printf(buf, "%d", 0); // exit_code
    proc_printf(buf, "\n");

    proc_put_task(task);
    return 0;
}

static int proc_pid_oom_score_adj_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    proc_printf(buf, "%d\n", task->oom_score_adj);
    proc_put_task(task);
    return 0;
}

// /proc/<pid>/uid_map, gid_map and setgroups: the maps of the user namespace
// the process is in, and whether setgroups() works there (kernel/user_ns.h).
// The rules for writing them -- once, by the namespace's creator or someone
// with the capability over its parent, and through a file that one of those
// opened -- are the namespace's own.
//
// *held is the task's namespace with a reference, NULL for the initial one;
// false when there is no such task any more.
static bool proc_pid_user_ns(struct proc_entry *entry, struct user_namespace **held) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return false;
    bool alive = task_lock_unless_exiting(task);
    if (alive) {
        *held = user_ns_retain(task->user_ns);
        unlock(&task->general_lock);
    }
    proc_put_task(task);
    return alive;
}

static int proc_pid_uid_map_show(struct proc_entry *entry, struct proc_data *buf) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    user_ns_show_map(ns, false, buf);
    user_ns_release(ns);
    return 0;
}
static int proc_pid_gid_map_show(struct proc_entry *entry, struct proc_data *buf) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    user_ns_show_map(ns, true, buf);
    user_ns_release(ns);
    return 0;
}
static int proc_pid_setgroups_show(struct proc_entry *entry, struct proc_data *buf) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    user_ns_show_setgroups(ns, buf);
    user_ns_release(ns);
    return 0;
}
static int proc_pid_uid_map_update(struct proc_entry *entry, struct proc_data *data) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    int err = user_ns_write_map(ns, false, data->data, data->size, data->fd);
    user_ns_release(ns);
    return err;
}
static int proc_pid_gid_map_update(struct proc_entry *entry, struct proc_data *data) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    int err = user_ns_write_map(ns, true, data->data, data->size, data->fd);
    user_ns_release(ns);
    return err;
}
static int proc_pid_setgroups_update(struct proc_entry *entry, struct proc_data *data) {
    struct user_namespace *ns;
    if (!proc_pid_user_ns(entry, &ns))
        return _ESRCH;
    int err = user_ns_write_setgroups(ns, data->data, data->size, data->fd);
    user_ns_release(ns);
    return err;
}

// /proc/<pid>/timens_offsets: the offsets of the time namespace the process
// makes its children in (kernel/time_ns.h).
static bool proc_pid_time_ns(struct proc_entry *entry, struct time_namespace **held) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return false;
    bool alive = task_lock_unless_exiting(task);
    if (alive) {
        *held = time_ns_retain(time_ns_for_children(task));
        unlock(&task->general_lock);
    }
    proc_put_task(task);
    return alive;
}
static int proc_pid_timens_offsets_show(struct proc_entry *entry, struct proc_data *buf) {
    struct time_namespace *ns;
    if (!proc_pid_time_ns(entry, &ns))
        return _ESRCH;
    time_ns_show_offsets(ns, buf);
    time_ns_release(ns);
    return 0;
}
static int proc_pid_timens_offsets_update(struct proc_entry *entry, struct proc_data *data) {
    struct time_namespace *ns;
    if (!proc_pid_time_ns(entry, &ns))
        return _ESRCH;
    int err = time_ns_write_offsets(ns, data->data, data->size, data->fd);
    time_ns_release(ns);
    return err;
}

static int proc_pid_oom_score_adj_update(struct proc_entry *entry, struct proc_data *data) {
    size_t start = 0;
    size_t end = data->size;
    while (start < end && (data->data[start] == ' ' || data->data[start] == '\t' ||
            data->data[start] == '\r' || data->data[start] == '\n'))
        start++;
    while (end > start && (data->data[end - 1] == ' ' || data->data[end - 1] == '\t' ||
            data->data[end - 1] == '\r' || data->data[end - 1] == '\n'))
        end--;
    if (start == end)
        return _EINVAL;

    char buf[16];
    size_t len = end - start;
    if (len >= sizeof(buf))
        return _EINVAL;
    memcpy(buf, data->data + start, len);
    buf[len] = '\0';

    char *endptr;
    long value = strtol(buf, &endptr, 10);
    if (*endptr != '\0' || value < -1000 || value > 1000)
        return _EINVAL;

    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    task->oom_score_adj = (int) value;
    proc_put_task(task);
    return 0;
}

static int proc_pid_statm_show(struct proc_entry *entry, struct proc_data *buf) {
    if (pid_is_kthread((dword_t) entry->pid, NULL)) {
        proc_printf(buf, "0 0 0 0 0 0 0\n");
        return 0;
    }
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_thread_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }
    struct mm *mm = proc_task_mm_retain(task);
    struct proc_mem_usage usage = proc_mem_usage(mm ? &mm->mem : NULL);
    if (mm != NULL)
        mm_release(mm);
    proc_put_task(task);
    // VmSize and VmRSS in pages (proc_mem_usage).
    proc_printf(buf, "%lu ", (unsigned long)usage.vm); // size (total pages)
    proc_printf(buf, "%lu ", (unsigned long)usage.rss); // resident
    proc_printf(buf, "%lu ", 0l); // shared
    proc_printf(buf, "%lu ", 0l); // text
    proc_printf(buf, "%lu ", 0l); // lib (unused since Linux 2.6)
    proc_printf(buf, "%lu ", 0l); // data
    proc_printf(buf, "%lu\n", 0l); // dt (unused since Linux 2.6)
    return 0;
}

static int proc_pid_auxv_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_task_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }
    // Same credential rule as /proc/<pid>/mem: this is the target's address
    // space by another name. environ in particular carries whatever secrets a
    // process was started with.
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }
    // task is ref-pinned by proc_get_task() above and dropped by proc_put_task() below
    int err = 0;
    struct mm *mm = NULL;
    guest_addr_t start = 0;
    size_t size = 0;
    if (!task_lock_unless_exiting(task)) {
        proc_put_task(task);
        return 0;
    }
    if (task->mm == NULL || (entry->bound && task->mm_gen != entry->mm_gen))
        goto out_free_task; // (no image, or not the one this was opened on)

    start = task->mm->auxv_start;
    size = task->mm->auxv_end - start;
    mm = task->mm;
    mm_retain(mm);
    unlock(&task->general_lock);

    err = proc_pid_copy_user_range(task, &mm->mem, start, size, buf);
    mm_release(mm);
    proc_put_task(task);
    return err;

out_free_task:
    unlock(&task->general_lock);
    proc_put_task(task);
    return err;
}

static int proc_pid_cmdline_show(struct proc_entry *entry, struct proc_data *buf) {
    // Empty, exactly as a kernel thread's is.
    if (pid_is_kthread((dword_t) entry->pid, NULL))
        return 0;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    // Past the start of exit -- exiting, or a zombie waiting to be reaped --
    // there is no address space to describe, and Linux reads that as empty
    // (get_task_mm() is NULL once exit_mm has run), not as an error. This
    // answered ESRCH for a directory that was still there to be listed.
    if (task->exiting) {
        proc_put_task(task);
        return 0;
    }

    int err = 0;
    struct mm *mm = NULL;
    guest_addr_t arg_start = 0;
    guest_addr_t arg_end = 0;
    guest_addr_t env_start = 0;
    guest_addr_t env_end = 0;
    if (!task_lock_unless_exiting(task)) {
        proc_put_task(task);
        return 0;
    }

    if (task->mm != NULL) {
        arg_start = task->mm->argv_start;
        arg_end = task->mm->argv_end;
        env_start = task->mm->env_start;
        env_end = task->mm->env_end;
    }

    // A natively-implemented program (kernel/native.h) has no guest argv region
    // to read: its address space carries no image and no stack, because there
    // was no image to load. Its arguments are kept on the task instead, already
    // in this file's format. Before the mm == NULL bail below, since a task can
    // be running one with no address space left at all.
    if (arg_start == arg_end && task->native_cmdline != NULL && task->native_cmdline_len != 0) {
        size_t len = task->native_cmdline_len;
        char *copy = malloc(len);
        if (copy != NULL)
            memcpy(copy, task->native_cmdline, len);
        unlock(&task->general_lock);
        if (copy == NULL) {
            proc_put_task(task);
            return _ENOMEM;
        }
        proc_buf_append(buf, copy, len);
        free(copy);
        proc_put_task(task);
        return 0;
    }

    if (task->mm == NULL)
        goto out_free_task;

    mm = task->mm;
    mm_retain(mm);
    unlock(&task->general_lock);

    err = proc_pid_copy_cmdline(task, &mm->mem, arg_start, arg_end, env_start, env_end, buf);
    mm_release(mm);
    proc_put_task(task);
    return err;

out_free_task:
    unlock(&task->general_lock);
    proc_put_task(task);
    return err;
}

static int proc_pid_comm_show(struct proc_entry *entry, struct proc_data *buf) {
    const char *kname;
    if (pid_is_kthread((dword_t) entry->pid, &kname)) {
        proc_printf(buf, "%s\n", kname);
        return 0;
    }
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_thread_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }

    char name[sizeof(task->comm) + 1];
    bool locked = task_lock_unless_exiting(task);
    strncpy(name, task->comm, sizeof(task->comm));
    name[sizeof(task->comm)] = '\0';
    if (locked)
        unlock(&task->general_lock);

    proc_printf(buf, "%s\n", name);
    proc_put_task(task);
    return 0;
}

// Linux's comm_write: any thread of the process names any other, by its first 15
// bytes and as they are, a newline included; another process's is EINVAL, whoever
// asks. (Opening it for writing is the owner's; proc_permits_own.)
static int proc_pid_comm_update(struct proc_entry *entry, struct proc_data *data) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    int err = _EINVAL;
    if (task->group == current->group) {
        char name[sizeof(task->comm)] = {0};
        size_t len = data->size < sizeof(name) - 1 ? data->size : sizeof(name) - 1;
        memcpy(name, data->data, len);
        err = _ESRCH;
        if (task_lock_unless_exiting(task)) {
            strncpy(task->comm, name, sizeof(task->comm));
            unlock(&task->general_lock);
            err = 0;
        }
    }
    proc_put_task(task);
    return err;
}

// Which mappings a core dump would hold, a bit for each kind. Kept and handed
// down as Linux does; a program that sets it (systemd's CoredumpFilter=) looks
// for the file first.
#define COREDUMP_FILTER_DEFAULT 0x33
static int proc_pid_coredump_filter_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    // (Nothing in it once the memory is gone.)
    if (!task->exiting && !task->zombie)
        proc_printf(buf, "%08x\n", atomic_load(&task->group->coredump_filter_diff) ^ COREDUMP_FILTER_DEFAULT);
    proc_put_task(task);
    return 0;
}
static int proc_pid_coredump_filter_update(struct proc_entry *entry, struct proc_data *data) {
    char text[32], *end;
    if (data->size >= sizeof(text))
        return _EINVAL;
    memcpy(text, data->data, data->size);
    text[data->size] = '\0';
    if (data->size > 0 && text[data->size - 1] == '\n')
        text[data->size - 1] = '\0';
    if (text[0] < '0' || text[0] > '9')
        return _EINVAL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    if (errno != 0 || value > UINT32_MAX)
        return _ERANGE;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    atomic_store(&task->group->coredump_filter_diff, ((unsigned) value & 0x1ff) ^ COREDUMP_FILTER_DEFAULT);
    proc_put_task(task);
    return 0;
}

static int proc_pid_environ_show(struct proc_entry *entry, struct proc_data *buf) {
    // A kernel thread, and (below) a task past exit_mm, have no environment to
    // show: Linux opens the file and reads nothing. Only a reader the file's
    // mode lets in gets this far -- once the mm is gone the file is root's, so
    // anyone else was refused at open, which is also what Linux does.
    if (pid_is_kthread((dword_t) entry->pid, NULL))
        return 0;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    if (task->exiting) {
        proc_put_task(task);
        return 0;
    }
    // Same credential rule as /proc/<pid>/mem: this is the target's address
    // space by another name. environ in particular carries whatever secrets a
    // process was started with.
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }

    int err = 0;
    struct mm *mm = NULL;
    guest_addr_t env_start = 0;
    guest_addr_t env_end = 0;
    if (!task_lock_unless_exiting(task)) {
        proc_put_task(task);
        return 0;
    }
    if (task->mm == NULL || (entry->bound && task->mm_gen != entry->mm_gen))
        goto out_free_task; // (no image, or not the one this was opened on)

    env_start = task->mm->env_start;
    env_end = task->mm->env_end;
    mm = task->mm;
    mm_retain(mm);
    unlock(&task->general_lock);

    err = proc_pid_copy_environ(task, &mm->mem, env_start, env_end, buf);
    mm_release(mm);
    proc_put_task(task);
    return err;

out_free_task:
    unlock(&task->general_lock);
    proc_put_task(task);
    return err;
}

static int proc_pid_status_show(struct proc_entry *entry, struct proc_data *buf) {
    const char *kname;
    if (pid_is_kthread((dword_t) entry->pid, &kname))
        return proc_kthread_status(entry->pid, kname, buf);
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_thread_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }

    pid_t_ ppid = 0;
    bool zombie = false;
    bool io_block = false;
    sigset_t_ pending = 0;
    sigset_t_ blocked = 0;
    unsigned long thread_count = 0;
    unsigned seccomp_filters = 0;
    pid_t_ tracer_pid = 0;
    complex_lockt(&pids_lock, 0);
    // PPid is the parent PROCESS (task_tgid_nr(real_parent)), see sys_getppid()
    // and task_process_parent.
    struct task *parent = task_process_parent(task);
    if (parent != NULL && task_visible(parent))
        ppid = parent->tgid;
    zombie = proc_task_ended(task);
    io_block = task->io_block;
    struct task *tracer = tracer_of(task);
    if (tracer != NULL && task_visible(tracer))
        tracer_pid = tracer->pid;
    pending = task->pending;
    blocked = task->blocked;
    thread_count = proc_thread_count(task);
    // Seccomp_filters (Linux 5.9+). pids_lock is what keeps the chain from
    // changing under a TSYNC while it is walked -- and it is counted HERE, not
    // beside the Seccomp line below, because pids_lock ranks above
    // group->lock: do_exit_group takes pids_lock and then group->lock, so a
    // reader taking them the other way round froze the whole guest the
    // moment a process exited while its status was being read.
    seccomp_filters = seccomp_filter_count(task->seccomp_filter);
    // SigIgn and SigCgt, built from the dispositions the way Linux's
    // collect_sigign_sigcatch does, and ShdPnd: what is pending on the process
    // rather than on one thread, which is where kill() leaves a signal every
    // thread blocks. Here as well, and not below with group->lock held: a
    // process taking a stop signal has its sighand->lock and wants that.
    sigset_t_ ignored = 0, caught = 0, shared_pending = 0;
    if (task->sighand != NULL) {
        lock(&task->sighand->lock, 0);
        for (int sig = 1; sig < NUM_SIGS; sig++) {
            guest_addr_t handler = task->sighand->action[sig].handler;
            if (handler == SIG_IGN_)
                ignored |= (sigset_t_) 1 << (sig - 1);
            else if (handler != SIG_DFL_)
                caught |= (sigset_t_) 1 << (sig - 1);
        }
        shared_pending = task->sighand->pending;
        unlock(&task->sighand->lock);
    }
    unlock(&pids_lock);

    struct mm *mm = proc_task_mm_retain(task);
    struct proc_mem_usage usage = proc_mem_usage(mm ? &mm->mem : NULL);
    if (mm != NULL)
        mm_release(mm);
    struct fdtable *files = proc_task_files_retain(task);
    unsigned fd_size = 0;
    if (files != NULL) {
        lock(&files->lock, 0);
        fd_size = files->size;
        unlock(&files->lock);
        fdtable_release(files);
    }
    const unsigned long page_kb = PAGE_SIZE / 1024;

    // Without it, the task is letting go of what it had (see stat, above).
    bool locked = task_lock_unless_exiting(task);
    lock(&task->ptrace.lock, 0);
    bool traced_stop = task->ptrace.stopped;
    unlock(&task->ptrace.lock);
    lock(&task->group->lock, 0);
    bool stopped = task->group->stopped;

    // Cpus_allowed is the affinity mask (sched_getaffinity).
    uint64_t allowed_mask = sched_cpus_allowed(task);

    proc_printf(buf, "Name:\t%s\n", task->comm);
    // The only place a process's umask is seen from outside. It lives on the
    // (possibly shared) fs_info, not the task, and goes with it.
    if (locked && task->fs != NULL) {
        lock(&task->fs->lock, 0);
        mode_t_ umask = task->fs->umask;
        unlock(&task->fs->lock);
        proc_printf(buf, "Umask:\t%04o\n", umask & 07777);
    }
    char state = proc_task_state_char_from_snapshot(task->pid, zombie, io_block, stopped, traced_stop);
    proc_printf(buf, "State:\t%c (%s)\n", state, state == 'Z' ? "zombie" : state == 't' ? "tracing stop" :
            state == 'T' ? "stopped" : state == 'S' ? "sleeping" : "running");
    proc_printf(buf, "Tgid:\t%d\n", current_pid_shown(task->tgid));
    proc_printf(buf, "Ngid:\t0\n");
    proc_printf(buf, "Pid:\t%d\n", current_pid_shown(task->pid));
    proc_printf(buf, "PPid:\t%d\n", current_pid_shown(ppid));
    proc_printf(buf, "TracerPid:\t%d\n", current_pid_shown(tracer_pid));
    // As the READER's user namespace names them (kernel/user_ns.h).
    proc_printf(buf, "Uid:\t%u\t%u\t%u\t%u\n", current_uid_shown(task->uid), current_uid_shown(task->euid),
            current_uid_shown(task->suid), current_uid_shown(task->fsuid));
    proc_printf(buf, "Gid:\t%u\t%u\t%u\t%u\n", current_gid_shown(task->gid), current_gid_shown(task->egid),
            current_gid_shown(task->sgid), current_gid_shown(task->fsgid));
    proc_printf(buf, "FDSize:\t%u\n", fd_size);
    proc_printf(buf, "Groups:\t");
    for (unsigned i = 0; i < task->ngroups; i++)
        proc_printf(buf, "%s%u", i == 0 ? "" : " ", current_gid_shown(task->groups[i]));
    proc_printf(buf, "\n");
    proc_show_ns_ids(buf, "NStgid", task, task->tgid);
    proc_show_ns_ids(buf, "NSpid", task, task->pid);
    proc_show_ns_ids(buf, "NSpgid", task, task->group->pgid);
    proc_show_ns_ids(buf, "NSsid", task, task->group->sid);
    // (Nothing of memory it no longer has.)
    if (!zombie && locked) {
        proc_printf(buf, "VmPeak:\t%lu kB\n", (unsigned long) usage.vm_peak * page_kb);
        proc_printf(buf, "VmSize:\t%lu kB\n", (unsigned long) usage.vm * page_kb);
        proc_printf(buf, "VmLck:\t%lu kB\n", (unsigned long) usage.locked * page_kb);
        proc_printf(buf, "VmPin:\t0 kB\n");
        proc_printf(buf, "VmHWM:\t%lu kB\n", (unsigned long) usage.rss_peak * page_kb);
        proc_printf(buf, "VmRSS:\t%lu kB\n", (unsigned long) usage.rss * page_kb);
        // VmPTE, as Linux has it: the host memory in this address space's page
        // tables, which is what a guest can see of an emulator cost that has been
        // over a gigabyte (emu/memory.c, mem_lazy_materialize_only). Linux's order,
        // less the Vm lines between VmRSS and VmPTE that AOK does not print.
        proc_printf(buf, "VmPTE:\t%lu kB\n", (unsigned long) (usage.pte_bytes / 1024));
        // Always there, as on Linux: with nothing to swap to, the answer is 0.
        // It was left out then, and a program that looks for the line (Linux's
        // own getrusage03) took the file for broken.
        proc_printf(buf, "VmSwap:\t%lu kB\n", (unsigned long) usage.swap * page_kb);
    }
    proc_printf(buf, "Threads:\t%lu\n", thread_count);
    proc_printf(buf, "SigQ:\t0/0\n");
    // Linux's render_sigset_t() prints the whole 64-bit sigset, all 16 hex
    // digits of it. sigset_t_ is 64 bits here too, so %08x both under-read the
    // argument and told consumers the mask was half the width it is.
    // SigIgn and SigCgt were hardcoded zero before, which told every reader the
    // process ignored nothing and caught nothing -- the two fields a debugger
    // or a supervisor reads to find out which signals will actually reach it.
    proc_printf(buf, "SigPnd:\t%016llx\n", (unsigned long long)pending);
    proc_printf(buf, "ShdPnd:\t%016llx\n", (unsigned long long) shared_pending);
    proc_printf(buf, "SigBlk:\t%016llx\n", (unsigned long long)blocked);
    proc_printf(buf, "SigIgn:\t%016llx\n", (unsigned long long) ignored);
    proc_printf(buf, "SigCgt:\t%016llx\n", (unsigned long long) caught);
    proc_printf(buf, "CapInh:\t%08x%08x\n", task->cap_inheritable[1], task->cap_inheritable[0]);
    proc_printf(buf, "CapPrm:\t%08x%08x\n", task->cap_permitted[1], task->cap_permitted[0]);
    proc_printf(buf, "CapEff:\t%08x%08x\n", task->cap_effective[1], task->cap_effective[0]);
    proc_printf(buf, "CapBnd:\t%08x%08x\n", task->cap_bounding[1], task->cap_bounding[0]);
    proc_printf(buf, "CapAmb:\t%08x%08x\n", task->cap_ambient[1], task->cap_ambient[0]);
    proc_printf(buf, "NoNewPrivs:\t%d\n", task->no_new_privs ? 1 : 0);
    {
        int mode = __atomic_load_n(&task->seccomp_mode, __ATOMIC_ACQUIRE);
        proc_printf(buf, "Seccomp:\t%d\n", mode);
        proc_printf(buf, "Seccomp_filters:\t%u\n", seccomp_filters);
    }
    // As Linux prints a mask: a digit for every four CPUs of the machine, and a
    // comma between each 32.
    int digits = (get_cpu_count() + 3) / 4;
    if (digits > 8)
        proc_printf(buf, "Cpus_allowed:\t%0*x,%08x\n", digits > 16 ? 8 : digits - 8,
                (unsigned) (allowed_mask >> 32), (unsigned) allowed_mask);
    else
        proc_printf(buf, "Cpus_allowed:\t%0*x\n", digits, (unsigned) allowed_mask);
    proc_printf(buf, "Cpus_allowed_list:\t");
    for (int cpu = 0, last, listed = 0; cpu < 64; cpu = last + 1) {
        last = cpu;
        if (!(allowed_mask >> cpu & 1))
            continue;
        while (last < 63 && (allowed_mask >> (last + 1) & 1))
            last++;
        proc_printf(buf, last > cpu ? "%s%d-%d" : "%s%d", listed++ ? "," : "", cpu, last);
    }
    proc_printf(buf, "\n");
    proc_printf(buf, "Mems_allowed:\t1\n");
    proc_printf(buf, "Mems_allowed_list:\t0\n");
    // As getrusage has them.
    proc_printf(buf, "voluntary_ctxt_switches:\t%lu\n", task->nvcsw);
    proc_printf(buf, "nonvoluntary_ctxt_switches:\t0\n");

    unlock(&task->group->lock);
    if (locked)
        unlock(&task->general_lock);
    proc_put_task(task);
    return 0;
}

static int proc_pid_io_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;

    // For a thread-group leader report the whole process (live threads plus
    // the io_dead rollup of exited ones), matching Linux's /proc/<tgid>/io;
    // for any other task just that thread's counters.
    struct task_io_counters io = {};
    complex_lockt(&pids_lock, 1);
    if (task_is_leader(task)) {
        task_io_counters_add(&io, &task->group->io_dead);
        struct task *thread;
        list_for_each_entry(&task->group->threads, thread, group_links)
            task_io_counters_add(&io, &thread->io);
    } else {
        task_io_counters_add(&io, &task->io);
    }
    unlock(&pids_lock);
    proc_put_task(task);

    proc_printf(buf, "rchar: %llu\n", (unsigned long long) io.rchar);
    proc_printf(buf, "wchar: %llu\n", (unsigned long long) io.wchar);
    proc_printf(buf, "syscr: %llu\n", (unsigned long long) io.syscr);
    proc_printf(buf, "syscw: %llu\n", (unsigned long long) io.syscw);
    proc_printf(buf, "read_bytes: %llu\n", (unsigned long long) io.read_bytes);
    proc_printf(buf, "write_bytes: %llu\n", (unsigned long long) io.write_bytes);
    proc_printf(buf, "cancelled_write_bytes: %llu\n", (unsigned long long) io.cancelled_write_bytes);
    return 0;
}

static int proc_pid_cgroup_show(struct proc_entry *entry, struct proc_data *buf) {
    // v1 hierarchies are untracked, so every task reports at their root
    // ("/"). The named v1 hierarchies (e.g. name=elogind) must be listed
    // here or elogind/systemd fail to start with ENODATA ("Cannot determine
    // cgroup we are running in"). The v2 line reports the membership
    // recorded when the pid was written to a cgroup.procs file on the fake
    // cgroup2 hierarchy (fs/tmp.c) -- systemd --user derives its delegated
    // subtree from this line, and the previously hardcoded "0::/" made it
    // try to create its init.scope at the hierarchy root (EACCES for a
    // non-root manager, "Failed to allocate manager object").
    int next_id = 1;
    char seen[512] = "|";
    size_t seen_len = 1; // Length of seen
    struct mount *mount;
    // Under mounts_lock, as /proc/mounts walks it: a mount or umount frees
    // entries, and a tmpfs remount replaces mount->info.
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (strcmp(mount->fs->name, "cgroup") != 0)
            continue;
        const char *name = mount->info != NULL ? strstr(mount->info, "name=") : NULL;
        if (name == NULL)
            continue;
        char controller[128];
        size_t n = 0;
        for (const char *p = name; *p != '\0' && *p != ',' && n + 1 < sizeof(controller); p++)
            controller[n++] = *p;
        controller[n] = '\0';
        // Dedupe hierarchies that happen to be mounted more than once.
        char key[130];
        memcpy(key, controller, n);
        key[n] = '|';
        key[n + 1] = '\0';
        if (strstr(seen, key) != NULL)
            continue;
        if (seen_len + n + 1 < sizeof(seen)) {
            memcpy(seen + seen_len, key, n + 2);
            seen_len += n + 1;
        }
        proc_printf(buf, "%d:%s:/\n", next_id++, controller);
    }
    unlock(&mounts_lock);
    char v2_path[MAX_PATH] = "/";
    struct task *task = proc_get_task(entry);
    if (task != NULL) {
        cgroup_path_of_task(task, v2_path, sizeof(v2_path));
        proc_put_task(task);
    }
    proc_printf(buf, "0::%s\n", v2_path);
    return 0;
}

static int proc_pid_sched_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_task_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }

    unsigned long thread_count = 0;
    complex_lockt(&pids_lock, 0);
    thread_count = proc_thread_count(task);
    unlock(&pids_lock);

    proc_printf(buf, "%s (%d, #threads: %lu)\n", task->comm, task->pid, thread_count);
    proc_printf(buf, "---------------------------------------------------------\n");
    proc_printf(buf, "se.exec_start                                : 0.000000\n");
    proc_printf(buf, "se.vruntime                                  : 0.000000\n");
    proc_printf(buf, "se.sum_exec_runtime                          : 0.000000\n");
    proc_printf(buf, "nr_switches                                  : 0\n");
    proc_printf(buf, "nr_voluntary_switches                        : 0\n");
    proc_printf(buf, "nr_involuntary_switches                      : 0\n");
    proc_put_task(task);
    return 0;
}

// Lazy reservations have no page-table entries, so a walk of the page table
// cannot see them -- but the guest has them mapped, and readers of maps and
// smaps (the JVM sizes itself from maps; sanitizers and debuggers parse both)
// must be told. Collects a copy sorted by address into `pending`
// (MEM_LAZY_MAX long) for the walk to merge in: both files are in address
// order and parsers rely on that. Caller holds the mem lock.
static unsigned collect_pending_reservations(struct mem *mem, struct mem_lazy_map *pending) {
    unsigned pending_n = 0;
    for (unsigned i = 0; i < mem->lazy_count; i++)
        if (mem->lazy[i].start < mem->lazy[i].end)
            pending[pending_n++] = mem->lazy[i];
    for (unsigned i = 1; i < pending_n; i++)
        for (unsigned j = i; j > 0 && pending[j - 1].start > pending[j].start; j--) {
            struct mem_lazy_map t = pending[j - 1];
            pending[j - 1] = pending[j]; pending[j] = t;
        }
    return pending_n;
}

struct maps_heads;
static void maps_head_reservation(struct maps_heads *heads, struct proc_data *buf, const struct mem_lazy_map *l);

// Emit any lazy reservation starting before `limit`, keeping proc_maps_dump's
// output in address order.
static void emit_pending_maps(struct maps_heads *heads, struct proc_data *buf, struct mem_lazy_map *pending,
                              unsigned pending_n, unsigned *pending_i, page_t limit) {
    while (*pending_i < pending_n && pending[*pending_i].start < limit) {
        maps_head_reservation(heads, buf, &pending[(*pending_i)++]);
    }
}

// Does the page `pt` continue the region that starts at `start_pt`, `pages`
// pages before it? AOK keeps no VMAs, so maps and smaps rebuild each region
// from its pages, and a region is what Linux's would be: one struct data; or
// anonymous pages under one name; or pages of one file (one struct fd, as a
// VMA has one struct file) at consecutive offsets -- which is what a
// copy-on-write break leaves, the copy keeping its file (emu/memory.c,
// mem_break_cow_group), and what Linux merges adjacent mappings of one file
// into; or pages of one special mapping, a name with no file ([vdso]). All
// with one protection, sharing and growsdown.
//
// And one lock: mlock of the middle page of a mapping makes three VMAs of it on
// Linux, a file's at their own offsets, and munlock merges them back (MEASURED
// on 6.12; an anonymous mapping rejoins or not by Linux's VMA merge rules, and
// here always does). The locked byte follows a mapping everywhere its
// VM_LOCKED does -- stack growth, mremap, a copy-on-write copy -- so a locked
// process's [stack] stays one line. The whole byte: an on-fault lock is a VMA
// flag of its own (mlock2(MLOCK_ONFAULT) of the middle page of a locked file
// mapping is three lines, and mlock of it one again).
static bool maps_region_continues(struct mem *mem, page_t start, page_t page,
                                  const struct pt_entry *start_pt, const struct pt_entry *pt) {
    const page_t pages = page - start;
    // Sealed memory is a mapping of its own (mseal).
    if (mem_range_sealed(mem, page, 1) != mem_range_sealed(mem, start, 1))
        return false;
    const unsigned kind = P_RWX | P_SHARED | P_GROWSDOWN | P_GROWSMAPPED | P_ANONYMOUS | P_WIPEONFORK | P_DONTFORK |
        P_WATCHED;
    if ((pt->flags & kind) != (start_pt->flags & kind))
        return false;
    if (__atomic_load_n(&pt->locked, __ATOMIC_RELAXED) !=
            __atomic_load_n(&start_pt->locked, __ATOMIC_RELAXED))
        return false;
    const struct data *data = start_pt->data;
    if (pt->data == data)
        return true;
    if (pt->data->name != data->name)
        return false;
    if (pt->flags & P_ANONYMOUS)
        return true;
    if (data->fd != NULL)
        return pt->data->fd == data->fd &&
                data_file_offset(pt->data, pt_offset(pt)) ==
                data_file_offset(data, pt_offset(start_pt)) + ((size_t) pages << PAGE_BITS);
    return data->name != NULL;
}

// The file offset maps and smaps print for a region starting at `start_pt`:
// its own page's, which is not the mapping's first page's when an mprotect or
// munmap has split the mapping. 0 for memory with no file, as on Linux.
static unsigned long maps_region_offset(const struct pt_entry *start_pt) {
    const struct data *data = start_pt->data;
    if (data->fd == NULL)
        return (unsigned long) data->file_offset;
    return (unsigned long) data_file_offset(data, pt_offset(start_pt));
}

// " (deleted)" after a mapped file's name that no longer reaches it
// (generic_mark_deleted) -- what needrestart and lsof look for to find a
// library that was replaced under a running program. Asked once per file, not
// once per region: a library is mapped several times over, and the question
// is a lookup.
struct maps_mark {
    struct fd *fd;
    bool deleted;
    dev_t_ dev;
    uint64_t ino;
};

static void maps_mark_deleted(struct fd *fd, char *path, bool unreachable, struct maps_mark *mark) {
    if (fd != mark->fd) {
        mark->fd = fd;
        mark->deleted = false;
        if (!unreachable) {
            char probe[MAX_PATH + 1];
            snprintf(probe, sizeof(probe), "%s", path);
            generic_mark_deleted(fd, probe, sizeof(probe));
            mark->deleted = strcmp(probe, path) != 0;
        }
        fd_identity(fd, &mark->ino, &mark->dev);
    }
    if (mark->deleted && strlen(path) + 10 < MAX_PATH)
        strcat(path, " (deleted)");
}

// The first line of every region of a maps or smaps. Not written while the
// address space is locked: a file's path and number are asked of its
// filesystem, which has locks of its own, and those are waited for with a page
// fault or a signal's frame waiting for this. So what the lock is needed for is
// noted here, with where in the text the line goes, and maps_heads_write puts
// them in when it has been let go.
struct maps_head {
    size_t at;
    page_t start, end;
    unsigned flags;
    unsigned long offset;
    // A name that is not a file's (static or the kernel's own), or the file.
    char name[32];
    struct fd *fd;
    dev_t_ dev;
    uint64_t ino;
};
struct maps_heads {
    struct maps_head *heads;
    size_t count, capacity;
};

static struct maps_head *maps_head_new(struct maps_heads *heads, struct proc_data *buf,
                                       page_t start, page_t end, unsigned flags) {
    if (heads->count == heads->capacity) {
        size_t capacity = heads->capacity == 0 ? 64 : heads->capacity * 2;
        struct maps_head *grown = realloc(heads->heads, capacity * sizeof(*grown));
        if (grown == NULL)
            return NULL;
        heads->heads = grown;
        heads->capacity = capacity;
    }
    struct maps_head *head = &heads->heads[heads->count++];
    *head = (struct maps_head) {.at = buf->size, .start = start, .end = end, .flags = flags};
    return head;
}

// The guest's file a region is of, NULL for memory that has another name or none.
static struct fd *maps_region_file(const struct pt_entry *start_pt) {
    const struct data *data = start_pt->data;
    if ((start_pt->flags & (P_GROWSDOWN | P_GROWSMAPPED)) == P_GROWSDOWN || data->name != NULL || data->shared_key != 0 ||
            (start_pt->flags & (P_ANONYMOUS | P_SHARED)) == (P_ANONYMOUS | P_SHARED))
        return NULL;
    return data->fd;
}

static void maps_head_region(struct maps_heads *heads, struct proc_data *buf,
                             page_t start, page_t end, const struct pt_entry *start_pt) {
    struct maps_head *head = maps_head_new(heads, buf, start, end, start_pt->flags);
    if (head == NULL)
        return;
    const struct data *data = start_pt->data;
    head->offset = maps_region_offset(start_pt);
    // Shared memory with no file of the guest's is a file of the kernel's own
    // tmpfs on Linux, where a memfd's is (kernel/memfd.c has its device).
    if ((start_pt->flags & (P_GROWSDOWN | P_GROWSMAPPED)) == P_GROWSDOWN) {
        strcpy(head->name, "[stack]");
    } else if (data->name != NULL) {
        snprintf(head->name, sizeof(head->name), "%s", data->name);
    } else if (data->shared_key != 0) {
        // The segment's id is its inode number, as on Linux.
        snprintf(head->name, sizeof(head->name), "/SYSV%08x (deleted)", data->shm_key);
        head->dev = dev_make(0, FAKE_DEV_MINOR_MEMFD);
        head->ino = (uint64_t) data->shm_id;
    } else if ((start_pt->flags & (P_ANONYMOUS | P_SHARED)) == (P_ANONYMOUS | P_SHARED)) {
        // Of /dev/zero too. No number: AOK keeps none for it, and a large one
        // is several struct datas under one region.
        strcpy(head->name, "/dev/zero (deleted)");
        head->dev = dev_make(0, FAKE_DEV_MINOR_MEMFD);
    } else {
        head->fd = maps_region_file(start_pt);
        if (head->fd != NULL)
            fd_retain(head->fd);
    }
}

// A reservation's line: shared memory is named, as maps_head_region names it.
static void maps_head_reservation(struct maps_heads *heads, struct proc_data *buf, const struct mem_lazy_map *l) {
    struct maps_head *head = maps_head_new(heads, buf, l->start, l->end, l->flags);
    if (head != NULL && (l->flags & P_SHARED)) {
        strcpy(head->name, "/dev/zero (deleted)");
        head->dev = dev_make(0, FAKE_DEV_MINOR_MEMFD);
    }
}

// One region's line, as Linux's show_vma_header_prefix writes it: the name, if
// there is one, starts at the column where a kernel of the reader's word size
// puts it.
static void maps_print_head(struct proc_data *buf, const struct maps_head *head, struct maps_mark *mark) {
    char path[MAX_PATH];
    dev_t_ dev = head->dev;
    uint64_t ino = head->ino;
    if (head->fd != NULL) {
        bool unreachable;
        path[0] = '\0';
        generic_getpath_shown(head->fd, path, &unreachable);
        maps_mark_deleted(head->fd, path, unreachable, mark);
        dev = mark->dev;
        ino = mark->ino;
    } else {
        strcpy(path, head->name);
    }
    char line[160];
    int len = snprintf(line, sizeof(line), "%08llx-%08llx %c%c%c%c %08lx %02x:%02x %"PRIu64" ",
            (unsigned long long) (head->start << PAGE_BITS), (unsigned long long) (head->end << PAGE_BITS),
            head->flags & P_READ ? 'r' : '-',
            head->flags & P_WRITE ? 'w' : '-',
            head->flags & P_EXEC ? 'x' : '-',
            head->flags & P_SHARED ? 's' : 'p',
            head->offset, (unsigned) dev_major(dev), (unsigned) dev_minor(dev), ino);
    if (path[0] == '\0') {
        proc_printf(buf, "%s\n", line);
        return;
    }
    int column = current == NULL || task_is_64bit(current) ? 72 : 48;
    proc_printf(buf, "%s%*s %s\n", line, len < column ? column - len : 0, "", path);
}

// Called without the address space's lock. `from` is where in `buf` the text
// the heads belong to begins.
static void maps_heads_write(struct maps_heads *heads, struct proc_data *buf, size_t from) {
    // What was written, taken out to be put back between the lines.
    size_t size = buf->size - from;
    char *text = size != 0 ? malloc(size) : NULL;
    if (text != NULL)
        memcpy(text, buf->data + from, size);
    if (text != NULL || size == 0) {
        buf->size = from;
        struct maps_mark mark = {0};
        size_t done = 0;
        for (size_t i = 0; i < heads->count; i++) {
            size_t at = heads->heads[i].at - from;
            if (at > done)
                proc_buf_append(buf, text + done, at - done);
            done = at;
            maps_print_head(buf, &heads->heads[i], &mark);
        }
        if (size > done)
            proc_buf_append(buf, text + done, size - done);
    }
    free(text);
    for (size_t i = 0; i < heads->count; i++)
        if (heads->heads[i].fd != NULL)
            fd_close(heads->heads[i].fd);
    free(heads->heads);
}

// The next region at or after *page, whose first page is at `start` and which
// *page is left at the end of; false when there are no more. Called with the
// address space's lock held.
static bool maps_next_region(struct mem *mem, page_t *at, page_t *start_out) {
    page_t page = *at;
    while (page < mem->page_limit && mem_pt(mem, page) == NULL) {
        mem_next_page(mem, &page);
    }
    if (page >= mem->page_limit)
        return false;
    page_t start = page;
    struct pt_entry *start_pt = mem_pt(mem, start);

    // find the end of said region
    while (page < mem->page_limit) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt == NULL || !maps_region_continues(mem, start, page, start_pt, pt))
            break;
        page_t prev = page;
        mem_next_page(mem, &page);
        // mem_next_page is a SPARSE walk: from the last page of a leaf it
        // jumps over every unallocated leaf that follows, landing on the
        // next mapped page or on page_limit. That is what the hole-skipping
        // loop above wants and the exact opposite of what this one does --
        // the jump clears the pt == NULL test above, the both-anonymous
        // test passes, and the skipped hole disappears into the middle of a
        // region that claims to cover it.
        //
        // A native shell with one mapped megabyte at the top of its address
        // space reported a single 33 MB anonymous region ending at the
        // address ceiling: 256 live pages and 8192 holes, printed as one
        // extent. VmSize, which counts page-table entries rather than
        // walking regions, said 1024 kB alongside it. Parsers of this file
        // size themselves from these extents.
        //
        // Rewind to the page after the last mapped one: that is where the
        // region really ends, and where the outer loop should resume.
        if (page != prev + 1) {
            page = prev + 1;
            break;
        }
    }
    *start_out = start;
    *at = page;
    return true;
}

static void proc_maps_dump_entry(struct proc_entry *entry, struct task *task, struct proc_data *buf);

void proc_maps_dump(struct task *task, struct proc_data *buf) {
    proc_maps_dump_entry(NULL, task, buf);
}

static void proc_maps_dump_entry(struct proc_entry *entry, struct task *task, struct proc_data *buf) {
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    struct mem *mem = mm ? &mm->mem : NULL;
    if (mem == NULL)
        return;

    mem_read_lock_quiesce_aware(mem);

    // See collect_pending_reservations.
    struct mem_lazy_map pending[MEM_LAZY_MAX];
    unsigned pending_n = collect_pending_reservations(mem, pending);
    unsigned pending_i = 0;
    struct maps_heads heads = {0};
    const size_t from = buf->size;

    page_t page = 0;
    page_t start;
    while (maps_next_region(mem, &page, &start)) {
        emit_pending_maps(&heads, buf, pending, pending_n, &pending_i, start);
        maps_head_region(&heads, buf, start, page, mem_pt(mem, start));
    }
    emit_pending_maps(&heads, buf, pending, pending_n, &pending_i, mem->page_limit);
    mem_read_unlock_quiesce_aware(mem);
    maps_heads_write(&heads, buf, from);
    mm_release(mm);
}

static int proc_pid_maps_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || proc_task_going(task)) {
        proc_put_task(task);
        return _ESRCH;
    }
    proc_maps_dump_entry(entry, task, buf);
    proc_put_task(task);
    return 0;
}

// smaps-style per-region accounting. iSH has no swap and no dirty-bit
// tracking, so every guest-mapped page is counted as resident (Rss == Size)
// and anonymous/writable pages are treated as dirty, matching the common
// case (freshly-touched heap/stack) even though it can't observe an actual
// clean anonymous page. Pss approximates true proportional accounting by
// dividing a region's Rss by an estimated sharer count -- there is no
// reverse index from a data block to the tasks mapping it, so this is an
// estimate, not an exact cross-process PSS.
//
// The sharer count combines two independent signals, neither of which is
// struct data's raw refcount (that counts one increment per *page* in the
// region -- see pt_map -- so for an unshared N-page region it equals N, not
// 1; dividing by it directly would make Pss collapse toward a single page
// for every ordinary private mapping):
//   - intra-lineage sharing (fork): refcount / region_pages. This is exact
//     for never-written regions (the only ones eligible for the
//     cross-process registry below) since they can't fragment via COW, and
//     is a reasonable estimate otherwise.
//   - cross-process sharing: mmap_cache_count() for mappings registered in
//     fs/mmap_cache.c (never-writable file-backed mappings, where the host
//     OS's own page cache already backs independent mmap() calls onto the
//     same file+offset with the same physical pages -- this registry only
//     tracks that pre-existing sharing for reporting purposes).
// The two are combined with max() rather than summed: summing would need
// each cache entry to track its members' own intra-lineage counts to avoid
// double-counting, which isn't worth the complexity for a best-effort
// estimate.
//
// Per struct data, not per region. A region is not one struct data any more:
// a copy-on-write break's copy stays in its file's region (maps_region_
// continues), so a forked child's .data region can start with a page only it
// has, and judging the region by that page called all of it private -- Pss
// 16K where it was 10K. Each run of pages under one struct data is judged on
// its own, and the intra-lineage count is refcount over THIS mem's entries in
// the data (data_owner_entries), which stays right when an mprotect splits a
// mapping into several regions -- refcount / region pages called an
// exclusive page shared there (see mem_break_cow_group). A copy is anonymous
// memory, dirty, even in a file's region, as Linux counts it.
struct smaps_run {
    struct data *data;
    uint64_t pages, resident, swapped;
};

struct smaps_totals {
    uint64_t rss_kb, pss_kb;
    uint64_t shared_clean_kb, shared_dirty_kb;
    uint64_t private_clean_kb, private_dirty_kb;
    uint64_t anonymous_kb;
    uint64_t swap_kb;
    uint64_t locked_kb;
};

// The sharer estimate for one run of a region: see the comment above.
static uint64_t smaps_run_sharers(struct mem *mem, const struct smaps_run *run) {
    struct data *data = run->data;
    unsigned refcount = atomic_load_explicit(&data->refcount, memory_order_relaxed);
    if (refcount == 0)
        refcount = 1;
    uint32_t mine = data_owner_entries(data, mem);
    uint64_t intra_lineage_sharers = refcount / (mine != 0 ? mine : run->pages);
    if (intra_lineage_sharers == 0)
        intra_lineage_sharers = 1;
    unsigned cross_process_sharers = mmap_cache_count(data->cache_entry);
    return intra_lineage_sharers > cross_process_sharers ?
        intra_lineage_sharers : cross_process_sharers;
}

static void proc_smaps_region(struct proc_data *buf, struct mem *mem, page_t start, page_t end,
                               struct pt_entry *start_pt, const struct smaps_run *runs,
                               size_t nruns, struct maps_heads *heads, bool print_header,
                               struct smaps_totals *totals) {
    uint64_t region_pages = (uint64_t)(end - start);
    uint64_t size_kb = region_pages * (PAGE_SIZE / 1024);
    // Rss is the region's pages in the resident set -- used since they were
    // mapped, and not swapped out (mem_page_is_touched) -- counted the way
    // VmRSS is, so the regions add up to it. Everything derived from rss_kb
    // below -- Pss, the Shared/Private split, Referenced, Anonymous -- follows
    // it. It was Size - Swap, which counted a page that was never used.
    uint64_t swap_kb = 0, rss_kb = 0, pss_kb = 0, anonymous_kb = 0;
    uint64_t shared_clean_kb = 0, shared_dirty_kb = 0;
    uint64_t private_clean_kb = 0, private_dirty_kb = 0;
    // The header's letter and VmFlags' "sh" go by the first run, as they went
    // by the region's one struct data.
    bool shared_header = (start_pt->flags & P_SHARED) != 0;
    for (size_t i = 0; i < nruns; i++) {
        const struct smaps_run *run = &runs[i];
        uint64_t run_size_kb = run->pages * (PAGE_SIZE / 1024);
        uint64_t run_swap_kb = run->swapped * (PAGE_SIZE / 1024);
        if (run_swap_kb > run_size_kb)
            run_swap_kb = run_size_kb;
        uint64_t run_rss_kb = run->resident * (PAGE_SIZE / 1024);
        if (run_rss_kb > run_size_kb - run_swap_kb)
            run_rss_kb = run_size_kb - run_swap_kb;
        uint64_t sharers = smaps_run_sharers(mem, run);
        bool shared = (start_pt->flags & P_SHARED) || sharers > 1;
        bool anon = (start_pt->flags & P_ANONYMOUS) || run->data->copied;
        if (i == 0 && shared)
            shared_header = true;
        swap_kb += run_swap_kb;
        rss_kb += run_rss_kb;
        pss_kb += shared ? run_rss_kb / sharers : run_rss_kb;
        if (anon)
            anonymous_kb += run_rss_kb;
        if (shared) {
            if (anon)
                shared_dirty_kb += run_rss_kb;
            else
                shared_clean_kb += run_rss_kb;
        } else if (anon) {
            private_dirty_kb += run_rss_kb;
        } else {
            private_clean_kb += run_rss_kb;
        }
    }
    bool shared = shared_header;
    // Linux's Locked is the Pss of the region's resident pages when the region
    // is locked, and a region is all locked or none (maps_region_continues):
    // a locked mapping's pages that are not resident count in VmLck and not
    // here (MEASURED on 6.12: a locked PROT_NONE mapping is "lo" with Locked
    // 0 kB, and 16 kB once made writable, which populates it).
    uint64_t locked_kb = start_pt->locked ? pss_kb : 0;

    if (print_header) {
        maps_head_region(heads, buf, start, end, start_pt);
        proc_printf(buf, "Size:           %8"PRIu64" kB\n", size_kb);
        proc_printf(buf, "KernelPageSize: %8u kB\n", PAGE_SIZE / 1024);
        proc_printf(buf, "MMUPageSize:    %8u kB\n", PAGE_SIZE / 1024);
        proc_printf(buf, "Rss:            %8"PRIu64" kB\n", rss_kb);
        proc_printf(buf, "Pss:            %8"PRIu64" kB\n", pss_kb);
        proc_printf(buf, "Shared_Clean:   %8"PRIu64" kB\n", shared_clean_kb);
        proc_printf(buf, "Shared_Dirty:   %8"PRIu64" kB\n", shared_dirty_kb);
        proc_printf(buf, "Private_Clean:  %8"PRIu64" kB\n", private_clean_kb);
        proc_printf(buf, "Private_Dirty:  %8"PRIu64" kB\n", private_dirty_kb);
        proc_printf(buf, "Referenced:     %8"PRIu64" kB\n", rss_kb);
        proc_printf(buf, "Anonymous:      %8"PRIu64" kB\n", anonymous_kb);
        proc_printf(buf, "AnonHugePages:  %8d kB\n", 0);
        proc_printf(buf, "Swap:           %8"PRIu64" kB\n", swap_kb);
        proc_printf(buf, "Locked:         %8"PRIu64" kB\n", locked_kb);
        // "lo" is VM_LOCKED and "lf" VM_LOCKONFAULT, in the places Linux's
        // flag order puts them after the ones printed here: " lo lf" when both
        // (MEASURED on 6.12, "rd wr mr mw me lo lf ac sd").
        proc_printf(buf, "VmFlags:%s%s%s%s%s%s%s%s%s%s%s\n",
                start_pt->flags & P_READ ? " rd" : "",
                start_pt->flags & P_WRITE ? " wr" : "",
                start_pt->flags & P_EXEC ? " ex" : "",
                shared ? " sh" : "",
                start_pt->locked ? " lo" : "",
                start_pt->flags & P_DONTFORK ? " dc" : "",
                start_pt->locked & PT_LOCKONFAULT ? " lf" : "",
                start_pt->flags & P_WIPEONFORK ? " wf" : "",
                mem_entry_is_secret(start_pt) ? " dd" : "",
                start_pt->flags & P_WATCHED ? " uw" : "",
                mem_range_sealed(mem, start, 1) ? " sl" : "");
    }

    if (totals != NULL) {
        totals->rss_kb += rss_kb;
        totals->pss_kb += pss_kb;
        totals->shared_clean_kb += shared_clean_kb;
        totals->shared_dirty_kb += shared_dirty_kb;
        totals->private_clean_kb += private_clean_kb;
        totals->private_dirty_kb += private_dirty_kb;
        totals->anonymous_kb += anonymous_kb;
        totals->swap_kb += swap_kb;
        totals->locked_kb += locked_kb;
    }
}

// A lazy reservation, as smaps shows it: mapped, never touched, so nothing of
// it is resident, shared or swapped. Its size, page sizes and flags are set; every count is 0.
// Without this smaps left out every reservation that maps lists: an untouched
// 128M mmap was in maps and missing here, and once splits stopped materialising
// the rest of a reservation, a JVM heap with one committed page was three
// regions in maps and one here.
static void proc_smaps_reservation(struct maps_heads *heads, struct proc_data *buf, struct mem *mem, const struct mem_lazy_map *l,
                                   bool print_header) {
    if (!print_header)
        return;
    uint64_t size_kb = (uint64_t) (l->end - l->start) * (PAGE_SIZE / 1024);
    bool shared = (l->flags & P_SHARED) != 0;
    maps_head_reservation(heads, buf, l);
    proc_printf(buf, "Size:           %8"PRIu64" kB\n", size_kb);
    proc_printf(buf, "KernelPageSize: %8u kB\n", PAGE_SIZE / 1024);
    proc_printf(buf, "MMUPageSize:    %8u kB\n", PAGE_SIZE / 1024);
    static const char *const zero_rows[] = {
        "Rss:            ", "Pss:            ", "Shared_Clean:   ", "Shared_Dirty:   ",
        "Private_Clean:  ", "Private_Dirty:  ", "Referenced:     ", "Anonymous:      ",
        "AnonHugePages:  ", "Swap:           ", "Locked:         ",
    };
    for (size_t i = 0; i < sizeof(zero_rows) / sizeof(zero_rows[0]); i++)
        proc_printf(buf, "%s%8d kB\n", zero_rows[i], 0);
    // Locked, but with nothing resident, so Locked above is 0 all the same.
    proc_printf(buf, "VmFlags:%s%s%s%s%s%s%s%s%s%s\n",
            l->flags & P_READ ? " rd" : "",
            l->flags & P_WRITE ? " wr" : "",
            l->flags & P_EXEC ? " ex" : "",
            shared ? " sh" : "",
            l->flags & MEM_LAZY_LOCKED ? " lo" : "",
            l->flags & P_DONTFORK ? " dc" : "",
            l->flags & MEM_LAZY_LOCKONFAULT ? " lf" : "",
            l->flags & P_WIPEONFORK ? " wf" : "",
            l->flags & P_WATCHED ? " uw" : "",
            mem_unsealed_prefix(mem, l->start, l->end - l->start) == 0 ? " sl" : "");
}

static void proc_smaps_walk(struct proc_entry *entry, struct task *task, struct proc_data *buf, bool rollup) {
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    struct mem *mem = mm ? &mm->mem : NULL;
    if (mem == NULL)
        return;

    struct smaps_totals totals = {0};
    struct smaps_run *runs = NULL;
    size_t runs_cap = 0;
    page_t rollup_start = 0;
    page_t rollup_end = 0;
    bool any_region = false;
    // Asked once for the whole file, not once per page: with swap off no entry
    // can be non-resident, so the per-page load below would always answer the
    // same thing and this walk stays exactly as expensive as it was.
    bool count_swapped = swap_enabled();

    mem_read_lock_quiesce_aware(mem);
    // Reservations are regions too, merged in by address as proc_maps_dump
    // does, so the two files list the same regions.
    struct mem_lazy_map pending[MEM_LAZY_MAX];
    unsigned pending_n = collect_pending_reservations(mem, pending);
    unsigned pending_i = 0;
    struct maps_heads heads = {0};
    const size_t from = buf->size;
    page_t page = 0;
    while (page < mem->page_limit) {
        while (page < mem->page_limit && mem_pt(mem, page) == NULL) {
            mem_next_page(mem, &page);
        }
        if (page >= mem->page_limit)
            break;
        page_t start = page;
        struct pt_entry *start_pt = mem_pt(mem, start);
        size_t nruns = 0;

        while (page < mem->page_limit) {
            struct pt_entry *pt = mem_pt(mem, page);
            if (pt == NULL || !maps_region_continues(mem, start, page, start_pt, pt))
                break;
            // A new run where the struct data changes. Out of memory for the
            // array, the page joins the run before it: a worse estimate, not a
            // wrong region.
            if (nruns == 0 || runs[nruns - 1].data != pt->data) {
                if (nruns == runs_cap) {
                    size_t cap = runs_cap == 0 ? 16 : runs_cap * 2;
                    struct smaps_run *grown = realloc(runs, cap * sizeof(*runs));
                    if (grown != NULL) {
                        runs = grown;
                        runs_cap = cap;
                    }
                }
                if (nruns < runs_cap)
                    runs[nruns++] = (struct smaps_run) {.data = pt->data};
            }
            struct smaps_run *run = nruns != 0 ? &runs[nruns - 1] : NULL;
            // Counted here, after the three tests that decide the page is part
            // of this region and before the step that can end it, so each page
            // of the region is counted exactly once -- including the page that
            // ends the region through the sparse-walk guard below, which is in
            // it, unlike the pages that fail a test above, which are not.
            //
            // Through mem_page_is_swapped, which asks the FRAME rather than
            // reading PT_SWAPPED in the entry directly. That bit is a
            // conservative hint (see its comment in emu/memory.h): after a
            // fork, the address space that did not fault a frame back keeps
            // entries reading SWAPPED over memory that is resident. Reading it
            // here would make this file's Swap disagree with VmSwap in
            // /proc/<pid>/status, which comes from mem_resident_page_count and
            // does ask the frame -- two figures for one fact, differing, which
            // is exactly what deriving them from one source is meant to
            // prevent.
            if (run != NULL) {
                run->pages++;
                if (count_swapped && mem_page_is_swapped(pt))
                    run->swapped++;
                if (mem_page_is_touched(pt))
                    run->resident++;
            }
            page_t prev = page;
            mem_next_page(mem, &page);
            // Same sparse-walk trap as proc_maps_dump; see the comment there.
            // Here it also inflated every total this file reports, since a
            // region's Rss is computed from its extent.
            if (page != prev + 1) {
                page = prev + 1;
                break;
            }
        }
        page_t end = page;

        for (; pending_i < pending_n && pending[pending_i].start < start; pending_i++) {
            if (!any_region)
                rollup_start = pending[pending_i].start;
            any_region = true;
            proc_smaps_reservation(&heads, buf, mem, &pending[pending_i], !rollup);
        }
        if (!any_region)
            rollup_start = start;
        rollup_end = end;
        any_region = true;

        proc_smaps_region(buf, mem, start, end, start_pt, runs, nruns, &heads, !rollup,
                          &totals);
    }
    for (; pending_i < pending_n; pending_i++) {
        if (!any_region)
            rollup_start = pending[pending_i].start;
        any_region = true;
        rollup_end = pending[pending_i].end;
        proc_smaps_reservation(&heads, buf, mem, &pending[pending_i], !rollup);
    }
    mem_read_unlock_quiesce_aware(mem);
    free(runs);
    maps_heads_write(&heads, buf, from);

    if (rollup && any_region) {
        proc_printf(buf, "%08llx-%08llx ---p 00000000 00:00 0                          [rollup]\n",
                (unsigned long long) (rollup_start << PAGE_BITS), (unsigned long long) (rollup_end << PAGE_BITS));
        proc_printf(buf, "Rss:            %8"PRIu64" kB\n", totals.rss_kb);
        proc_printf(buf, "Pss:            %8"PRIu64" kB\n", totals.pss_kb);
        proc_printf(buf, "Shared_Clean:   %8"PRIu64" kB\n", totals.shared_clean_kb);
        proc_printf(buf, "Shared_Dirty:   %8"PRIu64" kB\n", totals.shared_dirty_kb);
        proc_printf(buf, "Private_Clean:  %8"PRIu64" kB\n", totals.private_clean_kb);
        proc_printf(buf, "Private_Dirty:  %8"PRIu64" kB\n", totals.private_dirty_kb);
        proc_printf(buf, "Referenced:     %8"PRIu64" kB\n", totals.rss_kb);
        proc_printf(buf, "Anonymous:      %8"PRIu64" kB\n", totals.anonymous_kb);
        proc_printf(buf, "Swap:           %8"PRIu64" kB\n", totals.swap_kb);
        proc_printf(buf, "Locked:         %8"PRIu64" kB\n", totals.locked_kb);
    }

    mm_release(mm);
}

static int proc_pid_smaps_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return _ESRCH;
    }
    proc_smaps_walk(entry, task, buf, false);
    proc_put_task(task);
    return 0;
}

static int proc_pid_smaps_rollup_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return _ESRCH;
    }
    proc_smaps_walk(entry, task, buf, true);
    proc_put_task(task);
    return 0;
}

static ssize_t proc_pid_mem_pread(struct proc_entry *entry, struct proc_data *buf, off_t offset, int UNUSED(flags)) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    // The mode alone is not the gate: an fd opened when the credentials
    // allowed it must not keep working after they change, and root-owned
    // 0600 still has to be refused to a different uid.
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    if (mm == NULL) {
        proc_put_task(task);
        return stale ? 0 : _ESRCH;
    }
    int result = user_read_task_ptrace_mem(task, &mm->mem, (guest_addr_t)offset, buf->data, buf->size);
    mm_release(mm);
    proc_put_task(task);
    // An address the target has not mapped is an I/O error, not a permission
    // one -- mem_rw's access_remote_vm failure returns -EIO. The bare -1 this
    // used to return is _EPERM, which reads as "you may not do this at all"
    // and is what gdb reported when it probed an unmapped address.
    // MEASURED on x86_64 Linux 6.12: pread of an unmapped address through
    // /proc/<pid>/task/<tid>/mem gives EIO, at address 0 too.
    return result ? _EIO : (ssize_t) buf->size;
}

static ssize_t proc_pid_mem_pwrite(struct proc_entry *entry, struct proc_data *buf, off_t offset) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    // The mode alone is not the gate: an fd opened when the credentials
    // allowed it must not keep working after they change, and root-owned
    // 0600 still has to be refused to a different uid.
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    if (mm == NULL) {
        proc_put_task(task);
        return stale ? 0 : _ESRCH;
    }
    int result = user_write_task_ptrace_mem(task, &mm->mem, (guest_addr_t)offset, buf->data, buf->size);
    mm_release(mm);
    proc_put_task(task);
    // See the read side: EIO, not the bare -1 that means EPERM.
    return result ? _EIO : (ssize_t) buf->size;
}


// /proc/<pid>/map_files: a link for each mapping of a file, named by the
// addresses it is at. (Memory that is shared with no file of the guest's is one
// of the kernel's own on Linux and has a link too; here it has none.)
static struct proc_dir_entry proc_pid_map_file;

// *file is the first one mapped at or after *page, retained; *page is left at
// its end. False when there is none.
static bool proc_next_map_file(struct proc_entry *entry, struct task *task, page_t *page, page_t *start,
                               struct fd **file) {
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    if (mm == NULL)
        return false;
    *file = NULL;
    mem_read_lock_quiesce_aware(&mm->mem);
    while (*file == NULL && maps_next_region(&mm->mem, page, start)) {
        *file = maps_region_file(mem_pt(&mm->mem, *start));
        if (*file != NULL)
            fd_retain(*file);
    }
    mem_read_unlock_quiesce_aware(&mm->mem);
    mm_release(mm);
    return *file != NULL;
}

static struct fd *proc_entry_map_file(struct proc_entry *entry, struct task *task, uint64_t start, uint64_t end) {
    page_t page = (page_t) start, found;
    struct fd *file;
    if (page != start || !proc_next_map_file(entry, task, &page, &found, &file))
        return NULL;
    if (found == start && page == end)
        return file;
    fd_close(file);
    return NULL;
}

struct fd *proc_map_file_retain(struct task *task, uint64_t start, uint64_t end) {
    return proc_entry_map_file(NULL, task, start, end);
}

static bool proc_pid_map_files_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return false;
    page_t page = (page_t) *index, start;
    struct fd *file;
    bool found = proc_next_map_file(entry, task, &page, &start, &file);
    proc_put_task(task);
    if (!found)
        return false;
    *index = page;
    // The link's bits say what the file was opened for, as in fd.
    int flags = fd_getflags(file);
    fd_close(file);
    int accmode = flags >= 0 ? flags & O_ACCMODE_ : O_RDWR_;
    *next_entry = (struct proc_entry) {&proc_pid_map_file, .pid = entry->pid, .map_start = start, .map_end = page,
        .map_mode = accmode == O_RDONLY_ ? 0400 : accmode == O_WRONLY_ ? 0200 : 0600};
    return true;
}

static void proc_pid_map_file_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 64, "%llx-%llx", (unsigned long long) entry->map_start << PAGE_BITS,
            (unsigned long long) entry->map_end << PAGE_BITS);
}

static mode_t_ proc_pid_map_file_getmode(struct proc_entry *entry) {
    return (mode_t_) entry->map_mode;
}

static struct proc_dir_entry proc_pid_fd;
static struct proc_dir_entry proc_pid_fdinfo_entry;

static bool proc_pid_fd_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return false;
    }
    struct fdtable *files = proc_task_files_retain(task);
    if (files == NULL) {
        proc_put_task(task);
        return false;
    }
    lock(&files->lock, 0);
    while (*index < files->size && files->files[*index] == NULL)
        (*index)++;
    fd_t f = (*index)++;
    bool any_left = (unsigned) f < files->size;
    unlock(&files->lock);
    fdtable_release(files);
    proc_put_task(task);
    *next_entry = (struct proc_entry) {&proc_pid_fd, .pid = entry->pid, .fd = f};
    return any_left;
}

static void proc_pid_fd_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%d", entry->fd);
}

static bool proc_pid_fdinfo_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return false;
    }
    struct fdtable *files = proc_task_files_retain(task);
    if (files == NULL) {
        proc_put_task(task);
        return false;
    }
    lock(&files->lock, 0);
    while (*index < files->size && files->files[*index] == NULL)
        (*index)++;
    fd_t f = (*index)++;
    bool any_left = (unsigned) f < files->size;
    unlock(&files->lock);
    fdtable_release(files);
    proc_put_task(task);
    *next_entry = (struct proc_entry) {&proc_pid_fdinfo_entry, .pid = entry->pid, .fd = f};
    return any_left;
}

// The text of a /proc/<pid>/{fd/N,cwd,root,exe} link for `fd`. readlink(2)
// is shown what Linux prints (generic_getpath_shown). A path walk through the
// link -- open("/proc/self/cwd/f") -- follows this text, where Linux jumps
// straight to the file (nd_jump_link), so it gets a path that reaches the
// file (generic_getpath). The two differ only in a lazily unmounted bind,
// where the shown path is from the bind's own root and walking it would land
// on whatever that name means in the real root.
//
// Then rebased against the CALLING process's chroot root, not the target
// task's -- readlink of these links is d_path() against current's root on
// real Linux -- except for a path from a detached bind's root, which no root
// contains and Linux prints as it is. The shown text and the walked text part
// ways again outside the root: readlink(2) gets the global path, or a
// "socket:[N]"-style name, as Linux prints them (fs_rebase_shown_link_path);
// a walk gets text that cannot reach a different file inside the chroot
// (fs_rebase_readlink_path).
//
// What is shown also says " (deleted)" after a name that no longer reaches the
// file, as Linux's does; the walked text never does.
static int proc_pid_link_path(struct proc_entry *entry, struct fd *fd, char *buf) {
    bool unreachable = false;
    int err = entry->shown ? generic_getpath_shown(fd, buf, &unreachable)
                           : generic_getpath(fd, buf);
    char mark[MAX_PATH + 1] = "";
    if (err >= 0 && entry->shown && !unreachable) {
        strcpy(mark, buf);
        generic_mark_deleted(fd, mark, sizeof(mark));
    }
    if (err >= 0 && !unreachable)
        err = entry->shown ? fs_rebase_shown_link_path(current->fs, buf)
                           : fs_rebase_readlink_path(current->fs, buf);
    // After the rebase, which works on the path alone.
    size_t len = strlen(buf), mark_len = strlen(mark);
    if (err >= 0 && mark_len > 10 && strcmp(mark + mark_len - 10, " (deleted)") == 0 &&
            (len < 10 || strcmp(buf + len - 10, " (deleted)") != 0) && len + 10 <= MAX_PATH)
        strcat(buf, " (deleted)");
    return err;
}

static int proc_pid_map_file_readlink(struct proc_entry *entry, char *buf) {
    // Reading the link needs no more than its directory does; following it does
    // (Linux's proc_map_files_get_link). procfd_resolve asks for an open.
    if (!entry->shown && !current_may_follow_map_files())
        return _EPERM;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ENOENT;
    struct fd *file = proc_entry_map_file(entry, task, entry->map_start, entry->map_end);
    proc_put_task(task);
    if (file == NULL)
        return _ENOENT;
    int err = proc_pid_link_path(entry, file, buf);
    fd_close(file);
    return err;
}

static int proc_pid_fd_readlink(struct proc_entry *entry, char *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return _ESRCH;
    }
    struct fdtable *files = proc_task_files_retain(task);
    if (files == NULL) {
        proc_put_task(task);
        return _ESRCH;
    }
    lock(&files->lock, 0);
    struct fd *fd = fdtable_get(files, entry->fd);
    if (fd != NULL)
        fd = fd_retain(fd);
    unlock(&files->lock);
    fdtable_release(files);
    int err = fd == NULL ? _ENOENT : proc_pid_link_path(entry, fd, buf);
    if (fd != NULL)
        fd_close(fd);
    proc_put_task(task);
    return err;
}

static int proc_pid_fdinfo_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return _ESRCH;
    }
    struct fdtable *files = proc_task_files_retain(task);
    if (files == NULL) {
        proc_put_task(task);
        return _ESRCH;
    }
    lock(&files->lock, 0);
    struct fd *fd = fdtable_get(files, entry->fd);
    if (fd == NULL) {
        unlock(&files->lock);
        fdtable_release(files);
        proc_put_task(task);
        return _ENOENT;
    }
    fd = fd_retain(fd);
    unlock(&files->lock);
    proc_printf(buf, "pos:\t%lu\n", fd->offset);
    proc_printf(buf, "flags:\t0%o\n", fd_getflags(fd));
    // The mount the file is on, by the same ID mountinfo and statx give it.
    // This was a constant 1, which named whatever mount happened to be first
    // in the list. Sockets, pipes and the other anonymous inodes are on no
    // listed mount, as Linux's sockfs and pipefs are not.
    // fd->mnt_id first: for a file opened through a bind, fd->mount is the
    // origin the bind aliases, not the mount it was opened on.
    proc_printf(buf, "mnt_id:\t%d\n", fd->mnt_id != 0 ? fd->mnt_id
                                   : fd->mount != NULL ? mount_id(fd->mount) : MOUNT_ID_HIDDEN);
    uint64_t ino;
    dev_t_ dev;
    fd_identity(fd, &ino, &dev);
    proc_printf(buf, "ino:\t%llu\n", (unsigned long long) ino);
    fd_show_locks(fd, files, buf);
    if (fd->ops->show_fdinfo != NULL)
        fd->ops->show_fdinfo(fd, buf);
    fdtable_release(files);
    fd_close(fd);
    proc_put_task(task);
    return 0;
}

static int proc_pid_exe_readlink(struct proc_entry *entry, char *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL || task->exiting == true) {
        int err = task != NULL && proc_task_ended(task) ? _ENOENT : _ESRCH;
        proc_put_task(task);
        return err;
    }
    if (!task_lock_unless_exiting(task)) {
        proc_put_task(task);
        return _ESRCH;
    }
    struct fd *fd = NULL;
    if (task->mm != NULL && task->mm->exefile != NULL)
        fd = fd_retain(task->mm->exefile);
    unlock(&task->general_lock);
    if (fd == NULL) {
        proc_put_task(task);
        return _ESRCH;
    }
    int err = proc_pid_link_path(entry, fd, buf);
    fd_close(fd);
    proc_put_task(task);
    return err;
}

static void proc_pid_task_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%d", current_pid_shown(entry->pid));
}

static struct proc_dir_entry proc_pid_task;

// A thread cannot itself have a thread group, so /proc/<pid>/task/<tid>/
// must NOT expose a "task" child the way /proc/<pid>/ does -- reusing
// proc_pid_children wholesale there would make each thread directory
// contain another "task" entry pointing at itself, i.e.
// task/<tid>/task/<tid>/task/... forever. htop's thread scanner walked
// straight into that, endlessly rediscovering "more threads" one level
// down and leaking an fd per open() until it hit its fd-table limit and
// wedged. Filter that one entry out.
extern struct proc_children proc_pid_children;

static bool proc_pid_task_dir_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    while (*index < proc_pid_children.count) {
        struct proc_dir_entry *candidate = &proc_pid_children.entries[*index];
        (*index)++;
        // (The others are the whole process's, and Linux has them only there.)
        if (strcmp(candidate->name, "task") == 0 || strcmp(candidate->name, "mountstats") == 0 ||
                strcmp(candidate->name, "map_files") == 0 ||
                strcmp(candidate->name, "timers") == 0 ||
                strcmp(candidate->name, "timerslack_ns") == 0)
            continue;
        *next_entry = (struct proc_entry) {candidate, .pid = entry->pid};
        return true;
    }
    return false;
}

// From the lowest number up, *index being the last one told: a thread that goes
// while the directory is read moves none of the others.
static bool proc_pid_task_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    if (pid_is_kthread((dword_t) entry->pid, NULL)) {
        if (*index != 0)
            return false;
        *index = (unsigned long) entry->pid;
        *next_entry = (struct proc_entry) {&proc_pid_task, .pid = entry->pid};
        return true;
    }
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return false;

    pid_t_ tid = 0;
    complex_lockt(&pids_lock, 0);
    // One that has ended has left the group's list, and is still here until it is
    // waited for: a zombie by itself, or a main thread whose others run on. After
    // that the group may be gone.
    struct pid *slot = pid_get_global((dword_t) task->pid);
    if (slot != NULL && slot->task == task) {
        struct task *t = task->group->leader;
        if (t != NULL && (unsigned long) t->pid > *index)
            tid = t->pid;
        list_for_each_entry(&task->group->threads, t, group_links) {
            if ((unsigned long) t->pid > *index && (tid == 0 || t->pid < tid))
                tid = t->pid;
        }
    }
    unlock(&pids_lock);
    proc_put_task(task);

    if (tid == 0)
        return false;
    *index = (unsigned long) tid;
    *next_entry = (struct proc_entry) {&proc_pid_task, .pid = tid};
    return true;
}

// The CLONE_NEW* flag each kind of namespace corresponds to (kernel/ns_ckpt.h) is
// what NS_GET_NSTYPE reports.
struct proc_ns_type {
    const char *name;
    unsigned long inode;            // the initial one's, Linux's fixed number
    unsigned nstype;
};

// "net" is here because a network namespace can be made (kernel/net_ns.h),
// and only because of that: systemd's ns_type_supported() reads this file
// to decide whether to unshare for a PrivateNetwork=yes unit. While it was
// listed and unshare(CLONE_NEWNET) was ENOSYS, systemd-hostnamed, -localed,
// shadow and coredump all failed at step NETWORK. The two change together;
// tests/manual/namespace_errno.c holds them to it.
//
// The same goes for every other kind: what is listed here can be made. While
// "cgroup" was listed and could not be, bubblewrap's --unshare-cgroup-try (and
// so --unshare-all) read it as "supported", asked for CLONE_NEWCGROUP and
// stopped at "Creating new namespace failed"; systemd's
// ProtectControlGroups=private reads it the same way.
static const struct proc_ns_type proc_ns_types[] = {
    {"cgroup", 4026531835, CLONE_NEWCGROUP_},
    {"ipc", 4026531839, CLONE_NEWIPC_},
    {"mnt", 4026531840, CLONE_NEWNS_},
    {"net", 4026531992, CLONE_NEWNET_},
    {"pid", 4026531836, CLONE_NEWPID_},
    {"pid_for_children", 4026531836, CLONE_NEWPID_},
    {"time", 4026531834, CLONE_NEWTIME_},
    {"time_for_children", 4026531834, CLONE_NEWTIME_},
    {"user", 4026531837, CLONE_NEWUSER_},
    {"uts", 4026531838, CLONE_NEWUTS_},
};
#define PROC_NS_TYPES_LEN (sizeof(proc_ns_types) / sizeof(proc_ns_types[0]))

static struct proc_dir_entry proc_pid_ns_entry;

static bool proc_pid_ns_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return false;
    }
    proc_put_task(task);
    if (*index >= PROC_NS_TYPES_LEN)
        return false;
    *next_entry = (struct proc_entry) {&proc_pid_ns_entry, .pid = entry->pid, .fd = (sdword_t) *index};
    (*index)++;
    return true;
}

static void proc_pid_ns_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%s", proc_ns_types[entry->fd].name);
}

// The inode number of `task`'s namespace of the kind at `index`. 0 when the
// task is in do_exit's teardown, which is releasing its namespaces. With
// `ns_out`, the namespace is also retained and returned through it (NULL for
// the initial one, but for UTS and IPC), taken under the same lock as its
// number so the two agree.
static unsigned long proc_ns_inode_retain(struct task *task, unsigned index, void **ns_out) {
    unsigned long inode = proc_ns_types[index].inode;
    unsigned nstype = proc_ns_types[index].nstype;
    if (ns_out != NULL)
        *ns_out = NULL;
    // Not a plain lock: see task_lock_unless_exiting.
    if (!task_lock_unless_exiting(task))
        return 0;
    if (nstype == CLONE_NEWNS_) {
        // A task's NULL is the initial namespace, and so is a descriptor's:
        // only another one is held.
        inode = mnt_ns_or_init(task->mnt_ns)->inode;
        if (ns_out != NULL)
            *ns_out = mnt_ns_retain(task->mnt_ns);
        unlock(&task->general_lock);
        return inode;
    }
    if (nstype == CLONE_NEWPID_) {
        // "pid" is the namespace the task is in; "pid_for_children" the one
        // its next child will be, when an unshare has set one aside.
        struct pid_namespace *pid_ns = task->pid_ns;
        if (strcmp(proc_ns_types[index].name, "pid_for_children") == 0 && task->pid_ns_for_children != NULL)
            pid_ns = task->pid_ns_for_children;
        if (pid_ns != NULL)
            inode = pid_ns->inode;
        if (ns_out != NULL)
            *ns_out = pid_ns_retain(pid_ns);
        unlock(&task->general_lock);
        return inode;
    }
    if (nstype == CLONE_NEWNET_) {
        if (task->net_ns != NULL)
            inode = task->net_ns->inode;
        if (ns_out != NULL)
            *ns_out = net_ns_retain(task->net_ns);
        unlock(&task->general_lock);
        return inode;
    }
    if (nstype == CLONE_NEWCGROUP_) {
        if (task->cgroup_ns != NULL)
            inode = task->cgroup_ns->inode;
        if (ns_out != NULL)
            *ns_out = cgroup_ns_retain(task->cgroup_ns);
        unlock(&task->general_lock);
        return inode;
    }
    if (nstype == CLONE_NEWTIME_) {
        // As for the pid kind: the one it is in, or its next child's.
        struct time_namespace *time_ns = strcmp(proc_ns_types[index].name, "time_for_children") == 0 ?
            time_ns_for_children(task) : task->time_ns;
        if (time_ns != NULL)
            inode = time_ns->inode;
        if (ns_out != NULL)
            *ns_out = time_ns_retain(time_ns);
        unlock(&task->general_lock);
        return inode;
    }
    if (nstype == CLONE_NEWUSER_) {
        // NULL is the initial one here too, with the number it has always had.
        if (task->user_ns != NULL)
            inode = task->user_ns->inode;
        if (ns_out != NULL)
            *ns_out = user_ns_retain(task->user_ns);
        unlock(&task->general_lock);
        return inode;
    }
    inode = 0;
    if (nstype == CLONE_NEWUTS_ && task->uts_ns != NULL) {
        inode = task->uts_ns->inode;
        if (ns_out != NULL)
            *ns_out = uts_ns_retain(task->uts_ns);
    }
    if (nstype == CLONE_NEWIPC_ && task->ipc_ns != NULL) {
        inode = task->ipc_ns->inode;
        if (ns_out != NULL)
            *ns_out = ipc_ns_retain(task->ipc_ns);
    }
    unlock(&task->general_lock);
    return inode;
}

static unsigned long proc_ns_inode(struct task *task, unsigned index) {
    return proc_ns_inode_retain(task, index, NULL);
}

static void proc_ns_release(unsigned index, void *ns) {
    if (ns == NULL)
        return;
    if (proc_ns_types[index].nstype == CLONE_NEWUTS_)
        uts_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWIPC_)
        ipc_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWNS_)
        mnt_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWUSER_)
        user_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWPID_)
        pid_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWNET_)
        net_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWCGROUP_)
        cgroup_ns_release(ns);
    else if (proc_ns_types[index].nstype == CLONE_NEWTIME_)
        time_ns_release(ns);
}

// What a link to one says before its number: the KIND, so that
// pid_for_children reads "pid:[...]", as on Linux. The first entry of each kind
// in the table carries its plain name.
static const char *proc_ns_kind_name(unsigned index) {
    unsigned i = 0;
    while (proc_ns_types[i].nstype != proc_ns_types[index].nstype)
        i++;
    return proc_ns_types[i].name;
}

static int proc_pid_ns_readlink(struct proc_entry *entry, char *buf) {
    struct task *task = proc_get_task(entry);
    if ((task == NULL) || (task->exiting == true)) {
        proc_put_task(task);
        return _ESRCH;
    }
    unsigned long inode = proc_ns_inode(task, (unsigned) entry->fd);
    proc_put_task(task);
    if (inode == 0)
        return _ESRCH;
    snprintf(buf, MAX_PATH, "%s:[%lu]", proc_ns_kind_name((unsigned) entry->fd), inode);
    return 0;
}

// A namespace fd does no I/O of its own; it exists to be handed to setns()
// (kernel/fork.c). Savers like nix treat a failure to OPEN one as fatal.
// Linux fails reads on an nsfs fd with EINVAL (no read op in nsfs), not
// EBADF, even though the fd was opened readable.
static ssize_t proc_ns_read(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(bufsize)) {
    return _EINVAL;
}
// The nsfs ioctls (linux/nsfs.h). A namespace fd cannot be read or written,
// but it can be ASKED things, and lsns is built entirely out of asking: it
// opens every /proc/<pid>/ns/* link and calls NS_GET_USERNS on each to group
// namespaces by owner. Answering ENOTTY made it give up with "Unsupported
// ioctl NS_GET_USERNS" and print nothing at all.
//
// For the INITIAL namespaces every answer below is what Devuan gives -- owned
// by root, with no parent anybody may look at. A user or pid namespace made
// since then answers for itself: its own owner, and its parent when the
// caller may see it. Measured, not assumed:
//
//   NS_GET_USERNS     an fd for the owning user namespace; EPERM when asked
//                     of a user namespace that is its own owner
//   NS_GET_PARENT     EINVAL for the flat kinds (mnt, net, uts, ipc, cgroup,
//                     time), EPERM for the hierarchical ones (pid, user)
//                     whose parent is outside what the caller may see
//   NS_GET_NSTYPE     the CLONE_NEW* flag for the kind
//   NS_GET_OWNER_UID  the owner's uid, and only for a user namespace --
//                     EINVAL for every other kind
//
// The distinction between EINVAL and EPERM on NS_GET_PARENT is not cosmetic:
// EINVAL means "this kind of namespace has no parent" and EPERM means "it has
// one and you may not see it", and lsns uses exactly that to decide whether a
// namespace is a hierarchy root.
#define NS_GET_USERNS_ 0xb701
#define NS_GET_PARENT_ 0xb702
#define NS_GET_NSTYPE_ 0xb703
#define NS_GET_OWNER_UID_ 0xb704
// A mount namespace's 64-bit ID, as statmount(2) and listmount(2) take it.
#define NS_GET_MNTNS_ID_ 0x8008b705

static ssize_t proc_ns_ioctl_size(int cmd) {
    // Only NS_GET_OWNER_UID and NS_GET_MNTNS_ID take a pointer; the rest carry
    // their answer in the return value.
    if (cmd == NS_GET_OWNER_UID_)
        return sizeof(uid_t_);
    if ((dword_t) cmd == NS_GET_MNTNS_ID_)
        return sizeof(qword_t);
    return 0;
}

static struct fd *proc_ns_fd_for_index(unsigned index, unsigned long inode, void *ns);

// The first entry of a kind in the table: the one that carries its plain name.
static unsigned proc_ns_index_of(unsigned nstype) {
    unsigned index;
    for (index = 0; index < PROC_NS_TYPES_LEN; index++)
        if (proc_ns_types[index].nstype == nstype)
            break;
    return index;
}

static int proc_ns_ioctl(struct fd *fd, int cmd, void *arg) {
    unsigned index = fd->nsfs.type_index;
    if (index >= PROC_NS_TYPES_LEN)
        return _EINVAL;
    unsigned nstype = proc_ns_types[index].nstype;
    if ((dword_t) cmd == NS_GET_MNTNS_ID_) {
        if (nstype != CLONE_NEWNS_)
            return _EINVAL;
        *(qword_t *) arg = mnt_ns_or_init(fd->nsfs.ns)->inode;
        return 0;
    }
    switch (cmd) {
        case NS_GET_NSTYPE_:
            return (int) nstype;

        case NS_GET_OWNER_UID_:
            // A user namespace is owned by the uid that created it, and the
            // initial one is root's: as the caller's user namespace names
            // that uid. Asking any other kind is EINVAL -- the question only
            // means something about a user namespace.
            if (nstype != CLONE_NEWUSER_)
                return _EINVAL;
            *(uid_t_ *) arg = current_uid_shown(fd->nsfs.ns != NULL ?
                    ((struct user_namespace *) fd->nsfs.ns)->owner : 0);
            return 0;

        case NS_GET_PARENT_: {
            // Only user and pid namespaces nest; for the rest the question is
            // malformed. The parent is handed over only when it is the
            // caller's own namespace or one inside it: the parent of the
            // caller's own, and of the initial one, is EPERM.
            if (nstype != CLONE_NEWUSER_ && nstype != CLONE_NEWPID_)
                return _EINVAL;
            if (fd->nsfs.ns == NULL)
                return _EPERM;
            unsigned parent_index = proc_ns_index_of(nstype);
            if (parent_index == PROC_NS_TYPES_LEN)
                return _EINVAL;
            unsigned long inode = proc_ns_types[parent_index].inode;
            void *parent;
            if (nstype == CLONE_NEWUSER_) {
                struct user_namespace *up = ((struct user_namespace *) fd->nsfs.ns)->parent;
                if (!user_ns_in(up, current_user_ns()))
                    return _EPERM;
                if (up != NULL)
                    inode = up->inode;
                parent = user_ns_retain(up);
            } else {
                struct pid_namespace *up = ((struct pid_namespace *) fd->nsfs.ns)->parent;
                if (!pid_ns_in(up, current_pid_ns()))
                    return _EPERM;
                if (up != NULL)
                    inode = up->inode;
                parent = pid_ns_retain(up);
            }
            struct fd *parent_fd = proc_ns_fd_for_index(parent_index, inode, parent);
            if (IS_ERR(parent_fd))
                return PTR_ERR(parent_fd);
            return f_install(parent_fd, O_CLOEXEC_);
        }

        case NS_GET_USERNS_: {
            // The user namespace that owns this one: the one it was made in,
            // and for a user namespace its parent. Handed over only when it
            // is the caller's own user namespace or one inside it; asking
            // the initial user namespace who owns IT walks off the top.
            struct user_namespace *owner = NULL;
            void *ns = fd->nsfs.ns;
            if (nstype == CLONE_NEWUSER_) {
                if (ns == NULL)
                    return _EPERM;
                owner = ((struct user_namespace *) ns)->parent;
            } else if (ns != NULL) {
                if (nstype == CLONE_NEWNS_)
                    owner = ((struct mnt_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWUTS_)
                    owner = ((struct uts_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWIPC_)
                    owner = ((struct ipc_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWPID_)
                    owner = ((struct pid_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWNET_)
                    owner = ((struct net_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWCGROUP_)
                    owner = ((struct cgroup_namespace *) ns)->user_ns;
                else if (nstype == CLONE_NEWTIME_)
                    owner = ((struct time_namespace *) ns)->user_ns;
            }
            if (!user_ns_in(owner, current_user_ns()))
                return _EPERM;
            unsigned user_index = proc_ns_index_of(CLONE_NEWUSER_);
            if (user_index == PROC_NS_TYPES_LEN)
                return _EINVAL;
            struct fd *userns = proc_ns_fd_for_index(user_index,
                    owner != NULL ? owner->inode : proc_ns_types[user_index].inode, user_ns_retain(owner));
            if (IS_ERR(userns))
                return PTR_ERR(userns);
            // A namespace fd handed out by an ioctl is close-on-exec on
            // Linux, and lsns leaks one per namespace per process without it.
            return f_install(userns, O_CLOEXEC_);
        }
    }
    return _ENOTTY;
}

static int proc_ns_close(struct fd *fd) {
    proc_ns_release(fd->nsfs.type_index, fd->nsfs.ns);
    fd->nsfs.ns = NULL;
    return 0;
}

static const struct fd_ops proc_ns_fdops = {
    .read = proc_ns_read,
    .poll = poll_default_mask,  // Linux's DEFAULT_POLLMASK (fs/poll.h)
    .epoll_refuses = true,      // and no poll operation: epoll_ctl is EPERM
    .close = proc_ns_close,
    .ioctl_size = proc_ns_ioctl_size,
    .ioctl = proc_ns_ioctl,
    .anon_inode_class = "nsfs",
};

// One namespace fd, for the kind at `index`, whose namespace is numbered
// `inode`. The fd carries nothing else: the number is what tells two
// namespaces of a kind apart (stat's st_ino), and the kind is all the nsfs
// ioctls ask about. `ns` is the reference to a real (UTS or IPC) namespace
// that setns() installs; the fd takes it over, and it is released even when
// the fd cannot be made.
static struct fd *proc_ns_fd_for_index(unsigned index, unsigned long inode, void *ns) {
    struct fd *fd = adhoc_fd_create(&proc_ns_fdops);
    if (fd == NULL) {
        proc_ns_release(index, ns);
        return ERR_PTR(_ENOMEM);
    }
    fd->stat.mode = S_IFREG | 0444;
    fd->flags = O_RDONLY_ | (task_is_64bit(current) ? O_LARGEFILE_ : 0);
    fd->stat.inode = inode;
    fd->nsfs.type_index = index;
    fd->nsfs.ns = ns;
    return fd;
}

// ---- nsfs ----

struct nsfs_file {
    unsigned index;
    unsigned long inode;
    void *ns;           // a reference
};

static void *proc_ns_retain(unsigned index, void *ns) {
    if (ns == NULL)
        return NULL;
    switch (proc_ns_types[index].nstype) {
        case CLONE_NEWUTS_: return uts_ns_retain(ns);
        case CLONE_NEWIPC_: return ipc_ns_retain(ns);
        case CLONE_NEWNS_: return mnt_ns_retain(ns);
        case CLONE_NEWUSER_: return user_ns_retain(ns);
        case CLONE_NEWPID_: return pid_ns_retain(ns);
        case CLONE_NEWNET_: return net_ns_retain(ns);
        case CLONE_NEWCGROUP_: return cgroup_ns_retain(ns);
        case CLONE_NEWTIME_: return time_ns_retain(ns);
    }
    return NULL;
}

static int nsfs_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    const struct nsfs_file *file = mount->data;
    if (path[0] != '\0')
        return _ENOTDIR;
    stat->mode = S_IFREG | 0444;
    stat->inode = file->inode;
    stat->nlink = 1;
    stat->dev = FAKE_DEV_MINOR_NSFS;
    return 0;
}

static int nsfs_fstat(struct fd *fd, struct statbuf *stat) {
    return nsfs_stat(fd->mount, "", stat);
}

// The same descriptor /proc/<pid>/ns/<kind> opens to, but one that has a path.
static struct fd *nsfs_open(struct mount *mount, const char *path, int flags, int UNUSED(mode)) {
    const struct nsfs_file *file = mount->data;
    if (path[0] != '\0')
        return ERR_PTR(_ENOTDIR);
    if (flags & (O_WRONLY_ | O_RDWR_))
        return ERR_PTR(_EPERM);
    struct fd *fd = fd_create(&proc_ns_fdops);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    fd->stat.mode = S_IFREG | 0444;
    fd->stat.inode = file->inode;
    fd->nsfs.type_index = file->index;
    fd->nsfs.ns = proc_ns_retain(file->index, file->ns);
    return fd;
}

static int nsfs_getpath(struct fd *UNUSED(fd), char *buf) {
    buf[0] = '\0';
    return 0;
}

static int nsfs_umount(struct mount *mount) {
    struct nsfs_file *file = mount->data;
    if (file != NULL) {
        proc_ns_release(file->index, file->ns);
        free(file);
    }
    mount->data = NULL;
    return 0;
}

const struct fs_ops nsfs = {
    .name = "nsfs", .magic = 0x6e736673,
    .umount = nsfs_umount,
    .open = nsfs_open,
    .getpath = nsfs_getpath,
    .stat = nsfs_stat,
    .fstat = nsfs_fstat,
};

// Mounted, with `file` behind it. mounts_lock is held.
static int nsfs_mount_file_locked(struct nsfs_file *file, const char *point, int flags) {
    char name[64];
    snprintf(name, sizeof(name), "%s:[%lu]", proc_ns_kind_name(file->index), file->inode);
    int err = do_mount(&nsfs, name, point, "", flags);
    if (err < 0)
        return err;
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->fs == &nsfs && mount->data == NULL && mount->bind_origin == NULL &&
                strcmp(mount->point, point) == 0) {
            mount->data = file;
            mount->display_source = strdup("nsfs");
            break;
        }
    }
    return err;
}

struct fd *proc_net_ns_fd(struct net_namespace *ns) {
    const unsigned index = proc_ns_index_of(CLONE_NEWNET_);
    return proc_ns_fd_for_index(index, ns != NULL ? ns->inode : proc_ns_types[index].inode, net_ns_retain(ns));
}

struct fd *proc_ns_ckpt_fd(unsigned nstype, uint64_t inode, void *ns) {
    return proc_ns_fd_for_index(proc_ns_index_of(nstype), (unsigned long) inode, ns);
}

bool nsfs_mount_info(const void *mount_data, unsigned *nstype, void **ns) {
    const struct nsfs_file *file = mount_data;
    if (file == NULL)
        return false;
    *nstype = proc_ns_types[file->index].nstype;
    *ns = file->ns;
    return true;
}

uint64_t nsfs_mount_inode(const void *mount_data) {
    const struct nsfs_file *file = mount_data;
    return file->inode;
}

int nsfs_ckpt_mount(unsigned nstype, uint64_t inode, void *ns, const char *point, int flags) {
    struct nsfs_file *file = malloc(sizeof(*file));
    if (file == NULL)
        return _ENOMEM;
    const unsigned index = proc_ns_index_of(nstype);
    *file = (struct nsfs_file) {.index = index, .inode = (unsigned long) inode, .ns = proc_ns_retain(index, ns)};
    lock(&mounts_lock, 0);
    int err = nsfs_mount_file_locked(file, point, flags);
    unlock(&mounts_lock);
    if (err < 0) {
        proc_ns_release(index, file->ns);
        free(file);
    }
    return err;
}

int nsfs_mount(struct fd *ns_fd, const char *point, int flags) {
    char name[64];
    if (!proc_ns_fd_link(ns_fd, name, sizeof(name)))
        return _EINVAL;
    unsigned index = ns_fd->nsfs.type_index;
    // One mount namespace is not kept in another it is older than, or they could
    // keep each other for good (Linux's mnt_ns_loop).
    if (proc_ns_types[index].nstype == CLONE_NEWNS_ &&
            mnt_ns_or_init(current->mnt_ns)->inode >= ns_fd->stat.inode)
        return _EINVAL;
    struct nsfs_file *file = malloc(sizeof(*file));
    if (file == NULL)
        return _ENOMEM;
    *file = (struct nsfs_file) {index, ns_fd->stat.inode, proc_ns_retain(index, ns_fd->nsfs.ns)};
    lock(&mounts_lock, 0);
    int err = nsfs_mount_file_locked(file, point, flags);
    unlock(&mounts_lock);
    if (err < 0) {
        proc_ns_release(index, file->ns);
        free(file);
    }
    return err;
}

bool proc_ns_fd_link(struct fd *fd, char *buf, size_t size) {
    if (fd->ops != &proc_ns_fdops || fd->nsfs.type_index >= PROC_NS_TYPES_LEN)
        return false;
    snprintf(buf, size, "%s:[%lu]", proc_ns_kind_name(fd->nsfs.type_index), (unsigned long) fd->stat.inode);
    return true;
}

bool proc_ns_fd_is_initial(struct fd *fd) {
    unsigned nstype;
    void *ns;
    if (!proc_ns_fd_info(fd, &nstype, &ns))
        return false;
    if (nstype == CLONE_NEWUTS_)
        return ns == NULL || ns == &init_uts_ns;
    if (nstype == CLONE_NEWIPC_)
        return ns == NULL || ns == &init_ipc_ns;
    if (nstype == CLONE_NEWNS_)
        return ns == NULL || ns == &init_mnt_ns;
    if (nstype == CLONE_NEWUSER_ || nstype == CLONE_NEWPID_ || nstype == CLONE_NEWNET_ ||
            nstype == CLONE_NEWCGROUP_ || nstype == CLONE_NEWTIME_)
        return ns == NULL;
    return true;
}

struct fd *proc_ns_fd_initial(unsigned nstype) {
    for (unsigned index = 0; index < PROC_NS_TYPES_LEN; index++) {
        if (proc_ns_types[index].nstype != nstype)
            continue;
        void *ns = NULL;
        unsigned long inode = proc_ns_types[index].inode;
        if (nstype == CLONE_NEWUTS_) {
            ns = uts_ns_retain(&init_uts_ns);
            inode = init_uts_ns.inode;
        } else if (nstype == CLONE_NEWIPC_) {
            ns = ipc_ns_retain(&init_ipc_ns);
            inode = init_ipc_ns.inode;
        }
        return proc_ns_fd_for_index(index, inode, ns);
    }
    return ERR_PTR(_EINVAL);
}

bool proc_ns_fd_info(struct fd *fd, unsigned *nstype, void **ns) {
    if (fd->ops != &proc_ns_fdops || fd->nsfs.type_index >= PROC_NS_TYPES_LEN)
        return false;
    *nstype = proc_ns_types[fd->nsfs.type_index].nstype;
    *ns = fd->nsfs.ns;
    return true;
}

// On Linux the /proc/pid/ns/* entries are nsfs magic links: following them
// with open(2) yields a namespace fd, not a lookup of the "mnt:[inode]"
// readlink text as a path. Programs save such an fd to setns() back later --
// nix aborts outright ("saving parent mount namespace") if the open fails.
// Returns NULL if name is not a namespace entry (caller falls through to
// normal path resolution and its ENOENT).
struct fd *proc_ns_open(int pid, const char *name) {
    size_t i;
    for (i = 0; i < PROC_NS_TYPES_LEN; i++)
        if (strcmp(proc_ns_types[i].name, name) == 0)
            break;
    if (i == PROC_NS_TYPES_LEN)
        return NULL;
    struct task *task = pid_get_task_global_ref(pid);
    if (task == NULL)
        return ERR_PTR(_ENOENT);
    // Linux's proc_ns_get_link asks ptrace_may_access(READ_FSCREDS) before
    // it hands out a namespace fd -- the thing setns() takes.
    bool ok = task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_FSCREDS_);
    void *ns = NULL;
    unsigned long inode = ok ? proc_ns_inode_retain(task, (unsigned) i, &ns) : 0;
    task_ref_cnt_mod(task, -1);
    if (!ok)
        return ERR_PTR(_EACCES);
    // Linux's ns_get_path: a task whose namespaces are already gone has none
    // to hand out.
    if (inode == 0)
        return ERR_PTR(_ENOENT);
    return proc_ns_fd_for_index((unsigned) i, inode, ns);
}

static int proc_pid_cwd_readlink(struct proc_entry *entry, char *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL || task->exiting == true) {
        int err = task != NULL && proc_task_ended(task) ? _ENOENT : _ESRCH;
        proc_put_task(task);
        return err;
    }
    struct fs_info *fs = proc_task_fs_retain(task);
    if (fs == NULL) {
        proc_put_task(task);
        return _ESRCH;
    }
    complex_lockt(&fs->lock, 0);
    struct fd *pwd = fs->pwd ? fd_retain(fs->pwd) : NULL;
    unlock(&fs->lock);
    fs_info_release(fs);
    int err = pwd == NULL ? _ESRCH : proc_pid_link_path(entry, pwd, buf);
    if (pwd != NULL)
        fd_close(pwd);
    proc_put_task(task);
    return err;
}

static int proc_pid_root_readlink(struct proc_entry *entry, char *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL || task->exiting == true) {
        int err = task != NULL && proc_task_ended(task) ? _ENOENT : _ESRCH;
        proc_put_task(task);
        return err;
    }
    struct fs_info *fs = proc_task_fs_retain(task);
    if (fs == NULL) {
        proc_put_task(task);
        return _ESRCH;
    }
    complex_lockt(&fs->lock, 0);
    struct fd *root = fs->root ? fd_retain(fs->root) : NULL;
    unlock(&fs->lock);
    fs_info_release(fs);
    int err = root == NULL ? _ESRCH : proc_pid_link_path(entry, root, buf);
    if (root != NULL)
        fd_close(root);
    proc_put_task(task);
    return err;
}

// .ptrace_read marks what only a caller that may inspect the process gets to
// see: its address space (auxv, environ, maps, mem, smaps), its open files
// (fd, fdinfo), where it is (cwd, root, exe) and its I/O counters (io). Linux
// gates exactly these on ptrace_may_access; status, stat and cmdline stay
// public, with stat's addresses blanked for anyone else (proc_pid_stat_show).
// Before this, any user could read root's memory map and list and open the
// files of every process on the system.
#include "fs/proc/pid_extra.inc"

struct proc_children proc_pid_children = PROC_CHILDREN({
    // 0400 like Linux, not the 0444 default.
    {"auxv", S_IFREG | 0400, .show = proc_pid_auxv_show, .ptrace_read = true},
    {"cgroup", .show = proc_pid_cgroup_show},
    {"clear_refs", S_IFREG | 0200, .update = proc_pid_clear_refs_update, .ptrace_read = true},
    {"cmdline", .show = proc_pid_cmdline_show},
    {"comm", S_IFREG | 0644, .show = proc_pid_comm_show, .update = proc_pid_comm_update},
    {"coredump_filter", S_IFREG | 0644, .show = proc_pid_coredump_filter_show,
        .update = proc_pid_coredump_filter_update},
    {"cwd", S_IFLNK, .readlink = proc_pid_cwd_readlink, .ptrace_read = true},
    // 0400 like Linux, not the 0444 default.
    {"environ", S_IFREG | 0400, .show = proc_pid_environ_show, .ptrace_read = true},
    {"exe", S_IFLNK, .readlink = proc_pid_exe_readlink, .ptrace_read = true},
    // 0500 like Linux: listing and searching it is the owner's.
    {"fd", S_IFDIR | 0500, .readdir = proc_pid_fd_readdir, .ptrace_read = true},
    {"fdinfo", S_IFDIR, .readdir = proc_pid_fdinfo_readdir, .ptrace_read = true},
    // 0400 like Linux, not the 0444 default.
    {"gid_map", S_IFREG | 0644, .show = proc_pid_gid_map_show, .update = proc_pid_gid_map_update},
    {"io", S_IFREG | 0400, .show = proc_pid_io_show, .ptrace_read = true},
    {"limits", .show = proc_pid_limits_show},
    {"map_files", S_IFDIR | 0500, .readdir = proc_pid_map_files_readdir, .ptrace_read = true},
    {"maps", .show = proc_pid_maps_show, .ptrace_read = true},
    // 0600 like Linux, not the 0444 default: the mode is the first gate, and
    // the credential check in the handlers is the second.
    {"mem", S_IFREG | 0600, .pread = proc_pid_mem_pread, .pwrite = proc_pid_mem_pwrite,
        .ptrace_read = true},
    {"mountinfo", .show = proc_show_mountinfo},
    {"mounts", .show = proc_show_mounts},
    {"mountstats", S_IFREG | 0400, .show = proc_show_mountstats},
    {"net", S_IFDIR, .children = &proc_net_children, .readdir = proc_net_readdir},
    // 0511 like Linux: anyone may pass through, only the owner may list.
    {"ns", S_IFDIR | 0511, .readdir = proc_pid_ns_readdir},
    // 0644, as Linux has it: writing is how a process lowers its own OOM
    // score, and the update handler below has always worked -- only the
    // advertised mode said read-only, so anything that checked before writing
    // gave up without trying.
    {"oom_adj", S_IFREG | 0644, .show = proc_pid_oom_adj_show, .update = proc_pid_oom_adj_update},
    {"oom_score", .show = proc_pid_oom_score_show},
    {"oom_score_adj", S_IFREG | 0644, .show = proc_pid_oom_score_adj_show, .update = proc_pid_oom_score_adj_update},
    {"pagemap", S_IFREG | 0400, .pread = proc_pid_pagemap_pread, .ioctl = proc_pid_pagemap_ioctl, .ptrace_read = true},
    {"personality", S_IFREG | 0400, .show = proc_pid_personality_show, .ptrace_read = true},
    {"root", S_IFLNK, .readlink = proc_pid_root_readlink, .ptrace_read = true},
    {"sched", .show = proc_pid_sched_show},
    {"schedstat", .show = proc_pid_schedstat_show},
    {"setgroups", S_IFREG | 0644, .show = proc_pid_setgroups_show, .update = proc_pid_setgroups_update},
    {"smaps", .show = proc_pid_smaps_show, .ptrace_read = true},
    {"smaps_rollup", .show = proc_pid_smaps_rollup_show, .ptrace_read = true},
    {"stat", .show = proc_pid_stat_show},
    {"statm", .show = proc_pid_statm_show},
    {"status", .show = proc_pid_status_show},
    {"syscall", S_IFREG | 0400, .show = proc_pid_syscall_show, .ptrace_read = true},
    {"task", S_IFDIR, .readdir = proc_pid_task_readdir},
    {"timens_offsets", S_IFREG | 0644, .show = proc_pid_timens_offsets_show, .update = proc_pid_timens_offsets_update},
    {"timers", .show = proc_pid_timers_show},
    {"timerslack_ns", S_IFREG | 0666, .show = proc_pid_timerslack_show, .update = proc_pid_timerslack_update},
    {"uid_map", S_IFREG | 0644, .show = proc_pid_uid_map_show, .update = proc_pid_uid_map_update},
    {"wchan", .show = proc_pid_wchan_show},
});

struct proc_dir_entry proc_pid = {NULL, S_IFDIR,
    .children = &proc_pid_children, .getname = proc_pid_getname};

// Linux's tid_fd_update_inode: the link's bits say what the descriptor was
// opened for, and are none for one opened with O_PATH.
static mode_t_ proc_pid_fd_getmode(struct proc_entry *entry) {
    mode_t_ mode = 0700;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return mode;
    struct fdtable *files = proc_task_files_retain(task);
    if (files != NULL) {
        // No reference to the file is taken: the caller can hold inodes_lock,
        // under which the last one must not be given back.
        lock(&files->lock, 0);
        struct fd *fd = fdtable_get(files, entry->fd);
        int flags = fd != NULL ? fd_getflags(fd) : O_RDWR_;
        unlock(&files->lock);
        fdtable_release(files);
        if (flags >= 0)
            mode = flags & O_PATH_ ? 0 : (flags & O_ACCMODE_) == O_RDONLY_ ? 0500 :
                (flags & O_ACCMODE_) == O_WRONLY_ ? 0300 : 0700;
    }
    proc_put_task(task);
    return mode;
}

static struct proc_dir_entry proc_pid_fd = {NULL, S_IFLNK, .getmode = proc_pid_fd_getmode,
    .getname = proc_pid_fd_getname, .readlink = proc_pid_fd_readlink};

static struct proc_dir_entry proc_pid_map_file = {NULL, S_IFLNK, .getmode = proc_pid_map_file_getmode,
    .getname = proc_pid_map_file_getname, .readlink = proc_pid_map_file_readlink};

static struct proc_dir_entry proc_pid_fdinfo_entry = {NULL, S_IFREG,
    .getname = proc_pid_fd_getname, .show = proc_pid_fdinfo_show};

static struct proc_dir_entry proc_pid_ns_entry = {NULL, S_IFLNK,
    .getname = proc_pid_ns_getname, .readlink = proc_pid_ns_readlink, .ptrace_read = true};

static struct proc_dir_entry proc_pid_task = {NULL, S_IFDIR,
    .readdir = proc_pid_task_dir_readdir, .getname = proc_pid_task_getname};

bool proc_pid_permits_own(const struct proc_dir_entry *meta, const struct proc_dir_entry *parent) {
    return meta == proc_pid_fd.parent || (parent == &proc_pid_task && meta->update == proc_pid_comm_update);
}

void proc_pid_init(void) {
    struct proc_dir_entry *fd_dir;
    struct proc_dir_entry *fdinfo_dir;
    struct proc_dir_entry *task_dir;
    struct proc_dir_entry *ns_dir;

    proc_set_children_parent(&proc_pid_children, &proc_pid);

    fd_dir = proc_children_find(&proc_pid_children, "fd");
    if (fd_dir != NULL)
        proc_pid_fd.parent = fd_dir;

    proc_pid_map_file.parent = proc_children_find(&proc_pid_children, "map_files");

    fdinfo_dir = proc_children_find(&proc_pid_children, "fdinfo");
    if (fdinfo_dir != NULL)
        proc_pid_fdinfo_entry.parent = fdinfo_dir;

    task_dir = proc_children_find(&proc_pid_children, "task");
    if (task_dir != NULL)
        proc_pid_task.parent = task_dir;

    proc_net_init(proc_children_find(&proc_pid_children, "net"));

    ns_dir = proc_children_find(&proc_pid_children, "ns");
    if (ns_dir != NULL)
        proc_pid_ns_entry.parent = ns_dir;
}
