// Part of kernel/task.c, which #includes it here: creating, destroying, dumping and running tasks.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// How many struct tasks there are, running, zombies or waiting to be freed:
// /proc/ish/task_structs.
static atomic_ulong task_structs;

unsigned long task_structs_get(void) {
    return atomic_load_explicit(&task_structs, memory_order_relaxed);
}

static void task_struct_free(struct task *task) {
    if (task != NULL)
        atomic_fetch_sub_explicit(&task_structs, 1, memory_order_relaxed);
    free(task);
}

static struct task *task_create_pid_(struct task *parent, pid_t_ want_pid) {
    struct task *task = malloc(sizeof(struct task));
    if (task != NULL)
        atomic_fetch_add_explicit(&task_structs, 1, memory_order_relaxed);
    if (task == NULL)
        return NULL;

    *task = (struct task) {};
    if (parent != NULL)
        *task = *parent; // uts_ns and ipc_ns are only aliased here; copy_task retains or copies them
    else {
        task->uts_ns = uts_ns_retain(&init_uts_ns);
        task->ipc_ns = ipc_ns_retain(&init_ipc_ns);
        // init starts as Linux's does: every capability permitted, effective
        // and in the bounding set, and nothing inheritable or ambient
        // (/proc/1/status on 6.12: CapInh 0, CapPrm/CapEff/CapBnd full). The
        // inheritable set used to be full too, which would hand anything a
        // file lists as inheritable (+i) to every process descended from init.
        task->abi = GUEST_ABI_I386;
        task->cap_effective[0] = task->cap_permitted[0] =
            task->cap_bounding[0] = CAP_FULL_LOW_;
        task->cap_effective[1] = task->cap_permitted[1] =
            task->cap_bounding[1] = CAP_FULL_HIGH_;
        task->cap_inheritable[0] = task->cap_inheritable[1] = 0;
    }
    // NOT inherited: which native program is running, and what it said about
    // itself.
    //
    // `*task = *parent` above copies both, and native_running is set only
    // while prog->main() is on the stack -- so a child forked by a native
    // shell came out claiming to BE that shell. kernel/checkpoint.c then asked
    // it for zsh's state, on a task that has none, and read zsh's trap table
    // through a null pointer: EXC_BAD_ACCESS at address 0x84, on the thread of
    // an emulated /bin/sh. The state pointer would have been a double free by
    // the same route.
    task->ckpt_restored = false;
    task->ckpt_syscalls_traced = 0;
    task->native_running = NULL;
    task->ckpt_native_state = NULL;
    task->ckpt_native_fds = NULL;
    task->ckpt_native_nfds = 0;

    // Every task's poke flag is its OWN, from the moment it exists.
    //
    // poked_ptr points into its own cpu_state (&cpu->_poked), and each engine's
    // entry sets it -- but `*task = *parent` above copies the parent's whole
    // cpu_state, POINTER INCLUDED, so until the child first entered the
    // emulator its "stop executing" flag was its parent's. A task whose image
    // is a native program never enters the emulator at all, so its flag stayed
    // NULL and poking it dereferenced NULL: an app that vanished rather than a
    // guest that reported anything.
    task->cpu.poked_ptr = &task->cpu._poked;
    task->cpu._poked = false;
    task->prof_slot = -1; // never inherited; see the field's comment
    task->cpu_time_banked = false; // per-task, not inherited via the parent copy
    task->host_thread_started = false; // ditto; task_start sets it
    task->cpu_clock = NULL; // ditto; see thread_cpu_clock_get
    task->cpu_clock_ended = false;
    task->exit_rusage_counted = false; // ditto; do_exit sets it
    // Not inherited either: the copy above would give a child its parent's
    // age. /proc/<pid>/stat field 22, which was hardcoded 0.
    //
    // The first process is created AT boot, and is 0 by definition. Reading
    // the clock for it was wrong, not merely redundant: kernel/init.c creates
    // it and only THEN sets boot_time, so this read measured from run_at_boot's
    // earlier seed -- on a device, from the app's launch, possibly long before
    // the session picker let the guest boot -- and pid 1 started in the future
    // of the uptime that restarted a moment later.
    task->start_time_ticks = parent == NULL ? 0 : get_uptime().uptime_ticks;
    atomic_fetch_add_explicit(&total_forks, 1, memory_order_relaxed);
    list_init(&task->group_links);
    list_init(&task->children);
    list_init(&task->siblings);
    list_init(&task->ptracees);
    list_init(&task->ptrace_siblings);
    list_init(&task->pidfds);
    task->pending = 0;
    task->waiting = 0;
    list_init(&task->queue);
    task->saved_mask = 0;
    task->has_saved_mask = false;
    task->clear_tid = 0;
    task->robust_list = 0;
    task->pdeath_signal = 0;
    task->did_exec = false;
    task->exit_code = 0;
    task->zombie = false;
    task->exiting = false;
    task->exit_requested = false;
    task->exit_finished = false;
    task->exit_self_refs = 0;
    task->io_block = false;
    task->vfork = NULL;
    // SIGCHLD until told otherwise. clone sets its own (copy_task) and a
    // restore puts back the saved one; what keeps this default is a process
    // construct_task makes for init -- every terminal session, the app's
    // one-shot commands, the fallback console shell. Each stands for a child
    // init forked, and was 0 here: a "clone child", which init's plain wait
    // skips now that wait asks (wait_eligible), and whose exit a SysV init,
    // reaping only on SIGCHLD, was never sent a signal for. Set before the
    // task is linked to its parent below, so that no wait sees it without one.
    task->exit_signal = SIGCHLD_;
    // A peak is the CHILD's own, not something it starts life owing to its
    // parent. Linux gives a new process a fresh ru_maxrss -- its high-water
    // mark tracks its own mm from now on -- and `*task = *parent` above had
    // been handing it the parent's all-time peak instead.
    //
    // Ordinarily that is merely wrong by a bit. It stopped being merely wrong
    // when one bad sample got latched (see task_maxrss_kb): every descendant
    // of that task then reported 2.7 TB, for as long as the shell lived, and a
    // fresh login looked fine -- which is exactly why it presented as a
    // device-only bug that would not reproduce.
    task->maxrss_kb = 0;
    sched_reset_for_child(task);
    task->default_timer_slack = task->timer_slack;

    // The rest of the same ledger, missed when maxrss was fixed. `*task =
    // *parent` above hands a child its parent's LIFETIME resource counters,
    // and nothing here was zeroing them. Linux's copy_process() zeroes
    // p->min_flt, p->maj_flt, p->nvcsw and p->nivcsw and calls
    // task_io_accounting_init() on p->ioac, for every new task -- fork, vfork
    // and clone alike, CLONE_VM and CLONE_THREAD included -- so a fresh task
    // always starts at 0 and a process's counters are its own.
    //
    // MEASURED on build/alpine-arm64-test with the pre-fix binary, running
    // `busybox time -v /bin/true` at the bottom of a chain of d nested
    // fork+exec'd /bin/sh: 29, 47, 61, 75, 89, 103, 117, 131, 145, 159, 173
    // minor faults for d = 0..10 -- 29, 47, then a flat +14 for every further
    // level. /bin/true does identical work at every depth and each nested sh
    // execs into a fresh address space, so every extra fault there is ancestor
    // history the child never took. The I/O counters show the same shape from
    // the same struct copy: `cat /proc/self/io` reported rchar 87 (the size of
    // the script each shell reads) at depth 0 and 783 -- nine times that -- at
    // depth 8, for a cat that read the same 87 bytes in both runs.
    //
    // This is not a display nit, because these are not independent numbers.
    // rusage_fill_task_counters (kernel/resource.c) builds ONE
    // struct rusage_ out of task->minflt, task->nvcsw, task->io and
    // task->maxrss_kb, and `time -v` prints them one under the other; a
    // process's peak RSS was already its own while its fault count was its
    // grandparent's. A half-honest block is worse than a uniformly wrong one:
    // no consumer has ever been tested against that combination, because no
    // Linux can produce it. Threads make it worse than depth alone suggests --
    // a task that clones N threads used to have each one start life holding a
    // full copy of the creator's counts, and /proc/<tgid>/stat and
    // /proc/<tgid>/io sum the group.
    //
    // NOT reset on exec, deliberately, because Linux does not reset there
    // either: execve keeps the task_struct, so min_flt and ioac survive the
    // image swap and the faults taken loading the new image belong to the
    // process that took them. The reset belongs here, at the one funnel every
    // task passes through: task_create_'s only callers are
    // sys_clone_common_ and task_fork_for_exec, both in kernel/fork.c, plus
    // construct_task in kernel/init.c. sys_fork, sys_vfork, sys_clone and
    // sys_clone3 all route through sys_clone_common_, so CLONE_VM and
    // CLONE_THREAD are covered -- and the malloc above is the only allocation
    // of a struct task in the tree, so there is no fourth path to miss.
    task->minflt = 0;
    task->nvcsw = 0;
    // memset rather than a struct assignment because the members are _Atomic;
    // kernel/exit.c clears the same struct the same way when it rolls a dying
    // thread's I/O into the group. Nothing else has a pointer to this task
    // yet, so there is no publication to order against.
    memset(&task->io, 0, sizeof(task->io));

    // Both of these are OWNED heap pointers, and `*task = *parent` above is a
    // shallow copy, so leaving them aliased gives two tasks one allocation and
    // whichever dies first frees it under the other. task_free_final does
    // exactly that (native_exec_discard_pending, native_env_discard), and so
    // does native_env_init on the child's own exec.
    //
    // That is not theoretical. Native bash assigns `environ = export_env`, so
    // the task's environment vector IS bash's exported-variable array; every
    // command bash ran spawned a child task that inherited the pointer and
    // freed the array on its way out. The shell then read freed memory in
    // add_or_supercede_exported_var and the app died on a null entry -- while
    // running bash's own test suite, several commands after the one that
    // caused it.
    //
    // Null rather than duplicate: a task made here is on its way to an execve,
    // and the environment it ends up with is that call's envp. A native
    // program asking before then gets an empty vector from native_env_slot.
    task->native_env = NULL;
    task->native_exec = NULL;
    // Same shallow-copy hazard, same answer. These describe the arguments of a
    // program running in the PARENT, and native_cmdline is an owned allocation
    // that task_free_final frees -- two tasks holding the pointer is a double
    // free, on top of a child reporting its parent's command line to procfs.
    task->native_argv = NULL;
    task->native_argc = 0;
    task->native_cmdline = NULL;
    task->native_cmdline_len = 0;
    // Supplementary groups ARE inherited across fork (unlike the two above),
    // so this one is duplicated rather than dropped -- but duplicated it must
    // be, for the same shallow-copy reason.
    if (task->ngroups != 0 && task->groups != NULL) {
        size_t bytes = (size_t) task->ngroups * sizeof(uid_t_);
        uid_t_ *copy = malloc(bytes);
        if (copy == NULL) {
            task_struct_free(task);
            return NULL;
        }
        memcpy(copy, task->groups, bytes);
        task->groups = copy;
    } else {
        task->groups = NULL;
        task->ngroups = 0;
    }
    // The shim's signal bookkeeping describes the native program running in
    // the PARENT; a fresh task has none until it becomes one.
    task->native_prog_blocked = 0;
    task->native_held = 0;
    task->native_restart = 0;
    task->native_sigtable = NULL;

    lock_init(&task->general_lock, "task_creat_gen\0");

    task->sockrestart = (struct task_sockrestart) {};
    list_init(&task->sockrestart.listen);

    task->waiting_cond = NULL;
    task->waiting_interruptible = false;
    task->waiting_lock = NULL;
    task->waiting_interrupt_flag = NULL;
    task->wait_interrupted = false;
    task->restart_interrupted_syscall = false;
    task->restart_interrupted_syscall_nohand = false;
    // Nothing queued for the process has been handed to a thread that did not
    // exist, as Linux's copy_process clears TIF_SIGPENDING.
    task->group_sigpending = false;
    task->group_handoff = 0;
    task->poll_restart_valid = false;
    task->sleep_restart_valid = false;
    task->timed_restart_valid = TIMED_RESTART_NONE;
    task->cpu_before_utime = task->cpu_before_stime = (struct timeval_) {0};
    task->restart_nohand_pending = false;
    task->restart_sys_pending = false;
    task->futex_restart_futex = NULL;
    task->futex_restart_uaddr = 0;
    task->futex_restart_wake_seq = 0;
    task->futex_restart_timed = false;
    task->poll_bell = -1;
    for (unsigned i = 0; i < POLLS_KEPT; i++)
        atomic_init(&task->polls_kept[i], NULL);
    lock_init(&task->waiting_cond_lock, "task_creat_wait\0");
    cond_init(&task->pause);

    task->ptrace = (typeof(task->ptrace)) {};
    task->ptrace_link_capable = false;
    task->ptrace_trap_notify = false;
    task->native_helper_threads = 0;
    task->native_delivering = 0;
    task->exit_claimed = false;
    task->mnt_ns = NULL; // copy_task gives a clone its parent's
    task->cgroup_ns = NULL;
    task->time_ns = NULL;
    task->time_ns_for_children = NULL;
    task->user_ns = NULL; // likewise
    task->pid_ns = NULL;
    task->pid_ns_for_children = NULL;
    task->net_ns = NULL;
    atomic_store_explicit(&task->split_lock_stamp, 0, memory_order_relaxed);
    task->split_lock_wait = false;
    task->split_lock_stood_aside = 0;
    task->exit_watch = 0;
    task->exit_watch_gen = 0;
    task->exit_arch = NULL;
    memset(task->ptrace_debugreg, 0, sizeof(task->ptrace_debugreg));
    task->ptrace_singlestep = false;
    lock_init(&task->ptrace.lock, "task_creat_ptr\0");
    cond_init(&task->ptrace.cond);

    task->locks_held.count = 0;
    pthread_mutex_init(&task->locks_held.lock, NULL);
    atomic_store_explicit(&task->reference.count, 0, memory_order_relaxed);
    task->reference.ready_to_be_freed = false;

    checkpoint_test_pause("birth");
    complex_lockt(&pids_lock, 0);
    if (want_pid != 0) {
        // A CHOSEN pid, for a restore (kernel/checkpoint.c). Refused rather
        // than quietly given a different one: a process that comes back under
        // another number is not the process that was saved, and everything
        // holding its old pid -- its parent's wait, a shell's $!, a pidfile --
        // is then wrong in a way nothing would report.
        if ((dword_t) want_pid >= task_pid_wrap() || !pid_empty(&pids[want_pid]) ||
                pid_is_kthread(want_pid, NULL)) {
            unlock(&pids_lock);
            task_struct_free(task);
            return NULL;
        }
        last_allocated_pid = want_pid;
    } else {
        do {
            last_allocated_pid++;
            if (last_allocated_pid >= task_pid_wrap()) last_allocated_pid = 1;
            // Reserved for a synthetic kernel thread: handing it to a real task
            // would make two different processes answer to one pid.
        } while (!pid_empty(&pids[last_allocated_pid]) ||
                 pid_is_kthread(last_allocated_pid, NULL));
    }
    struct pid *pid = &pids[last_allocated_pid];
    // (Numbers the slot's last holder had in a pid namespace, if nothing
    // took them back when it emptied.)
    pid_ns_unnumber((dword_t) last_allocated_pid);
    pid->id = last_allocated_pid;
    list_init(&pid->alive);
    list_init(&pid->session);
    list_init(&pid->pgroup);
    task->pid = pid->id;
    checkpoint_task_born(task);

    pid->task = task;
    list_add(&alive_pids_list, &pid->alive);
    if (parent != NULL) {
        task->parent = parent;
        // At the end: a children list is oldest first, as Linux's
        // copy_process keeps it (list_add_tail), and wait walks it from the
        // front, so of several zombies wait(-1) reaps the oldest. At the head
        // it reaped the youngest (tests/manual/wait_child_order.c). A
        // checkpoint restore builds each parent's children in list order
        // through here too (ckpt_order_tasks).
        list_add_tail(&parent->children, &task->siblings);
    }
    unlock(&pids_lock);
    // The parent's seccomp filters are the child's too; the struct copy above
    // shares the pointer, and task_free_final drops this reference.
    seccomp_filter_retain(task->seccomp_filter);
    landlock_retain(task->landlock);
    keys_task_new(task, parent);
    // The machine now exists, so its load average starts being sampled.
    if (parent == NULL)
        guest_loadavg_start();
    return task;
}

struct task *task_create_(struct task *parent) {
    return task_create_pid_(parent, 0);
}

struct task *task_create_with_pid(struct task *parent, pid_t_ want) {
    return task_create_pid_(parent, want);
}

// We consolidate the check for whether the task is in a critical section,
// holds locks, or has pending signals into a single function.
bool should_wait(struct task *t) {
    // sighand is released (and nulled) before a task reaches this path during
    // teardown; a nulled sighand has nothing left to check.
    sigset_t_ group_pending = t->sighand != NULL ? t->sighand->pending : 0;
    return task_ref_cnt_get(t, 0) > 1 || locks_held_count(t) || !!((t->pending | group_pending) & ~t->blocked);
}

void task_unlink_locked(struct task *task) {
    task->exiting = true;
    list_remove(&task->siblings);
    list_remove_safe(&task->ptrace_siblings);
    cgroup_task_gone_locked(task);
    struct pid *pid = pid_get_global(task->pid);
    // pid_get returns NULL for a pid it considers empty, and pid_empty is
    // satisfied by `task == NULL` alone once session and pgroup are gone -- so
    // a second unlink of the same task arrives here with nothing to unlink.
    if (pid == NULL)
        return;
    pid->task = NULL;
    // Re-init rather than leave it NULL. list_remove sets next and prev to
    // NULL (util/list.h), list_init leaves a node pointing at itself, and
    // list_for_each_entry stops only on `&item->member != (list)` -- it has no
    // NULL check, and SEVEN sites walk alive_pids_list with it. A node left
    // NULL is therefore a live hazard for every one of those walks: the walk
    // follows `next` into 0 and the container_of subtraction faults at
    // 0xfffffffffffffff8, which is the shape of the device checkpoint crash in
    // docs/TODO.md. Self-pointing is the state list_init already gives a fresh
    // pid (task_create_pid_), and nothing reads this node's emptiness --
    // pid_empty tests task/session/pgroup and never `alive`.
    list_remove(&pid->alive);
    list_init(&pid->alive);
    // The number names nothing more, unless a process group or session
    // still goes by it: its numbers in a pid namespace are free again.
    pid_ns_unnumber_if_empty((dword_t) task->pid);
}

void tgroup_put(struct tgroup *group) {
    if (atomic_fetch_sub_explicit(&group->refcount, 1, memory_order_acq_rel) == 1)
        free(group);
}

static void task_free_final(struct task *task) {
    if (unlikely(guestprof_on))
        guestprof_slot_release(task);
    // A native program recorded by execve but never reached -- the task died
    // between the exec and its first execution (task_start failing, say).
    native_exec_discard_pending(task);
    thread_cpu_clock_end(task); // already done, but for one that never ran
    native_env_discard(task);
    native_cmdline_discard(task);
    native_sigtable_discard(task);
    // The group goes with its leader. Whether this IS the leader is asked
    // without reading a thread's group pointer first: a thread's struct can
    // outlive its process's group -- one left on the deferred queue below
    // while its process is reaped, or the last thread of a process whose exit
    // freed the leader before this thread had finished freeing itself -- and
    // task_is_leader would read the freed group. A leader's pid is its tgid;
    // a thread's never is, nor that of a leader execve retired (pid 0).
    if (task != NULL && task->group != NULL && task->pid == task->tgid &&
            task->group->leader == task) {
        // Before the group struct goes: an AIO context is keyed by a guest
        // address, and this address space is on its way out.
        aio_discard_tgroup(task->group);
        cond_destroy(&task->group->child_exit);
        cgroup_release(task->group->cgroup);
        tgroup_put(task->group);
        task->group = NULL;
    }
    free(task->groups);
    task->groups = NULL;
    // Kept to here and not let go in do_exit: a zombie is still in its pid
    // namespace, where the parent that will reap it has to be able to see it.
    pid_ns_release(task->pid_ns);
    task->pid_ns = NULL;
    seccomp_filter_release(task->seccomp_filter);
    task->seccomp_filter = NULL;
    landlock_release(task->landlock);
    task->landlock = NULL;
    keys_task_gone(task);
    sockrestart_task_gone(task);
    // A native program that ended with threads of its own still running --
    // it aborted, or exited from one of them -- has left host threads whose
    // `current` is this struct, and all that stands between them and the rest
    // of the kernel is native_have_task() reading it (files is NULL from
    // do_exit on). They are not stopped and cannot be; so the struct they
    // read is not handed back to malloc. A few kilobytes per program that
    // ends that way, against a use-after-free in every one of its threads.
    // (A thread that returned was counted out in nlibc_thread_trampoline; a
    // program whose threads were all joined frees as before.)
    if (task != NULL && __atomic_load_n(&task->native_helper_threads, __ATOMIC_ACQUIRE) > 0)
        return;
    task_struct_free(task);
}

void task_destroy_unlinked(struct task *task, int caller) {
    task->exiting = true;

    // We use a single loop to wait for the task to be ready to destroy.
    // This loop replaces all the similar while-loops in the original code.
    // Reap paths should not stall a waiting parent just to synchronously free
    // the task object. If references are still draining, defer cleanup.
    int count = caller == 2 ? 0 : -4000; // Counter to limit the number of times we check.
    while (count < 0 && should_wait(task)) {
        nanosleep(&lock_pause, NULL); // Sleep for a defined amount of time.
        count++;
    }

    // A zombie can be reaped the moment do_exit marks it, while its own thread
    // is still finishing do_exit on the struct -- freeing the queued signals,
    // sending its parent's SIGCHLD, publishing exit_finished. A reap used to
    // free it regardless. Now that a tracer reaps zombie threads and a
    // process's exit can release a leader from another thread, that window is
    // wider, so such a zombie waits on the deferred queue for exit_finished.
    bool still_exiting = task->zombie &&
        !atomic_load_explicit(&task->exit_finished, memory_order_acquire);
    if (task_ref_cnt_get(task, 1) || still_exiting) { // Check to see if another thread is accessing this process.  If yes, note that and defer freeing it
        struct task_pending_deletion *pd = malloc(sizeof(struct task_pending_deletion));
        if (pd) {
            task->reference.ready_to_be_freed = true;
            pd->task = task;
            pd->added_time = time(NULL);
            list_init(&pd->list);
            pthread_mutex_lock(&tasks_pending_deletion_lock);
            list_add(&tasks_pending_deletion_queue, &pd->list);
            pthread_mutex_unlock(&tasks_pending_deletion_lock);
        }
        // Lets cleanup any expired pending deletions here for now
        cleanup_pending_deletions();
        return;
    } else {
        task_free_final(task);
    }
}

void task_destroy(struct task *task, int caller) {
    task_unlink_locked(task);
    unlock(&pids_lock);
    task_destroy_unlinked(task, caller);
    complex_lockt(&pids_lock, 0);
}

// Cleanup function to delete tasks after the grace period
void cleanup_pending_deletions(void) {
    pthread_mutex_lock(&tasks_pending_deletion_lock);
    struct task_pending_deletion *pd, *tmp;
    list_for_each_entry_safe(&tasks_pending_deletion_queue, pd, tmp, list) {
        if (difftime(time(NULL), pd->added_time) >= GRACE_PERIOD &&
                atomic_load_explicit(&pd->task->reference.count, memory_order_acquire) == 0 &&
                (!pd->task->zombie ||
                 atomic_load_explicit(&pd->task->exit_finished, memory_order_acquire))) { // Delete reaped tasks old and no longer referenced
            task_free_final(pd->task);
            list_remove(&pd->list);
            free(pd);
        }
    }
    pthread_mutex_unlock(&tasks_pending_deletion_lock);
}

// ISH_TASK_DUMP_EVERY=<seconds>: every so often, print every task -- who it
// is, what it is waiting in, and where its HOST thread actually is.
//
// For the hang that only happens on the device and leaves no shell to look
// with. The case that asked for it: after a restore, every new login's shell
// failed to start -- ssh authenticated and then hung, new terminals never
// printed a prompt -- and every way in went through the thing that was stuck.
// This needs no guest cooperation at all: the environment reaches the app
// through `devicectl device process launch --environment-variables`, and the
// output through --console. Frames come from task_host_backtrace, the
// freezer's own instrument; see [[stuck-task-host-backtrace]] in the notes.
static double task_dump_every;
// The thread run_at_boot ran on: the app's main thread, and the CLI's. Where
// the boot itself is, when the hang is before there is any task to dump -- a
// launch that sat for minutes before init existed is what made this worth it.
static pthread_t task_dump_boot_thread;

static void task_dump_frames(uintptr_t *frames, unsigned n) {
    for (unsigned i = 0; i < n; i++) {
        Dl_info info;
        if (dladdr((void *) frames[i], &info) && info.dli_sname != NULL)
            fprintf(stderr, "taskdump:     %2u %s\n", i, info.dli_sname);
        else
            fprintf(stderr, "taskdump:     %2u %#lx\n", i, (unsigned long) frames[i]);
    }
}

// ISH_TASK_DUMP_ALL_THREADS=1: every host thread in the process too, named.
// For a stall on a thread that is neither a task's nor the boot thread -- a
// launch sat for minutes while the main thread idled in its run loop, so the
// work was somewhere else. Each thread is suspended through its Mach port
// BEFORE its pthread is looked at: a thread that exited between the listing
// and the walk would otherwise leave a dangling pthread_t, and a suspended
// thread cannot exit.
static bool task_dump_all_threads;

static void task_dump_every_host_thread(void) {
#if defined(__APPLE__) && (defined(__arm64__) || defined(__aarch64__))
    thread_act_array_t threads;
    mach_msg_type_number_t count;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS)
        return;
    mach_port_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (threads[i] != self && thread_suspend(threads[i]) == KERN_SUCCESS) {
            pthread_t pt = pthread_from_mach_thread_np(threads[i]);
            char name[64] = {0};
            uintptr_t frames[16];
            unsigned n = 0;
            if (pt != NULL) {
                pthread_getname_np(pt, name, sizeof(name));
                uintptr_t top = (uintptr_t) pthread_get_stackaddr_np(pt);
                uintptr_t bottom = top - pthread_get_stacksize_np(pt);
                arm_thread_state64_t st;
                mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
                if (thread_get_state(threads[i], ARM_THREAD_STATE64,
                                     (thread_state_t) &st, &sc) == KERN_SUCCESS) {
                    frames[n++] = (uintptr_t) arm_thread_state64_get_pc(st) & 0x0000ffffffffffffULL;
                    frames[n++] = (uintptr_t) arm_thread_state64_get_lr(st) & 0x0000ffffffffffffULL;
                    uintptr_t fp = (uintptr_t) arm_thread_state64_get_fp(st);
                    while (n < 16 && fp >= bottom && fp + 16 <= top && (fp & 7) == 0) {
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
            }
            thread_resume(threads[i]);
            fprintf(stderr, "taskdump: host thread %u \"%s\":\n", i, name);
            task_dump_frames(frames, n);
        }
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    vm_deallocate(mach_task_self(), (vm_address_t) threads,
                  count * sizeof(thread_act_t));
#endif
}

static void task_dump_one(struct task *t) {
    const struct native_program *native = t->native_running;
    fprintf(stderr, "taskdump: pid %d tgid %d ppid %d uid %u euid %u %s%s%s%s%s\n",
            t->pid, t->tgid, t->parent != NULL ? t->parent->pid : 0,
            (unsigned) t->uid, (unsigned) t->euid, t->comm,
            t->zombie ? " ZOMBIE" : "", t->exiting ? " EXITING" : "",
            t->io_block ? " io_block" : "",
            native != NULL ? " native" : "");
    if (t->zombie || !atomic_load_explicit(&t->host_thread_started,
                                           memory_order_acquire))
        return;
    if (pthread_equal(t->thread, pthread_self()))
        return;
    uintptr_t frames[24];
    task_dump_frames(frames, task_host_backtrace(t, frames, 24));
}

static void *task_dump_thread(void *unused) {
    (void) unused;
    for (;;) {
        usleep((useconds_t) (task_dump_every * 1000000));
        struct task_snapshot snap = {0};
        if (task_snapshot_collect(&snap, false) < 0)
            continue;
        fprintf(stderr, "taskdump: ---- %u tasks ----\n", snap.count);
        uintptr_t boot_frames[40];
        fprintf(stderr, "taskdump: boot thread (main):\n");
        task_dump_frames(boot_frames,
                         host_thread_backtrace(task_dump_boot_thread, boot_frames, 40));
        if (task_dump_all_threads)
            task_dump_every_host_thread();
        for (unsigned i = 0; i < snap.count; i++)
            task_dump_one(snap.tasks[i]);
        fprintf(stderr, "taskdump: ---- end ----\n");
        task_snapshot_release(&snap);
    }
    return NULL;
}

static void task_dump_start_if_asked(void) {
    const char *e = getenv("ISH_TASK_DUMP_EVERY");
    if (e == NULL || e[0] == '\0')
        return;
    task_dump_every = atof(e);
    task_dump_boot_thread = pthread_self();
    const char *all = getenv("ISH_TASK_DUMP_ALL_THREADS");
    task_dump_all_threads = all != NULL && all[0] != '\0' && all[0] != '0';
    if (task_dump_every < 1)
        task_dump_every = 1;
    pthread_t th;
    if (pthread_create(&th, NULL, task_dump_thread, NULL) == 0)
        pthread_detach(th);
}

void run_at_boot(void) {  // Stuff we run only once, at boot time.
    //atomic_thread_fence(__ATOMIC_SEQ_CST);
    struct uname uts;
    do_uname(&uts);
    unsigned short ncpu = get_cpu_count();
    lock_init(&pids_lock, "pids");
    lock_init(&atomic_l_lock, "run_at_boot");
    task_dump_start_if_asked();
    // No guest arch named here: this runs once at boot, and one session
    // can run i386, x86_64, and arm64 guests (per-task ABI).
    //
    // The executable's timestamp, NOT __DATE__/__TIME__.
    //
    // This line is what everyone reads to answer "is the thing I am testing
    // the thing I just built?", and __DATE__/__TIME__ cannot answer it: they
    // are THIS FILE's compile time, and an incremental build that changes only
    // app/ code relinks without recompiling task.c. Measured on two bundles
    // here: one linked at 18:36 reported 18:21, another linked at 18:04
    // reported 12:06. I read one of those lags as "you tested a stale build"
    // and was wrong about it. buildTimestamp() is the same source of truth
    // hostinfo.m already uses, and it has an implementation in both the app
    // (kernel/hostinfo.m) and the CLI (platform/standalone.c).
    char built[64];
    time_t built_at = buildTimestamp();
    if (built_at != 0) {
        struct tm built_tm;
        localtime_r(&built_at, &built_tm);
        strftime(built, sizeof(built), "%b %d %Y %H:%M:%S", &built_tm);
    } else {
        // Nothing to stat -- better a compile time than no answer at all.
        snprintf(built, sizeof(built), "%s %s", __DATE__, __TIME__);
    }
    printk("AOK-Workstation %s built %s booted on %d emulated CPU(s)\n",
            uts.release, built, ncpu);
    // Get boot time
    extern time_t boot_time;
         
    boot_time = time(NULL);
    //printk("Seconds since January 1, 1970 = %ld\n", boot_time);
}

extern _Atomic long quiesce_poke_calls;
extern _Atomic long quiesce_poke_noop;
extern _Atomic long quiesce_pokes_sent;
extern _Atomic long quiesce_pokes_skipped;
extern _Atomic long quiesce_reader_naps;

// ISH_TEST_POKE_BLOCKED_TASKS=<comm prefix>: poke a task whose comm starts with
// this even while it is io_block, as though the barrier had read the flag a
// moment before the task set it. That race is real -- an inotify read, which is
// io_block, came back EINTR with no signal sent once in some hundreds of tries
// -- and too rare to test, so without this the other half of the defence
// (wait_for_blocked in util/sync.c reporting a bare poke as a spurious wakeup)
// could only ever be reasoned about. tests/manual/blocked_wait_state.c is the
// reader. Deliberately narrow, like ISH_TEST_LOSE_WAKE_POKES in kernel/signal.c:
// a comm prefix, never every task.
static bool poke_blocked_task_for_test(const struct task *task) {
    static const char *prefix = NULL;
    static int looked_up = 0;
    if (!looked_up) {
        prefix = getenv("ISH_TEST_POKE_BLOCKED_TASKS");
        looked_up = 1;
    }
    if (prefix == NULL || *prefix == '\0' || task == NULL)
        return false;
    return strncmp(task->comm, prefix, strlen(prefix)) == 0;
}

void task_poke_shared_mem(struct task *task, struct mem *mem) {
    task_poke_shared_mem_counting(task, mem, 0);
}

unsigned task_poke_shared_mem_counting(struct task *task, struct mem *mem, uint64_t splitters_since) {
    unsigned others = 0;
    // A NULL `task` is a caller with no `current` -- kswapd, and anything else
    // that takes the address-space barrier from a host thread rather than a
    // guest one. It is NOT a reason to do nothing, and returning here made the
    // barrier silently useless for exactly those callers: nobody is poked, the
    // trylockw spin in mem_write_lock_with_pokes burns its 1024 attempts
    // against siblings that never get told to yield, and it falls through to a
    // blocking write_lock that waits for guest threads which hold the read lock
    // for as long as they execute guest code.
    //
    // `task` is only ever used below to skip the caller's own thread, and
    // `other == task` already reduces to `other == NULL` -- which the line
    // above it excludes -- so a NULL caller correctly means "poke every thread
    // of this mem, there is no self to skip".
    if (mem == NULL)
        return 0;

    atomic_fetch_add_explicit(&quiesce_poke_calls, 1, memory_order_relaxed);
    if (trylock(&pids_lock) != 0) {
        atomic_fetch_add_explicit(&quiesce_poke_noop, 1, memory_order_relaxed);
        return 0;
    }
    struct pid *pid_entry;
    list_for_each_entry(&alive_pids_list, pid_entry, alive) {
        struct task *other = pid_entry->task;
        if (other == NULL || other == task)
            continue;
        if (other->mem != mem)
            continue;
        if (other->zombie || other->exiting)
            continue;
        // Only readers executing guest code hold the mem read lock and must be
        // evicted. A sibling parked in a blocking syscall (io_block) holds no
        // read lock, so poking it is pure waste -- the SIGUSR1 just bounces it
        // out of poll/futex for nothing (the real git/daemon storm: most
        // siblings sit in poll). Skip it. The race where it leaves io_block and
        // enters JIT right after this check is covered by mem_write_lock_with_
        // pokes re-poking every 64 attempts: by then io_block is clear and the
        // trylockw it now blocks forces another poke round that catches it.
        if (other->io_block && !poke_blocked_task_for_test(other)) {
            atomic_fetch_add_explicit(&quiesce_pokes_skipped, 1, memory_order_relaxed);
            continue;
        }
        // Same reasoning for a sibling parked in task_wait_for_mem_quiesce
        // (quiesce_parked, task.h): it holds no read lock, and under a
        // barrier storm (one mprotect per pthread_create in the thread
        // benchmark) re-signalling every parked sibling each poke round is
        // exactly the SIGUSR1 flood that melted the host scheduler. Same
        // stale-read recovery contract as io_block above.
        if (atomic_load_explicit(&other->quiesce_parked, memory_order_relaxed)) {
            atomic_fetch_add_explicit(&quiesce_pokes_skipped, 1, memory_order_relaxed);
            continue;
        }
        // (In or near guest code, then: one the caller is taking the address
        // space from. Not counted when it is at the same thing itself.)
        if (atomic_load_explicit(&other->split_lock_stamp, memory_order_relaxed) < splitters_since)
            others++;
        // Already poked and hasn't consumed it: the sticky flag is still up,
        // so the sibling either hasn't reached a block boundary yet (the
        // flag, not the signal, is what evicts a JIT runner) or has already
        // exited guest code and is blocked on one of OUR locks. Re-signalling
        // it does nothing for the barrier — and a SIGUSR1 storm against a
        // thread parked in __psynch_rw_wrlock/rdlock is exactly the
        // repeated-EINTR pattern that wedged Darwin's psynch rwlock in the
        // mprotect-storm stress (writers asleep forever on a FREE lock).
        // cpu_take_poke clears the flag only when the task re-enters its run
        // loop, so this can't suppress a needed eviction.
        if (other->cpu.poked_ptr != NULL &&
                __atomic_load_n(other->cpu.poked_ptr, __ATOMIC_SEQ_CST)) {
            atomic_fetch_add_explicit(&quiesce_pokes_skipped, 1, memory_order_relaxed);
            continue;
        }
        pthread_kill(other->thread, SIGUSR1);
        atomic_fetch_add_explicit(&quiesce_pokes_sent, 1, memory_order_relaxed);
        if (other->cpu.poked_ptr == NULL)
            continue;
        cpu_poke(&other->cpu);
    }
    unlock(&pids_lock);
    return others;
}

static void task_wait_for_mem_quiesce(struct task *task) {
    struct mem *mem = task != NULL ? task->mem : NULL;
    if (mem == NULL ||
            atomic_load_explicit(&mem->quiesce_requested, memory_order_acquire) == 0)
        return;
    // No mem read lock is held in here, so poking us can't help the barrier
    // writer — flag ourselves skippable (quiesce_parked, task.h). Cleared
    // before returning: the caller takes the read lock right after.
    atomic_store_explicit(&task->quiesce_parked, true, memory_order_relaxed);
    int spins = 0;
    while (atomic_load_explicit(&mem->quiesce_requested, memory_order_acquire) > 0)
        mem_quiesce_wait(mem, &spins);
    atomic_store_explicit(&task->quiesce_parked, false, memory_order_relaxed);
}

void task_run_current(void) {
    // Every host thread that runs guest work reaches here exactly once, so this
    // is the one place that catches them all -- task_thread and timer_thread do
    // it for themselves, but the thread that runs init does not go through
    // either (the CLI's main thread, and whichever thread the app boots on).
    // Idempotent, and it must happen before a wake poke can be the first thing
    // on this thread to touch the storage the handlers read. See
    // signal_thread_locals_init() in util/sync.c.
    signal_thread_locals_init();

    // A task whose image is a natively-implemented program never enters the
    // emulator at all: it is dispatched here instead, and does not return. The
    // execve entry points handle the ordinary case of an already-running task
    // exec'ing one; this covers a task whose FIRST image is native, which is
    // reached without any execve syscall returning -- the CLI's top-level
    // command and kernel/init.c's boot-command launcher both land here.
    native_exec_run_pending();

    struct task* save = current; // Because I kinda suspect that current gets messed up sometimes
    struct cpu_state *cpu = &save->cpu;
    struct tlb tlb = {};
    tlb_refresh(&tlb, &save->mem->mmu);
    task_pthread_canary_note_tlb(&tlb, sizeof(tlb));
    
    while (true) {
        // The one place in the guest where a task is at a clean boundary: no
        // address-space lock held, not inside a syscall, and struct cpu_state
        // naming the NEXT instruction rather than the one being executed. A
        // checkpoint asked for from a syscall is taken here, one pass later,
        // which is what makes a restore continue instead of re-running the
        // request. See kernel/checkpoint.c.
        cgroup_cpu_hold();
        checkpoint_park_if_frozen();
        checkpoint_run_pending();
        task_wait_for_mem_quiesce(save);
        read_lock(&save->mem->lock);

        // ISH_PTHREAD_CANARY only, and a no-op otherwise: bracket the two
        // halves of the loop so a self-inflicted store into this thread's host
        // struct _pthread is attributed to one of them.
        task_pthread_canary_check_self_at(
                "at the top of task_run_current's loop, where the cleanup list must be empty",
                true);
        if (unlikely(guestprof_on))
            guestprof_state(GUESTPROF_GUEST);
        int interrupt = cpu_run_to_interrupt(cpu, &tlb);
        if (unlikely(guestprof_on))
            guestprof_state(GUESTPROF_KERNEL);
        task_pthread_canary_check_self("after guest execution");

        read_unlock(&save->mem->lock);
        jit_cleanup_jetsam_after_interrupt(cpu);
        // A thread that has just done a split LOCK operation at a sibling's
        // expense stands aside for a moment (emu/tlb.c, x86_lock_split_begin,
        // which poked it out to here): now, where it holds nothing.
        if (save->split_lock_wait) {
            save->split_lock_wait = false;
            static const struct timespec quantum = {0, 100000};
            nanosleep(&quantum, NULL);
            struct timespec stood;
            clock_gettime(CLOCK_MONOTONIC, &stood);
            save->split_lock_stood_aside = (uint64_t) stood.tv_sec * 1000000000ull + (uint64_t) stood.tv_nsec;
        }

        handle_interrupt(interrupt);
        task_pthread_canary_check_self("after handle_interrupt");
    }
}

static void task_pthread_canary_register(void);
void task_pthread_canary_check_self(const char *where);
void task_pthread_canary_check_self_at(const char *where, bool must_be_empty);
void task_pthread_canary_note_tlb(const void *tlb, unsigned long size);
void task_pthread_canary_note_unwind(void);

static void *task_thread(void *task) {
    current = task;
    // Its creator says this too, once pthread_create comes back to it, and the
    // new thread can have run guest code by then: a CPU timer armed first thing
    // was timed from its creator's CPU time, and came that much late.
    current->thread = pthread_self();
    current->host_thread_started = true;

    // The wake signals are blocked on entry (task_start created us that way).
    // Instantiate the thread-local storage sigusr1_handler relies on -- on this
    // normal call stack, where malloc is safe -- before unblocking them. The assignment
    // above instantiates `current`; this covers should_unwind / unwind_buf /
    // should_mark_wait_interrupted as well.
    signal_thread_locals_init();

    sigset_t wake_sigs;
    sigemptyset(&wake_sigs);
    sigaddset(&wake_sigs, SIGUSR1);
    sigaddset(&wake_sigs, SIGUSR2); // the backup poke, see util/sync.c
    pthread_sigmask(SIG_UNBLOCK, &wake_sigs, NULL);

    update_thread_name();
    task_pthread_canary_register();

    // A child its parent's tracer attached to at clone time owes that tracer
    // its first stop (sys_clone_common_): a PTRACE_EVENT_STOP if the tracer
    // seized, taken first and whatever the mask, and otherwise a queued
    // SIGSTOP. Linux takes it on the child's way out of ret_from_fork, before
    // the child runs an instruction of its own; the loop in task_run_current
    // looks for signals only after the first interrupt, by which time a child
    // that exits at once has already exited.
    if (current->ptrace.traced) {
        ptrace_trap_stop_if_pending();
        lock(&current->sighand->lock, 0);
        bool pending = ((current->pending | task_group_pending(current)) &
                ~current->blocked) != 0;
        unlock(&current->sighand->lock);
        if (pending)
            receive_signals();
        // Whether or not a signal stopped it: a process already job-control
        // stopped reports that as its first stop, and the trap looked for above
        // is left to it (ptrace_trap_stop_if_pending).
        group_stop_wait();
        ptrace_trap_stop_if_pending();
    }

    task_run_current();
    die("task_thread returned"); // above function call should never return
    return NULL;
}

// A guest task's host stack has to be big enough for a NATIVE program, which
// runs as an ordinary C function on this thread rather than inside the
// emulator. Emulated code keeps its own recursion on the guest's stack and
// barely touches this one, so the 512 KB Darwin gives a non-main thread was
// never noticed -- until zsh and bash started running natively.
//
// Measured with native zsh: shell-function recursion costs ~3.5 KB of this
// stack per level, so 512 KB ran out at about 150 nested calls. zsh's own
// guard, FUNCNEST, defaults to 500 and is what makes `r() { r }; r` print
// "maximum nested function level reached" on a real zsh; here the C stack was
// exhausted first, and a native program is a function call on a thread of the
// APP, so the resulting SIGBUS took the whole app down (host exit 138) rather
// than one shell. `builtin() { builtin print x }; builtin` did the same thing
// in one line.
//
// So the stack is sized to fit the guard rather than the guard shrunk to fit
// the stack: 4 MB was measured to hold between 1250 and 1300 levels, i.e. two
// and a half times FUNCNEST's default, which leaves zsh's own guard to stop
// first and say so in zsh's own words. Shrinking FUNCNEST instead would have
// been a divergence from what the same script does off-device, and it would
// have fixed only zsh -- bash and every future native program share this
// thread.
//
// Re-measured once both shells had the guard, since the depth that matters is
// what is USABLE, not what the stack holds raw: native zsh refuses at 1186
// levels and native bash at 1455 (binary search, this rootfs, 4 MB). zsh's own
// FUNCNEST default of 500 therefore still fires first, which is the intent --
// an ordinary script that recurses too far gets zsh's message from zsh's guard,
// exactly as it does off-device.
//
// bash is the one that actually depends on this number, and it was not part of
// the original reasoning: bash's FUNCNEST is UNSET by default, so there is no
// first limit to fire and the stack guard is the only thing between a runaway
// recursive function and the end of the stack. Halving this to 2 MB would put
// zsh at roughly 550 usable levels -- close enough to FUNCNEST's 500 that the
// two guards would start racing -- and 1 MB would put it below, so ours would
// fire on scripts that are legal everywhere else. 4 MB is the smallest size
// with real margin, not a round number.
//
// The cost is address space rather than memory: the pages are committed on
// demand, so a thread that never recurses still touches only a few KB of it.
// Measured with 60 concurrent guest tasks live: RSS stayed in the low
// megabytes, i.e. the 8x reservation is not an 8x footprint.
// That is what makes this affordable to give to every guest task rather than
// only to the ones running native programs -- which is just as well, because
// at creation time we do not yet know which those are.
#define TASK_THREAD_STACK_SIZE (4 * 1024 * 1024)
