// Part of kernel/exec.c, which #includes it here: de_thread and elf_exec.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// Linux's de_thread: an execve leaves exactly one thread standing, and the
// thread that called it becomes the group leader.
//
// AOK used to do neither. Every other thread kept running -- three tasks where
// Linux has one, each still executing the OLD program, since exec here swaps
// only the calling task's mm and the siblings hold the previous address space
// alive by reference. And a non-leader exec left the process with
// getpid() != gettid() forever, a state Linux only ever shows for a thread
// that is not the leader, and the standard way a program asks "am I the main
// thread". The new image is single-threaded, so the answer has to be yes.
//
// Two AOK specifics shape this:
//
//   - SIGKILL cannot express "just this thread": receive_signal routes
//     SIGNAL_KILL to do_exit_group, which would kill the exec'ing thread too.
//     So the signal still does the waking and reaching -- that machinery is
//     subtle and worth reusing -- and task->exit_requested changes only what
//     it does on arrival.
//
//   - A thread here is a child of its CREATOR, not of the leader's parent as
//     in Linux (kernel/fork.c re-links only for CLONE_PARENT). So when the old
//     leader exits, find_new_parent hands its children to the first live
//     thread in the group -- which is us -- and the exec'ing thread ends up
//     its own parent. The real parent then has no such child at all and its
//     wait() returns ECHILD. Hence the family-tree fixup below, which has no
//     counterpart in Linux's de_thread.
static void exec_de_thread(void) {
    struct tgroup *group = current->group;
    struct task *task;

    // Captured before anything is torn down: the old leader's identity is what
    // this thread is about to inherit, and its parent must be read while the
    // process tree is still intact.
    struct task *leader = group->leader;
    bool taking_over = leader != NULL && leader != current;
    struct task *inherit_parent = NULL;
    complex_lockt(&pids_lock, 0);
    // Every exec, threaded or not, leaves the process a child that announces
    // its exit with SIGCHLD: Linux's de_thread ends at no_thread_group with
    // "we have changed execution domain" and exit_signal = SIGCHLD. A child
    // cloned with SIGUSR1, or with no exit signal, that then runs a program is
    // an ordinary child to its parent's plain wait. AOK kept the clone's, and
    // for a thread's exec copied the old leader's. Set here, before the leader
    // swap below makes this thread the process, so no wait sees the swap with
    // a thread's exit signal.
    current->exit_signal = SIGCHLD_;
    if (taking_over) {
        inherit_parent = leader->parent;
        if (inherit_parent != NULL)
            task_ref_cnt_mod(inherit_parent, 1);
    }
    unlock(&pids_lock);

    struct zap_target {
        struct task *task;
        struct sighand *sighand;
    };
    struct zap_target stack_targets[32];
    struct zap_target *targets = stack_targets;
    size_t target_cap = sizeof(stack_targets) / sizeof(stack_targets[0]);
    size_t target_count = 0;
    bool zapped_any = false;

    while (true) {
        complex_lockt(&pids_lock, 0);
        lock(&group->lock, 0);

        size_t needed = 0;
        list_for_each_entry(&group->threads, task, group_links) {
            if (task != current)
                needed++;
        }
        if (needed == 0) {
            unlock(&group->lock);
            unlock(&pids_lock);
            break;
        }
        if (needed > target_cap) {
            unlock(&group->lock);
            unlock(&pids_lock);
            if (targets != stack_targets)
                free(targets);
            targets = malloc(sizeof(*targets) * needed);
            if (targets == NULL)
                die("out of memory collecting exec zap targets");
            target_cap = needed;
            continue;
        }

        target_count = 0;
        list_for_each_entry(&group->threads, task, group_links) {
            if (task == current)
                continue;
            task_ref_cnt_mod(task, 1);
            __atomic_store_n(&task->exit_requested, true, __ATOMIC_RELEASE);
            targets[target_count].task = task;
            targets[target_count].sighand = task->sighand;
            if (targets[target_count].sighand != NULL)
                sighand_retain(targets[target_count].sighand);
            target_count++;
        }
        // A group-stopped sibling is parked in the job-control wait with
        // nothing left to wake it; clear the stop so they can all run to their
        // exits.
        group->stopped = false;
        unlock(&group->lock);
        unlock(&pids_lock);
        zapped_any = true;
        break;
    }

    if (zapped_any) {
        notify(&group->stopped_cond);
        for (size_t i = 0; i < target_count; i++) {
            if (targets[i].sighand != NULL) {
                deliver_signal_with_sighand(targets[i].task, targets[i].sighand,
                        SIGKILL_, SIGINFO_NIL);
                sighand_release(targets[i].sighand);
            }
            task_ref_cnt_mod(targets[i].task, -1);
        }
    }
    if (targets != stack_targets)
        free(targets);

    // Wait for them to leave the group. do_exit unlinks a thread from
    // group->threads partway through, so this is the honest "am I alone yet"
    // test; the ceiling keeps a sibling wedged somewhere a signal cannot reach
    // from hanging the exec forever.
    struct timespec zap_pause = { .tv_sec = 0, .tv_nsec = 200000 };  // 200us
    bool alone = false;
    for (int i = 0; i < 50000 && !alone; i++) {                      // ~10s
        complex_lockt(&pids_lock, 0);
        lock(&group->lock, 0);
        size_t others = 0;
        list_for_each_entry(&group->threads, task, group_links) {
            if (task != current)
                others++;
        }
        unlock(&group->lock);
        unlock(&pids_lock);
        if (others == 0)
            alone = true;
        else
            nanosleep(&zap_pause, NULL);
    }
    if (!alone)
        printk("WARNING: execve gave up waiting for sibling threads to exit "
               "(pid=%d comm=%s); continuing anyway\n", current->pid, current->comm);

    if (!taking_over || !alone) {
        if (inherit_parent != NULL)
            task_ref_cnt_mod(inherit_parent, -1);
        return;
    }

    // do_exit drops out of group->threads partway through and keeps working on
    // its own struct afterwards; releasing it before it is finished would be a
    // use-after-free. Wait for the marker it sets last.
    for (int i = 0; i < 50000; i++) {
        if (atomic_load_explicit(&leader->exit_finished, memory_order_acquire))
            break;
        nanosleep(&zap_pause, NULL);
    }
    if (!atomic_load_explicit(&leader->exit_finished, memory_order_acquire)) {
        printk("WARNING: execve could not retire the old thread-group leader "
               "(pid=%d comm=%s); keeping pid %d\n", current->pid, current->comm, current->pid);
        if (inherit_parent != NULL)
            task_ref_cnt_mod(inherit_parent, -1);
        return;
    }

    complex_lockt(&pids_lock, 0);
    // Give up the tid we were allocated as a thread...
    struct pid *own = pid_get_global(current->pid);
    if (own != NULL && own->task == current) {
        own->task = NULL;
        // Self-pointing, not NULL -- see the matching comment in
        // task_unlink_locked. list_for_each_entry has no NULL check and seven
        // sites walk alive_pids_list with it.
        list_remove(&own->alive);
        list_init(&own->alive);
        // (And its numbers in a pid namespace, as task_unlink_locked gives
        // them back: the process is known by the leader's from here.)
        pid_ns_unnumber_if_empty((dword_t) current->pid);
    }
    // ...and take the leader's, which is this process's pid. Session and
    // process-group membership hang off struct pid, so they travel with it.
    struct pid *lead_pid = pid_get_global(leader->pid);
    if (lead_pid != NULL)
        lead_pid->task = current;
    current->pid = leader->pid;
    // Before the release below, so task_free_final does not mistake the old
    // leader for the current one and free the tgroup out from under us.
    group->leader = current;

    // Take the leader's place in the process tree. Without this the exec'ing
    // thread stays parented to itself (see the comment above) and its real
    // parent's wait() reports ECHILD.
    struct task *new_parent = inherit_parent;
    if (new_parent == NULL || new_parent == current || new_parent->exiting)
        new_parent = pid_get_task_global(1);
    if (new_parent != NULL && new_parent != current) {
        list_remove(&current->siblings);
        // Into the old leader's place among its siblings, as Linux's de_thread
        // puts it there (list_replace_init): the process is as old as it was,
        // so a wait that reaps its parent's zombies oldest first still finds
        // it where it was. The leader is on that list until just below. When
        // it is not -- the parent captured above has exited, and init takes
        // this one -- at the end, as any child handed on is.
        if (leader->parent == new_parent && !list_empty(&leader->siblings))
            list_add_before(&leader->siblings, &current->siblings);
        else
            list_add_tail(&new_parent->children, &current->siblings);
        current->parent = new_parent;
    }
    tgroup_parent_note(current);

    // The old leader is nobody's child now, and owns no pid.
    list_remove(&leader->siblings);
    list_remove_safe(&leader->ptrace_siblings);
    cgroup_task_gone_locked(leader);
    leader->pid = 0;
    unlock(&pids_lock);

    if (inherit_parent != NULL)
        task_ref_cnt_mod(inherit_parent, -1);

    // Defers by itself if anything still holds a reference.
    task_destroy_unlinked(leader, 2);
}

// The credentials the exec in progress on this thread will commit (struct
// exec_setid, below). Planned for the file the caller named, and planned
// again for each interpreter a #! line or binfmt_misc hands the exec to,
// because the one Linux applies is the file it finally loads
// (bprm_creds_from_file on bprm->file). exec_plan_error is that plan's refusal,
// which the loader that takes the file raises before anything is committed.
struct exec_setid;
static _Thread_local struct exec_setid *exec_plan_current;
static void exec_gain_hide(const struct exec_setid *plan);
static _Thread_local int exec_plan_error;
// This thread's exec holds its filesystem context still (exec_shares_fs).
static _Thread_local bool exec_holds_fs;
static void exec_setid_plan_file(struct exec_setid *plan, struct fd *fd,
        const struct statbuf *stat);

// The heap's start and its reserved headroom, once the segments are mapped.
static void exec_place_heap(struct task *save, struct elf_info header, struct exec_aslr aslr,
        pages_t brk_headroom_pages) {
    // The heap's start, randomized (randomize_va_space 2). The pages between
    // the image and it are left unmapped, as on Linux.
    if (aslr.brk_shift != 0 && save->mm->start_brk != 0) {
        guest_addr_t shifted = save->mm->start_brk + ((guest_addr_t) aslr.brk_shift << PAGE_BITS);
        if (elf_value_fits_addr(header.abi, shifted) &&
                pt_is_hole(save->mem, PAGE(save->mm->start_brk), aslr.brk_shift))
            save->mm->start_brk = save->mm->brk = shifted;
    }

    if (brk_headroom_pages > 0 && save->mm->start_brk != 0) {
        // find_hole_for_elf() above only computed an address gap; nothing
        // stops a later mmap() (ld.so, thread stacks, a GC's own segment
        // allocation, ...) from landing in it and colliding with a
        // subsequent brk() once the heap grows that far — sys_brk_guest
        // requires pt_is_hole() over the new range and silently refuses to
        // grow otherwise. Record the headroom as a plain [start, end) range
        // on mem (brk_reserve_start/end) so pt_is_hole()/pt_find_hole() treat
        // it as occupied, and sys_brk_guest claims prefixes of it for real as
        // the heap grows into it. Deliberately NOT materialized as real
        // page-table entries: those would have to be walked and
        // copy-on-write'd by every future fork() of this process, which for
        // a 1 GiB headroom made every fork() of a dynamic-PIE arm64/riscv64
        // binary ruinously slow (~65x measured). Best-effort: if the range
        // isn't actually free (shouldn't happen, find_hole_for_elf sized the
        // hole to include it) just skip the reservation rather than failing
        // exec.
        page_t reserve_start = PAGE(BYTES_ROUND_UP(save->mm->start_brk));
        page_t mmap_ceiling = save->mem->mmap_ceiling;
        pages_t reserve_pages = brk_headroom_pages;
        if (reserve_start >= mmap_ceiling)
            reserve_pages = 0;
        else if (reserve_start + reserve_pages > mmap_ceiling)
            reserve_pages = mmap_ceiling - reserve_start;
        if (reserve_pages > 0 && pt_is_hole(save->mem, reserve_start, reserve_pages)) {
            save->mem->brk_reserve_start = reserve_start;
            save->mem->brk_reserve_end = reserve_start + reserve_pages;
        }
    }
}

// The new stack's bounds and the memlock limit, from the rlimits.
static void exec_set_stack_limits(struct task *save, page_t stack_page) {
    // Record where the stack starts and how far down it may grow. Linux bounds
    // stack expansion at RLIMIT_STACK measured from the stack's top; without
    // this the only thing stopping a runaway recursion is whatever it collides
    // with, which on a 64-bit guest is hundreds of megabytes away. See
    // mem_growsdown_allowed. RLIM_INFINITY is passed through as 0, meaning
    // "no rlimit bound" -- the guard gap still applies.
    rlim_t_ stack_limit = rlimit(RLIMIT_STACK_);
    mem_set_stack_bounds(save->mem, stack_page + 1,
                         stack_limit == RLIM_INFINITY_ ? 0 : (uint64_t) stack_limit);
    // prlimit64 from another process pushes a new limit into this space
    // (rlimit_set), and it may have landed between the read and the store
    // above, which would leave the older value. The new space is already
    // installed as current->mm, so any change made after this re-read is
    // pushed into it by its setter. Reading once more closes the gap.
    rlim_t_ stack_limit_now = rlimit(RLIMIT_STACK_);
    if (stack_limit_now != stack_limit)
        mem_set_stack_bounds(save->mem, 0,
                             stack_limit_now == RLIM_INFINITY_ ? 0 : (uint64_t) stack_limit_now);
    // RLIMIT_MEMLOCK too, which a locked stack may not grow past (struct mem's
    // memlock_limit_pages), read after the space is installed for the same
    // reason as the re-read above.
    rlim_t_ memlock_limit = rlimit(RLIMIT_MEMLOCK_);
    mem_set_memlock_limit(save->mem, (uint64_t) memlock_limit, memlock_limit == RLIM_INFINITY_);
}

// AT_HWCAP: on aarch64, advertise exactly the ISA features the JIT
// implements, so libc/OpenSSL take their accelerated paths.
//   FP(0) ASIMD(1) AES(3) PMULL(4) SHA1(5) SHA2(6) CRC32(7)
//   ATOMICS(8) FPHP(9) ASIMDHP(10) CPUID(11) ASIMDRDM(12) JSCVT(13)
//   FCMA(14) LRCPC(15) SHA3(17) ASIMDDP(20) SHA512(21) ILRCPC(26) FLAGM(27),
// matching the ID registers gen.c serves. These hold on EVERY host device:
// CRC32 and SHA512 run as soft fallbacks where the host CPU lacks
// the instruction (pre-A10 / pre-A13 — see gen.c's
// arm64_probe_host_caps), the SHA3 ops are baseline NEON, the LSE
// atomics run through C helpers, LDAPR, LDAPUR and STLUR are a
// plain access and a barrier, and what is after v8.1 is made of v8.0
// instructions (jit/guest-arm64/simd_ext.S and, for FPHP and ASIMDHP, the
// half-precision arithmetic, simd_half.S). amd64 keeps 0 (that path
// predates any x86 HWCAP need). Kept in sync with the ID_AA64ISAR0
// and ISAR1 values.
static qword_t exec_hwcap(void) {
    qword_t hwcap = 0;
    if (current->abi == GUEST_ABI_ARM64)
        // CPUID: `mrs` of MIDR, MPIDR, REVIDR and the ID registers works
        // from EL0 (gen.c answers them). /proc/cpuinfo has said "cpuid"
        // all along; the bit that libraries actually test was missing,
        // and MIDR itself was SIGILL.
        hwcap = (1u << 0) | (1u << 1) | (1u << 3) | (1u << 4) |
                (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) |
                (1u << 9) | (1u << 10) | (1u << 11) | (1u << 12) | (1u << 13) | (1u << 14) |
                (1u << 15) | (1u << 17) | (1u << 20) | (1u << 21) |
                (1u << 26) | (1u << 27);
    // riscv64 COMPAT_HWCAP_ISA_*: one bit per ISA letter (bit = c-'a'):
    // rv64imafdcv. Linux has no bits here for the multi-letter extensions
    // (Zba/Zbb/Zbs/Zicond, Zvbb ...); those are in riscv_hwprobe and
    // /proc/cpuinfo. V goes when the process has it off (PR_RISCV_V_*).
    if (current->abi == GUEST_ABI_RISCV64) {
        hwcap = (1u << ('i' - 'a')) | (1u << ('m' - 'a')) |
                (1u << ('a' - 'a')) | (1u << ('f' - 'a')) |
                (1u << ('d' - 'a')) | (1u << ('c' - 'a'));
        if (riscv64_v_enabled(current))
            hwcap |= 1u << ('v' - 'a');
    }
    // ppc64: PPC_FEATURE_32|64|ALTIVEC|FPU|MMU|ARCH_2_05|ARCH_2_06|VSX|
    // TRUE_LE, and in AT_HWCAP2 ARCH_2_07|DSCR|ISEL|TAR|VEC_CRYPTO: a POWER8
    // without DFP, HTM, EBB or scv, which the gadgets do not have.
    if (current->abi == GUEST_ABI_PPC64)
        hwcap = 0x80000000u | 0x40000000u | 0x10000000u | 0x08000000u |
                0x04000000u | 0x00001000u | 0x00000100u | 0x00000080u |
                0x00000002u;
    return hwcap;
}

// AT_HWCAP2: MOPS(43) on aarch64, the CPY/CPYF/SET memcpy and memset
// instructions (jit/arm64_mops.c); glibc then picks __memcpy_mops
// and friends. Matches ID_AA64ISAR2.MOPS in gen.c. ISH_MOPS=0 hides it.
// Always: FLAGM2(7), FRINT(8) and I8MM(13).
static qword_t exec_hwcap2(void) {
    qword_t hwcap2 = 0;
    if (current->abi == GUEST_ABI_ARM64)
        hwcap2 = (1u << 7) | (1u << 8) | (1u << 13) | (arm64_mops_advertised() ? 1ull << 43 : 0);
    // HWCAP2_FSGSBASE: the kernel lets a program set its FS and GS bases itself.
    if (current->abi == GUEST_ABI_AMD64 && (cpuid_leaf7_ebx_features() & 1))
        hwcap2 = 1u << 1;
    if (current->abi == GUEST_ABI_PPC64)
        hwcap2 = 0x80000000u | 0x20000000u | 0x08000000u | 0x04000000u | 0x02000000u;
    return hwcap2;
}

// One pointer of the tables below: 4 or 8 bytes, as `word` says.
static bool exec_put_word(guest_addr_t p, size_t word, qword_t value) {
    if (word == 8)
        return user_put(p, value) == 0;
    dword_t value32 = (dword_t) value;
    return user_put(p, value32) == 0;
}

// The 128 KiB below what is on a new image's stack, which Linux's
// setup_arg_pages makes part of the stack from the start, as far as
// RLIMIT_STACK allows. Nothing is used until it is touched, but what is there
// counts as stack: musl's pthread_getattr_np finds the size of the first
// thread's by asking which pages are mapped, and WAMR (iwasm) protects the lowest
// three of those as a guard, which with a stack of four pages was the one in use.
static void exec_extend_stack(struct task *save, page_t stack_page, guest_addr_t sp) {
    struct mem *mem = save->mem;
    write_lock(&mem->lock);
    page_t bottom = PAGE(sp);
    while (bottom > 1 && mem_pt(mem, bottom - 1) != NULL)
        bottom--;
    pages_t pages = (128 * 1024) >> PAGE_BITS;
    page_t limit = atomic_load(&mem->stack_limit_pages);
    const page_t used = stack_page + 1 - bottom;
    if (limit != 0 && used + pages > limit)
        pages = limit > used ? (pages_t) (limit - used) : 0;
    struct pt_entry *top = mem_pt(mem, stack_page);
    // Without it the stack grows as it is touched, so a failure is no matter.
    if (pages > 0 && bottom > pages && top != NULL && pt_is_hole(mem, bottom - pages, pages))
        (void) pt_map_nothing(mem, bottom - pages, pages, top->flags & (P_RWX | P_GROWSDOWN));
    write_unlock(&mem->lock);
}

// What starts a new image's stack, written upward from `p` as Linux's
// create_elf_tables leaves it: argc, the argv pointers and a null, the envp
// pointers and a null, then the auxiliary vector (`aux_size` bytes at
// `aux`). The pointer lists walk the strings args_copy put on the stack,
// from `argv_addr` and `envp_addr`. Pointers are `word` bytes. Records where
// the auxiliary vector is, for /proc/<pid>/auxv. False on a fault.
static bool exec_put_tables(struct task *save, guest_addr_t p, size_t word,
        struct exec_args argv, guest_addr_t argv_addr,
        struct exec_args envp, guest_addr_t envp_addr,
        const void *aux, size_t aux_size) {
    if (!exec_put_word(p, word, argv.count))
        return false;
    p += word;

    size_t argc = argv.count;
    while (argc-- > 0) {
        if (!exec_put_word(p, word, argv_addr))
            return false;
        ssize_t arg_len = user_strlen(argv_addr);
        if (arg_len < 0)
            return false;
        argv_addr += arg_len + 1;
        p += word;
    }
    if (!exec_put_word(p, word, 0))
        return false;
    p += word;

    size_t envc = envp.count;
    while (envc-- > 0) {
        if (!exec_put_word(p, word, envp_addr))
            return false;
        ssize_t env_len = user_strlen(envp_addr);
        if (env_len < 0)
            return false;
        envp_addr += env_len + 1;
        p += word;
    }
    if (!exec_put_word(p, word, 0))
        return false;
    p += word;

    save->mm->auxv_start = p;
    if (user_write(p, aux, aux_size))
        return false;
    p += aux_size;
    save->mm->auxv_end = p;
    return true;
}

// Every register of every guest engine as Linux's start_thread leaves it,
// starting at `entry` with the stack at `sp`.
static void exec_start_thread(struct task *save, guest_addr_t entry, guest_addr_t sp) {
    save->cpu.amd64_syscall = (struct amd64_syscall_state) {};
    // Every XSAVE component in its initial configuration, as Linux's
    // start_thread leaves the FPU: x87 registers empty, nothing flagged,
    // MXCSR 1F80H, every vector and opmask register zero -- none of the old
    // image's -- and the MMX registers with them (they are the x87's).
    xsave_init_state(&save->cpu);

    memset(save->cpu.amd64_regs, 0, sizeof(save->cpu.amd64_regs));
    // Linux's start_thread loads 0 into ES, DS, FS and GS.
    memset(save->cpu.amd64_sreg, 0, sizeof(save->cpu.amd64_sreg));
    // Or, for a 32-bit image, 0x2b into ES, DS and SS and 0 into FS and GS,
    // and flush_thread empties the TLS entries. This clears tls_ptr too,
    // which is amd64's FS base as well as i386's GS base.
    i386_sreg_exec_reset(&save->cpu);
    // start_thread clears the amd64 GS base with FS's (loading __USER_DS
    // first on a CPU whose null selector would keep a base).
    save->cpu.amd64_gs_base = 0;
    save->cpu.amd64_rip = entry;
    save->cpu.amd64_regs[amd64_rsp] = sp;
    memset(save->cpu.amd64_store_trace, 0, sizeof(save->cpu.amd64_store_trace));
    save->cpu.amd64_store_trace_next = 0;

    save->cpu.esp = (addr_t) sp;
    save->cpu.eip = (addr_t) entry;
    save->cpu.eax = 0;
    save->cpu.ebx = 0;
    save->cpu.ecx = 0;
    save->cpu.edx = 0;
    save->cpu.esi = 0;
    save->cpu.edi = 0;
    save->cpu.ebp = 0;
    collapse_flags(&save->cpu);
    save->cpu.eflags = 0;

    // Unconditional like the i386/amd64 blocks above — struct cpu_state's
    // arm64 fields are always-present siblings (aarch64_guest_plan.md
    // patch 2), so there's no harm initializing them for a non-arm64 task;
    // only the abi-matched engine ever reads them.
    memset(save->cpu.arm64_regs, 0, sizeof(save->cpu.arm64_regs));
    save->cpu.arm64_pc = entry;
    save->cpu.arm64_sp = sp;
    save->cpu.arm64_nzcv = 0;
    save->cpu.arm64_excl_addr = UINT64_MAX;
    save->cpu.arm64_excl_val = 0;
    save->cpu.arm64_fpsr = 0;
    save->cpu.arm64_fpcr = 0;
    memset(save->cpu.arm64_v, 0, sizeof(save->cpu.arm64_v));

    // riscv64, same unconditional-sibling rationale as the arm64 block.
    // regs[0] is the hardwired-zero x0 and must stay 0; sp is x2.
    memset(save->cpu.riscv64_regs, 0, sizeof(save->cpu.riscv64_regs));
    save->cpu.riscv64_zero_sink = 0;
    save->cpu.riscv64_pc = entry;
    save->cpu.riscv64_regs[riscv64_sp] = sp;
    save->cpu.riscv64_res_addr = UINT64_MAX;
    save->cpu.riscv64_res_val = 0;
    memset(save->cpu.riscv64_f, 0, sizeof(save->cpu.riscv64_f));
    save->cpu.riscv64_fcsr = 0;
    // V: zeroed registers, and vtype with vill set (no vsetvl yet), as
    // after a reset.
    memset(save->cpu.riscv64_v, 0, sizeof(save->cpu.riscv64_v));
    save->cpu.riscv64_vl = 0;
    save->cpu.riscv64_vtype = 1ull << 63;
    save->cpu.riscv64_vstart = 0;
    save->cpu.riscv64_vxrm = 0;
    save->cpu.riscv64_vxsat = 0;

    // ppc64, the same. Linux's start_thread for an ELFv2 image: r1 the stack,
    // r12 the entry (its global entry point computes the TOC from r12), the
    // rest 0, FPSCR and VSCR 0 but VSCR[NJ], which a fresh POWER8 thread has.
    memset(save->cpu.ppc64_gpr, 0, sizeof(save->cpu.ppc64_gpr));
    save->cpu.ppc64_gpr[1] = sp;
    save->cpu.ppc64_gpr[12] = entry;
    save->cpu.ppc64_zero = 0;
    save->cpu.ppc64_pc = entry;
    save->cpu.ppc64_lr = 0;
    save->cpu.ppc64_ctr = 0;
    memset(save->cpu.ppc64_cr, 0, sizeof(save->cpu.ppc64_cr));
    save->cpu.ppc64_so = save->cpu.ppc64_ov = save->cpu.ppc64_ca = 0;
    save->cpu.ppc64_ov32 = save->cpu.ppc64_ca32 = 0;
    save->cpu.ppc64_xer_rest = 0;
    save->cpu.ppc64_fpscr = 0;
    save->cpu.ppc64_vscr = 0x10000;
    save->cpu.ppc64_vrsave = 0;
    save->cpu.ppc64_res_addr = UINT64_MAX;
    save->cpu.ppc64_res_size = 0;
    save->cpu.ppc64_tar = save->cpu.ppc64_dscr = 0;
    save->cpu.ppc64_ppr = PPC64_PPR_MEDIUM;
    save->cpu.ppc64_res_val = save->cpu.ppc64_res_val_hi = 0;
    memset(save->cpu.ppc64_vsr, 0, sizeof(save->cpu.ppc64_vsr));
}

static intptr_t elf_exec(struct fd *fd, const char *file, struct exec_args argv, struct exec_args envp) {
    intptr_t err = 0;
    struct task *save = current;
    bool mem_locked = false;
    struct mm *new_mm = NULL;

    // read the headers
    struct elf_info header;
    if ((err = read_header(fd, &header)) < 0)
        return err;
    // The patch-1 ENOEXEC guard here (rejecting GUEST_ABI_ARM64) is removed
    // as of aarch64_guest_plan.md patch 5: the register file (patch 2),
    // interpreter (patch 3), syscall table (patch 4), and the
    // cpu_run_to_interrupt() dispatch wiring below now exist, so an aarch64
    // ELF has somewhere real to go instead of falling through to the i386
    // JIT and having its instruction bytes misdecoded as x86.
    size_t guest_word_size = guest_abi_desc(header.abi).pointer_size;
    bool is_64bit = guest_abi_is_64bit(header.abi);
    struct elf_prg_info *ph;
    if ((err = read_prg_headers(fd, header, &ph)) < 0)
        return err;

    // look for an interpreter
    char *interp_name = NULL;
    struct fd *interp_fd = NULL;
    // A program of another root's whose loader is not in this one
    // (kernel/foreign_exec.c), and the environment that may need for it.
    struct foreign_exec foreign = {0};
    char *foreign_env = NULL;
    struct elf_info interp_header;
    struct elf_prg_info *interp_ph = NULL;
    for (unsigned i = 0; i < header.phent_count; i++) {
        if (ph[i].type != PT_INTERP)
            continue;
        if (interp_name) {
            err = _EINVAL;
            goto out_free_interp;
        }

        interp_name = malloc(ph[i].filesize);
        err = _ENOMEM;
        if (interp_name == NULL)
            goto out_free_ph;

        err = _EIO;
        size_t interp_size = ph[i].filesize;
        if (exec_read_at(fd, interp_name, interp_size, (off_t_) ph[i].offset) != (ssize_t) interp_size)
            goto out_free_interp;

        interp_fd = generic_open(interp_name, O_RDONLY_ | O_FOR_EXEC_, 0);
        if (IS_ERR(interp_fd) && PTR_ERR(interp_fd) == _ENOENT)
            interp_fd = foreign_exec_interp(fd, interp_name, &foreign);
        if (IS_ERR(interp_fd)) {
            err = PTR_ERR(interp_fd);
            goto out_free_interp;
        }
        if ((err = read_header(interp_fd, &interp_header)) < 0) {
            if (err == _ENOEXEC)
                err = _ELIBBAD;
            goto out_free_interp;
        }
        if (interp_header.abi != header.abi) {
            err = _ELIBBAD;
            goto out_free_interp;
        }
        if ((err = read_prg_headers(interp_fd, interp_header, &interp_ph)) < 0) {
            if (err == _ENOEXEC)
                err = _ELIBBAD;
            goto out_free_interp;
        }
    }

    // Inside its own root now, where the name it was started by from out here
    // is not there. gcc looks for cc1 beside argv[0], and as
    // /AOK/roots/Devuan/usr/bin/gcc found none.
    file += foreign_exec_outside_prefix(file);
    if (argv.count > 0)
        argv.args += foreign_exec_outside_prefix(argv.args);

    // LD_LIBRARY_PATH for a program borrowing another root's libraries -- or
    // that path taken back out again for any other program.
    {
        size_t envc = 0;
        foreign_env = foreign_exec_env(&foreign, envp.args, envp.count, &envc);
        if (foreign_env != NULL) {
            envp.args = foreign_env;
            envp.count = envc;
        }
    }

    // The credentials this exec planned may refuse it: the file's effective
    // capability bit asks for one the exec cannot give (EPERM), or its
    // capability attribute is no valid one (EINVAL). Linux's begin_new_exec
    // asks that first, before anything is torn down, so the caller gets the
    // error and carries on.
    if (exec_plan_error < 0) {
        err = exec_plan_error;
        goto out_free_interp;
    }

    // The segments are mapped from the files, so a file on a filesystem that
    // cannot map is ENOEXEC, asked now while there is still a caller to tell
    // (Linux's load_elf_binary: can_mmap_file). Past this point load_entry
    // would call through the missing ->mmap -- a NULL call that took the whole
    // app down for a program in /AOK/bundled before aokfs had one.
    if (fd->ops->mmap == NULL || (interp_fd != NULL && interp_fd->ops->mmap == NULL)) {
        err = _ENOEXEC;
        goto out_free_interp;
    }

    new_mm = mm_new(header.abi);
    if (new_mm == NULL) {
        err = _ENOMEM;
        goto out_free_interp;
    }
    atomic_store(&new_mm->mdwe, mdwe_inherited(current->mm));

    // Every other thread in the group dies here and this thread takes over
    // the leader's identity, before anything becomes irreversible -- the
    // same place Linux runs de_thread.
    exec_de_thread();

    // Whether the new image may execute its stack, and whether it lives in
    // the pre-NX world where anything readable is executable. PT_GNU_STACK
    // with PF_X asks for an executable stack; an i386 binary with no
    // PT_GNU_STACK at all predates the header and gets READ_IMPLIES_EXEC, as
    // it does on Linux (elf_read_implies_exec); a 64-bit one never does. A
    // set-id exec first drops what its caller could have set to weaken it.
    // Decided here, where the exec can no longer fail back to the caller, and
    // before the address-space lock: group->lock nests outside it.
    bool exec_stack = false, has_gnu_stack = false;
    for (unsigned i = 0; i < header.phent_count; i++) {
        if (ph[i].type == PT_GNU_STACK) {
            has_gnu_stack = true;
            exec_stack = (ph[i].flags & PH_X) != 0;
        }
    }
    lock(&save->group->lock, 0);
    if (save->exec_secure)
        save->group->personality &= ~PER_CLEAR_ON_SETID_;
    if (guest_abi_is_64bit(header.abi))
        save->group->personality &= ~READ_IMPLIES_EXEC_;
    else if (!has_gnu_stack)
        save->group->personality |= READ_IMPLIES_EXEC_;
    if (save->group->personality & READ_IMPLIES_EXEC_)
        exec_stack = true;
    dword_t personality = save->group->personality;
    unlock(&save->group->lock);
    struct exec_aslr aslr;
    exec_aslr_plan(&aslr, header.abi, personality);

    // free the process's memory.
    // from this point on, if any error occurs the process will have to be
    // killed before it even starts. please don't be too sad about it, it's
    // just a process.
    //
    // general_lock protects current->mm. otherwise procfs might read the
    // pointer before it's released and then try to lock it after it's
    // released.
    // The rseq registration belongs to the image being replaced.
    rseq_exec(save);
    exec_gain_hide(exec_plan_current);
    lock(&save->general_lock, 0);
    mm_release(save->mm);
    save->abi = header.abi;
    task_set_mm(save, new_mm);
    new_mm = NULL;
    unlock(&save->general_lock);
    time_ns_exec();
    write_lock(&save->mem->lock);
    mem_locked = true;
    // The mmap base first: everything placed below without an address -- the
    // loader, a dynamic PIE, the vDSO or sigpage -- is placed from it.
    mem_set_mmap_window(save->mem, save->mem->mmap_floor,
            save->mem->mmap_ceiling - aslr.mmap_shift - exec_stack_gap(header.abi));

    save->mm->exefile = fd_retain(fd);

    guest_addr_t load_addr = 0;
    bool load_addr_set = false;
    guest_addr_t bias = 0;
    // Set alongside the arm64/riscv64 dynamic-placement bias below; used
    // after the loop to actually reserve that headroom (see the comment
    // there for why the reservation, not just the address gap, matters).
    pages_t brk_headroom_pages = 0;

    for (unsigned i = 0; i < header.phent_count; i++) {
        if (ph[i].type != PT_LOAD)
            continue;

        if (!load_addr_set && header.type == ELF_DYNAMIC) {
            if (interp_name && header.abi == GUEST_ABI_I386)
                bias = 0x56555000 + ((guest_addr_t) aslr.pie_shift << PAGE_BITS);
            else if (interp_name && header.abi == GUEST_ABI_AMD64)
                // Pin the amd64 PIE main executable at the conventional low
                // Linux base so the brk heap grows up into the large mmap
                // window. find_hole_for_elf() returns the *top* of the window
                // (just under mmap_ceiling), which pins start_brk there and
                // caps the heap at the ~32 MiB gap to the page limit (2^47);
                // brk-hungry programs like git then fail to expand the heap.
                bias = 0x555555554000 + ((guest_addr_t) aslr.pie_shift << PAGE_BITS);
            else if (interp_name && header.abi == GUEST_ABI_ARM64)
                // Two thirds of the way up, likewise (ELF_ET_DYN_BASE). It was
                // placed among the libraries while the address space was one
                // bit short of Linux's.
                bias = 0xaaaaaaaaa000 + ((guest_addr_t) aslr.pie_shift << PAGE_BITS);
            else {
                // riscv64 and ppc64 PIE binaries, and a static PIE or a
                // loader run by itself: placed among the mappings.
                // 1 GiB of brk headroom above the image (see the helper).
                brk_headroom_pages = 0x40000000 >> PAGE_BITS;
                // ...plus room for the heap's random start, so the full
                // headroom is still there after it.
                bias = find_hole_for_elf(&header, ph, brk_headroom_pages + aslr.brk_room);
            }
        }

        if ((err = load_entry(header.abi, ph[i], bias, fd)) < 0)
            goto beyond_hope;

        guest_addr_t candidate_load_addr;
        if ((err = elf_load_addr_candidate(header.abi, ph[i], bias, &candidate_load_addr)) < 0)
            goto beyond_hope;
        if (!load_addr_set || candidate_load_addr < load_addr) {
            load_addr = candidate_load_addr;
            load_addr_set = true;
        }

        qword_t brk_q = (qword_t) bias + ph[i].vaddr + ph[i].memsize;
        if (!elf_value_fits_addr(header.abi, brk_q)) {
            err = _EOVERFLOW;
            goto beyond_hope;
        }
        guest_addr_t brk = (guest_addr_t) brk_q;
        if (brk > save->mm->start_brk)
            save->mm->start_brk = save->mm->brk = BYTES_ROUND_UP(brk);
    }

    exec_place_heap(save, header, aslr, brk_headroom_pages);

    qword_t entry_q = (qword_t) bias + header.entry_point;
    if (!elf_value_fits_addr(header.abi, entry_q)) {
        err = _EOVERFLOW;
        goto beyond_hope;
    }
    guest_addr_t entry = (guest_addr_t) entry_q;
    guest_addr_t interp_base = 0;

    if (interp_name) {
        interp_base = find_hole_for_elf(&interp_header, interp_ph, 0);
        for (int i = interp_header.phent_count - 1; i >= 0; i--) {
            if (interp_ph[i].type != PT_LOAD)
                continue;
            if ((err = load_entry(interp_header.abi, interp_ph[i], interp_base, interp_fd)) < 0)
                goto beyond_hope;
        }
        entry_q = (qword_t) interp_base + interp_header.entry_point;
        if (!elf_value_fits_addr(interp_header.abi, entry_q)) {
            err = _EOVERFLOW;
            goto beyond_hope;
        }
        entry = (guest_addr_t) entry_q;
    }

    guest_addr_t vdso_entry = 0;
    guest_addr_t vdso64_base = 0;
    if (!is_64bit) {
        err = _ENOMEM;
        pages_t vdso_pages = sizeof(vdso_data) >> PAGE_BITS;
        page_t vdso_page = pt_find_hole(save->mem, vdso_pages + 1);
        if (vdso_page == BAD_PAGE)
            goto beyond_hope;
        vdso_page += 1;
        // The vDSO is read and executed by the guest (the loader parses its ELF
        // header; libc calls into it), so it must carry read+exec permission --
        // r-xp on real Linux. It was mapped with no permission bits, which only
        // worked while reads went unchecked; mem_ptr_nofault now faults a
        // PROT_NONE page on read, as Linux does.
        if ((err = map_vdso_copy(save, vdso_data, sizeof(vdso_data), vdso_page, vdso_pages)) < 0)
            goto beyond_hope;
        save->mm->vdso = vdso_page << PAGE_BITS;
        vdso_entry = save->mm->vdso + ((struct elf_header *) vdso_data)->entry_point;

        page_t vvar_page = pt_find_hole(save->mem, VVAR_PAGES);
        if (vvar_page == BAD_PAGE)
            goto beyond_hope;
        if ((err = pt_map_nothing(save->mem, vvar_page, VVAR_PAGES, 0)) < 0)
            goto beyond_hope;
        mem_pt(save->mem, vvar_page)->data->name = "[vvar]";
    } else {
        if ((err = map_sigpage(save, header.abi)) < 0)
            goto beyond_hope;
        if ((err = map_vdso64(save, header.abi, &vdso64_base)) < 0)
            goto beyond_hope;
    }

    struct guest_vm_layout vm_layout = guest_abi_vm_layout(save->abi);
    // Readable and writable, and executable only when the binary asked for it
    // (exec_stack above): with instruction fetch checked, a stack mapped
    // executable by default would be the one place in memory an overflow could
    // still put code and run it. Growth takes these flags from the page above.
    // The stack's top, randomized (see exec_aslr_plan).
    page_t stack_page = vm_layout.stack_page - aslr.stack_shift;
    if ((err = pt_map_nothing(save->mem, stack_page, 1,
            P_READ | P_WRITE | P_GROWSDOWN | (exec_stack ? P_EXEC : 0))) < 0)
        goto beyond_hope;
    exec_set_stack_limits(save, stack_page);
    write_unlock(&save->mem->lock);
    mem_locked = false;

    guest_addr_t sp = vm_layout.stack_pointer - ((guest_addr_t) aslr.stack_shift << PAGE_BITS)
            - aslr.stack_offset;
    sp -= guest_word_size;

    err = _EFAULT;
    guest_addr_t file_addr = sp = copy_string(sp, file);
    if (sp == 0)
        goto beyond_hope;
    // The strings back to back, as Linux's copy_strings() leaves them: the
    // environment's below the file name, the arguments' directly below those,
    // and no list terminator after either. So arg_end == env_start, and each
    // range ends at its last string's NUL -- exactly the bytes
    // /proc/<pid>/cmdline and environ return, and fs/proc/pid.c's setproctitle
    // rule reads on from one range into the other only because they touch.
    // The blocks' own terminators used to be copied and counted, so both files
    // ended in an extra NUL (`xargs -0` saw a trailing empty argument, and an
    // empty environment read back as one NUL instead of nothing).
    guest_addr_t envp_addr = sp = args_copy(sp, envp);
    if (sp == 0)
        goto beyond_hope;
    save->mm->env_start = sp;
    save->mm->env_end = sp + args_strings_size(envp);
    guest_addr_t argv_addr = sp = args_copy(sp, argv);
    if (sp == 0)
        goto beyond_hope;
    save->mm->argv_start = sp;
    save->mm->argv_end = sp + args_strings_size(argv);
    sp = align_stack(sp);

    guest_addr_t platform_addr = sp = copy_string(sp, task_abi_desc(save).elf_platform);
    if (sp == 0)
        goto beyond_hope;
    char random[16] = {};
    get_random(random, sizeof(random));
    guest_addr_t random_addr = sp -= sizeof(random);
    if (user_put(sp, random))
        goto beyond_hope;

    size_t vector_bytes = ((argv.count + 1) + (envp.count + 1) + 1) * guest_word_size;
    if (!is_64bit) {
        struct aux_ent aux[] = {
            {AX_SYSINFO, vdso_entry},
            {AX_SYSINFO_EHDR, save->mm->vdso},
            // Linux's i386 AT_HWCAP is CPUID leaf 1's EDX, and musl's i386
            // fenv code reads it: without the SSE bit, fesetround never
            // wrote MXCSR and fetestexcept never read it, so the SSE2 double
            // arithmetic Alpine's i386 gcc emits ignored the rounding mode
            // and raised no flags anyone could see.
            {AX_HWCAP, cpuid_leaf1_edx_features()},
            {AX_PAGESZ, PAGE_SIZE},
            {AX_CLKTCK, 0x64},
            {AX_PHDR, load_addr + header.prghead_off},
            {AX_PHENT, header.phent_size},
            {AX_PHNUM, header.phent_count},
            {AX_BASE, interp_base},
            {AX_FLAGS, 0},
            {AX_ENTRY, bias + header.entry_point},
            {AX_UID, current->exec_auxv_uid},
            {AX_EUID, current->exec_auxv_euid},
            {AX_GID, current->exec_auxv_gid},
            {AX_EGID, current->exec_auxv_egid},
            {AX_SECURE, current->exec_secure ? 1 : 0},
            {AX_RANDOM, random_addr},
            {AX_HWCAP2, 0},
            {AX_EXECFN, file_addr},
            {AX_PLATFORM, platform_addr},
            // Linux's x86 ARCH_DLINFO (5.14+): the most a signal frame
            // takes, which glibc's sysconf(_SC_MINSIGSTKSZ) reports.
            {AX_MINSIGSTKSZ, (dword_t) x86_sigframe_max_size(true)},
            {0, 0}
        };
        sp -= vector_bytes;
        sp -= sizeof(aux);
        sp = align_stack(sp);
        if (!exec_put_tables(save, sp, guest_word_size, argv, argv_addr, envp, envp_addr,
                aux, sizeof(aux)))
            goto beyond_hope;
    } else {
        // the V setting the new image gets (PR_RISCV_V_SET_CONTROL's next),
        // before AT_HWCAP says whether it has V
        riscv64_v_ctrl_exec(current);
        qword_t hwcap = exec_hwcap();
        qword_t hwcap2 = exec_hwcap2();
        struct aux64_ent aux[] = {
            // First, where Linux's ARCH_DLINFO puts it, and left out entirely
            // when there is no vDSO rather than handed over as 0.
            {AX_SYSINFO_EHDR, vdso64_base},
            {AX_HWCAP, hwcap},
            {AX_PAGESZ, PAGE_SIZE},
            {AX_CLKTCK, 0x64},
            {AX_PHDR, load_addr + header.prghead_off},
            {AX_PHENT, header.phent_size},
            {AX_PHNUM, header.phent_count},
            {AX_BASE, interp_base},
            {AX_FLAGS, 0},
            {AX_ENTRY, bias + header.entry_point},
            {AX_UID, current->exec_auxv_uid},
            {AX_EUID, current->exec_auxv_euid},
            {AX_GID, current->exec_auxv_gid},
            {AX_EGID, current->exec_auxv_egid},
            {AX_SECURE, current->exec_secure ? 1 : 0},
            {AX_RANDOM, random_addr},
            {AX_HWCAP2, hwcap2},
            {AX_EXECFN, file_addr},
            {AX_PLATFORM, platform_addr},
            // ppc64's ARCH_DLINFO: the cache block sizes, which glibc's
            // memset reads to use dcbz (a POWER8's 128 bytes)
            {AX_DCACHEBSIZE, 128},
            {AX_ICACHEBSIZE, 128},
            {AX_UCACHEBSIZE, 0},
            {AX_MINSIGSTKSZ, x86_sigframe_max_size(false)},   // (amd64's only: dropped below for the others)
            {0, 0}
        };
        // Leave out what this ABI's Linux does not write: the vDSO's entry
        // when there is none, the cache sizes but on ppc64, AT_MINSIGSTKSZ
        // but on amd64.
        size_t aux_n = 0;
        for (size_t i = 0; i < sizeof(aux) / sizeof(aux[0]); i++) {
            qword_t type = aux[i].type;
            if (type == AX_SYSINFO_EHDR && vdso64_base == 0)
                continue;
            if ((type == AX_DCACHEBSIZE || type == AX_ICACHEBSIZE || type == AX_UCACHEBSIZE) &&
                    current->abi != GUEST_ABI_PPC64)
                continue;
            if (type == AX_MINSIGSTKSZ && current->abi != GUEST_ABI_AMD64)
                continue;
            aux[aux_n++] = aux[i];
        }
        const struct aux64_ent *aux_from = aux;
        size_t aux_size = aux_n * sizeof(aux[0]);
        sp -= vector_bytes;
        sp -= aux_size;
        sp = align_stack(sp);
        if (!exec_put_tables(save, sp, guest_word_size, argv, argv_addr, envp, envp_addr,
                aux_from, aux_size))
            goto beyond_hope;
    }

    exec_extend_stack(save, stack_page, sp);
    save->mm->stack_start = sp;
    exec_start_thread(save, entry, sp);

    err = 0;
out_free_interp:
    if (err < 0)
        foreign_exec_undo(&foreign);
    foreign_exec_done(&foreign);
    free(foreign_env);
    if (new_mm != NULL)
        mm_release(new_mm);
    if (interp_name != NULL)
        free(interp_name);
    if (interp_fd != NULL && !IS_ERR(interp_fd))
        fd_close(interp_fd);
    if (interp_ph != NULL)
        free(interp_ph);
out_free_ph:
    free(ph);
    return err;

beyond_hope:
    amd64_trace_exec_loader_failure("elf-exec", file, header.abi, NULL, bias, fd, err, interp_name);
    if (mem_locked)
        write_unlock(&save->mem->lock);
    goto out_free_interp;
}
