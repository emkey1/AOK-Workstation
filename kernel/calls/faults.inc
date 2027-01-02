// Part of kernel/calls.c, which #includes it here: page faults, protection faults and trap emulation.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

static void dump_opcode_window(guest_addr_t ip);
// A ppc64 task's registers, for a fault's kernel log.
static void dump_ppc64_regs(const struct cpu_state *cpu) {
    for (int i = 0; i < 32; i += 4)
        printk("  r%d=%#llx r%d=%#llx r%d=%#llx r%d=%#llx\n",
               i, (unsigned long long) cpu->ppc64_gpr[i],
               i + 1, (unsigned long long) cpu->ppc64_gpr[i + 1],
               i + 2, (unsigned long long) cpu->ppc64_gpr[i + 2],
               i + 3, (unsigned long long) cpu->ppc64_gpr[i + 3]);
    printk("  pc=%#llx lr=%#llx ctr=%#llx cr=%08x xer=%#llx\n",
           (unsigned long long) cpu->ppc64_pc, (unsigned long long) cpu->ppc64_lr,
           (unsigned long long) cpu->ppc64_ctr, ppc64_cr_get(cpu),
           (unsigned long long) ppc64_xer_get(cpu));
}
static void dump_addr_backing(const char *label, guest_addr_t addr);
static void dump_amd64_regs(const struct cpu_state *cpu);
static void dump_amd64_hlt_tls_state(const struct cpu_state *cpu);
static bool amd64_hlt_is_zero_sentinel_trap(guest_addr_t ip);
static void dump_amd64_hlt_zero_sentinel_state(const struct cpu_state *cpu);
static void dump_fault_pt_state(guest_addr_t addr);
static bool handle_i386_read_fault_gpf(struct cpu_state *cpu, bool reported);
static bool handle_i386_write_fault_gpf(struct cpu_state *cpu, bool reported);
static bool handle_i386_call_stack_gpf(struct cpu_state *cpu);
static bool handle_i386_stack_store_gpf(struct cpu_state *cpu);

void dump_mem(guest_addr_t start, uint_t len);

// ISH_ARM64_FAULT_MEMDUMP="1,3" dumps guest memory around x1 and x3 on an
// arm64 page fault (0x40 before to 0x140 after each register value).
static void dump_arm64_fault_memdump(const struct cpu_state *cpu) {
    const char *spec = getenv("ISH_ARM64_FAULT_MEMDUMP");
    if (spec == NULL)
        return;
    char buf[64];
    strlcpy(buf, spec, sizeof(buf));
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        int r = atoi(tok);
        if (r < 0 || r > 30)
            continue;
        guest_addr_t v = cpu->arm64_regs[r] & ~(guest_addr_t) 7;
        printk("memdump around x%d=%#llx:\n", r, (unsigned long long) cpu->arm64_regs[r]);
        dump_mem(v - 0x40, 0x180);
    }
}

// snprintf that appends at *pos and never lets *pos run past the buffer, so a
// truncated register dump stays a terminated string instead of an overflow.
static void fault_event_append(char *buf, size_t size, size_t *pos, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static void fault_event_append(char *buf, size_t size, size_t *pos, const char *fmt, ...) {
    if (*pos + 1 >= size)
        return;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *pos, size - *pos, fmt, args);
    va_end(args);
    if (n < 0)
        return;
    *pos = *pos + (size_t) n < size ? *pos + (size_t) n : size - 1;
}

static void record_guest_fault_event(const char *kind, const struct cpu_state *cpu,
                                     guest_addr_t fault_addr, bool is_write) {
    char summary[512];
    char detail[2048];
    char opcode[128];
    size_t opcode_pos = 0;
    guest_addr_t ip = current_fault_ip(cpu);
    // current_fault_ip already dereferences current, so it is not NULL here.
    // The label used to be "amd64" or else "i386", which named every arm64
    // and riscv64 fault i386 and printed the i386 register file for it -- a
    // file an arm64 task never uses, rewritten from host scratch registers by
    // the shared jit_exit's save_regs, so its values were noise.
    enum guest_abi abi = current->abi;

    snprintf(summary, sizeof(summary),
             "pid=%d comm=%s abi=%s ip=%#llx fault_addr=%#llx access=%s",
             current->pid, current->comm, guest_abi_name(abi),
             (unsigned long long) ip,
             (unsigned long long) fault_addr,
             is_write ? "write" : "read");

    for (int i = -4; i < 12 && opcode_pos + 4 < sizeof(opcode); i++) {
        uint8_t byte = 0;
        guest_addr_t addr = ip + i;
        if (i == 0 && opcode_pos + 1 < sizeof(opcode))
            opcode[opcode_pos++] = '[';
        if (user_get(addr, byte)) {
            opcode_pos += snprintf(opcode + opcode_pos, sizeof(opcode) - opcode_pos, "??");
        } else {
            opcode_pos += snprintf(opcode + opcode_pos, sizeof(opcode) - opcode_pos, "%02x", byte);
        }
        if (i == 0 && opcode_pos + 1 < sizeof(opcode))
            opcode[opcode_pos++] = ']';
        if (i != 11 && opcode_pos + 1 < sizeof(opcode))
            opcode[opcode_pos++] = ' ';
    }
    opcode[opcode_pos < sizeof(opcode) ? opcode_pos : sizeof(opcode) - 1] = '\0';

    if (abi == GUEST_ABI_ARM64) {
        // Fixed-width little-endian instructions: the previous one, the
        // faulting one in brackets, and the next two, as objdump prints them.
        // The byte window above brackets one byte and splits the faulting word.
        opcode_pos = 0;
        opcode[0] = '\0';
        for (int i = -1; i < 3; i++) {
            uint32_t insn = 0;
            char word[9] = "????????";
            if (!user_get(ip + (guest_addr_t) (4 * i), insn))
                snprintf(word, sizeof(word), "%08x", insn);
            fault_event_append(opcode, sizeof(opcode), &opcode_pos, "%s%s%s%s",
                               i == 0 ? "[" : "", word, i == 0 ? "]" : "",
                               i != 2 ? " " : "");
        }
        size_t pos = 0;
        fault_event_append(detail, sizeof(detail), &pos, "opcode window: %s\n", opcode);
        for (int i = 0; i < 31; i++)
            fault_event_append(detail, sizeof(detail), &pos, "x%d=%#llx%s", i,
                               (unsigned long long) cpu->arm64_regs[i],
                               (i % 4 == 3 || i == 30) ? "\n" : " ");
        fault_event_append(detail, sizeof(detail), &pos,
                           "sp=%#llx pc=%#llx nzcv=%#x tpidr=%#llx",
                           (unsigned long long) cpu->arm64_sp,
                           (unsigned long long) cpu->arm64_pc,
                           (unsigned) cpu->arm64_nzcv,
                           (unsigned long long) cpu->arm64_tpidr);
    } else if (abi == GUEST_ABI_RISCV64) {
        size_t pos = 0;
        fault_event_append(detail, sizeof(detail), &pos, "opcode window: %s\n", opcode);
        for (int i = 0; i < 32; i++)
            fault_event_append(detail, sizeof(detail), &pos, "x%d=%#llx%s", i,
                               (unsigned long long) cpu->riscv64_regs[i],
                               i % 4 == 3 ? "\n" : " ");
        fault_event_append(detail, sizeof(detail), &pos, "pc=%#llx",
                           (unsigned long long) cpu->riscv64_pc);
    } else if (abi == GUEST_ABI_PPC64) {
        size_t pos = 0;
        fault_event_append(detail, sizeof(detail), &pos, "opcode window: %s\n", opcode);
        for (int i = 0; i < 32; i++)
            fault_event_append(detail, sizeof(detail), &pos, "r%d=%#llx%s", i,
                               (unsigned long long) cpu->ppc64_gpr[i],
                               i % 4 == 3 ? "\n" : " ");
        fault_event_append(detail, sizeof(detail), &pos, "pc=%#llx lr=%#llx ctr=%#llx cr=%x%x%x%x%x%x%x%x",
                           (unsigned long long) cpu->ppc64_pc,
                           (unsigned long long) cpu->ppc64_lr,
                           (unsigned long long) cpu->ppc64_ctr,
                           cpu->ppc64_cr[0], cpu->ppc64_cr[1], cpu->ppc64_cr[2], cpu->ppc64_cr[3],
                           cpu->ppc64_cr[4], cpu->ppc64_cr[5], cpu->ppc64_cr[6], cpu->ppc64_cr[7]);
    } else if (abi == GUEST_ABI_AMD64) {
        snprintf(detail, sizeof(detail),
                 "opcode window: %s\n"
                 "rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx\n"
                 "rsi=%#llx rdi=%#llx rbp=%#llx rsp=%#llx rip=%#llx",
                 opcode,
                 (unsigned long long) cpu->amd64_regs[amd64_rax],
                 (unsigned long long) cpu->amd64_regs[amd64_rbx],
                 (unsigned long long) cpu->amd64_regs[amd64_rcx],
                 (unsigned long long) cpu->amd64_regs[amd64_rdx],
                 (unsigned long long) cpu->amd64_regs[amd64_rsi],
                 (unsigned long long) cpu->amd64_regs[amd64_rdi],
                 (unsigned long long) cpu->amd64_regs[amd64_rbp],
                 (unsigned long long) cpu->amd64_regs[amd64_rsp],
                 (unsigned long long) cpu->amd64_rip);
    } else {
        snprintf(detail, sizeof(detail),
                 "opcode window: %s\n"
                 "eax=%#x ebx=%#x ecx=%#x edx=%#x\n"
                 "esi=%#x edi=%#x ebp=%#x esp=%#x eip=%#x",
                 opcode,
                 cpu->eax, cpu->ebx, cpu->ecx, cpu->edx,
                 cpu->esi, cpu->edi, cpu->ebp, cpu->esp, cpu->eip);
    }

    ISHDiagnosticsRecordGuestFatalSync(kind, summary, detail);
}

static guest_addr_t current_fault_ip(const struct cpu_state *cpu) {
    if (current->abi == GUEST_ABI_AMD64)
        return cpu->amd64_rip;
    if (current->abi == GUEST_ABI_ARM64)
        return cpu->arm64_pc;
    if (current->abi == GUEST_ABI_RISCV64)
        return cpu->riscv64_pc;
    if (current->abi == GUEST_ABI_PPC64)
        return cpu->ppc64_pc;
    return cpu->eip;
}

// An instruction fetch from a page that is mapped but not executable
// (emu/tlb.h tlb_fetch, INT_PF_EXEC): SIGSEGV with SEGV_ACCERR at the address
// that could not be fetched, as Linux delivers for NX. Code in memory mapped
// without PROT_EXEC ran before -- nothing checked -- so a heap or stack
// overflow that got to write code could also get to run it.
//
// Not the page-fault path: that retries a fault it can resolve, and a page
// that is only readable resolves for a read every time.
static void handle_exec_fault_interrupt(struct cpu_state *cpu) {
    cpu->trapno = INT_PF;
    cpu->segfault_was_write = false;
    // Executable again by now -- an mprotect(PROT_EXEC) that landed after the
    // fault was compiled into a block. pt_set_flags threw that block away, so
    // running the instruction again translates it afresh.
    if (mmu_page_executable(&current->mem->mmu, PAGE(cpu->segfault_addr)))
        return;
    record_guest_fault_event("exec-fault", cpu, cpu->segfault_addr, false);
    struct siginfo_ info = {
        .code = SEGV_ACCERR_,
        .fault.addr = cpu->segfault_addr,
    };
    deliver_signal(current, SIGSEGV_, info);
}

// A canonical amd64 address has bits 63-47 all equal: 48-bit linear
// addresses, as the CPUID and /proc/cpuinfo this emulator reports give.
static bool amd64_addr_canonical(guest_addr_t addr) {
    return (guest_addr_t) ((int64_t) ((uint64_t) addr << 16) >> 16) == addr;
}

// The kernel log lines Linux 5.10 writes when a task runs SGDT, SIDT, SMSW,
// SLDT or STR on a UMIP processor, which it then spoofs (arch/x86/kernel/
// umip.c: umip_printk, two lines an instruction, through one ratelimit of 5
// lines per 2 minutes, which reports what it dropped when the next window
// opens -- ___ratelimit). The JIT's gadgets call this, then store the spoofed
// value themselves (math.S x86_umip_put, misc.S umip_*). inst is umip.c's
// UMIP_INST_* number.
static bool umip_ratelimit(void) {
    static lock_t rl_lock = LOCK_INITIALIZER;
    static struct timespec begin;
    static int printed, missed;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    bool ok;
    lock(&rl_lock, 0);
    if (begin.tv_sec == 0 && begin.tv_nsec == 0)
        begin = now;
    if (now.tv_sec - begin.tv_sec > 2 * 60 ||
            (now.tv_sec - begin.tv_sec == 2 * 60 && now.tv_nsec > begin.tv_nsec)) {
        if (missed != 0) {
            printk("umip_printk: %d callbacks suppressed\n", missed);
            missed = 0;
        }
        begin = now;
        printed = 0;
    }
    ok = printed < 5;
    if (ok)
        printed++;
    else
        missed++;
    unlock(&rl_lock);
    return ok;
}

void x86_umip_warn(struct cpu_state *cpu, unsigned inst, qword_t ip, qword_t sp) {
    (void) cpu;
    static const char *const names[] = {"SGDT", "SIDT", "SMSW", "SLDT", "STR"};
    if (inst >= sizeof(names) / sizeof(names[0]))
        return;
    if (umip_ratelimit())
        printk("umip: %s[%d] ip:%llx sp:%llx: %s instruction cannot be used by applications.\n",
               current->comm, current->pid, (unsigned long long) ip, (unsigned long long) sp,
               names[inst]);
    if (umip_ratelimit())
        printk("umip: %s[%d] ip:%llx sp:%llx: For now, expensive software emulation returns the result.\n",
               current->comm, current->pid, (unsigned long long) ip, (unsigned long long) sp);
}

// ---- which guest faults are reported to the kernel log ---------------------
//
// A fault report is a screenful: the line, the registers, an opcode window,
// page-table state, the stack. Every fault used to get one, including the
// ones a program takes on purpose and catches -- a JVM's null checks, a
// test that raises 61,440 #UDs to see what each reports -- and a distro's
// syslog daemon then wrote all of it to disk twice. Three suite runs left
// 1.3 GB in /var/log and filled a phone.
//
// Linux prints for a fault only when nobody will handle it
// (show_unhandled_signals, unhandled_signal()) and ratelimits that. So:
//
//   unhandled (the default)  a report when the signal will kill the program
//                            -- no handler, or blocked, and no tracer to
//                            hand it to -- at most 10 in any 5 seconds
//   all                      every fault, unlimited: what it was, for
//                            working on the emulator
//   none                     nothing
//
// /proc/ish/fault_reports reads and sets it; ISH_FAULT_REPORTS sets it for a
// CLI run from the start.
enum { FAULT_REPORTS_NONE, FAULT_REPORTS_UNHANDLED, FAULT_REPORTS_ALL };
static _Atomic int fault_reports_mode = -1; // -1: not decided yet
static _Atomic unsigned long fault_reports_suppressed_total;

static const char *const fault_reports_names[] = {"none", "unhandled", "all"};

int guest_fault_reports_parse(const char *text, size_t len) {
    for (int i = 0; i < 3; i++)
        if (strlen(fault_reports_names[i]) == len && memcmp(text, fault_reports_names[i], len) == 0)
            return i;
    return -1;
}

int guest_fault_reports_get(unsigned long *suppressed) {
    int mode = atomic_load(&fault_reports_mode);
    if (mode < 0) {
        const char *env = getenv("ISH_FAULT_REPORTS");
        mode = env != NULL ? guest_fault_reports_parse(env, strlen(env)) : -1;
        if (mode < 0)
            mode = FAULT_REPORTS_UNHANDLED;
        atomic_store(&fault_reports_mode, mode);
    }
    if (suppressed != NULL)
        *suppressed = atomic_load(&fault_reports_suppressed_total);
    return mode;
}

const char *guest_fault_reports_name(int mode) {
    return mode >= 0 && mode < 3 ? fault_reports_names[mode] : "?";
}

void guest_fault_reports_set(int mode) {
    if (mode >= FAULT_REPORTS_NONE && mode <= FAULT_REPORTS_ALL)
        atomic_store(&fault_reports_mode, mode);
}

// Whether the fault about to be delivered to `current` as `sig` gets a report.
// Ask once per fault, before printing any of it.
static bool guest_fault_reported(int sig) {
    int mode = guest_fault_reports_get(NULL);
    if (mode == FAULT_REPORTS_ALL)
        return true;
    if (mode == FAULT_REPORTS_NONE)
        return false;
    // Linux's unhandled_signal(), and one more: a handler that cannot run
    // because the signal is blocked is no handler -- the fault kills.
    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    guest_addr_t handler = sighand->action[sig].handler;
    unlock(&sighand->lock);
    bool handled = handler != SIG_DFL_ && handler != SIG_IGN_ && !sigset_has(current->blocked, sig);
    if (handled || current->ptrace.traced)
        return false;

    static lock_t rl_lock = LOCK_INITIALIZER;
    static struct timespec begin;
    static int printed, missed;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    lock(&rl_lock, 0);
    long long since_ms = (now.tv_sec - begin.tv_sec) * 1000LL + (now.tv_nsec - begin.tv_nsec) / 1000000;
    if ((begin.tv_sec == 0 && begin.tv_nsec == 0) || since_ms > 5000) {
        if (missed != 0)
            printk("guest faults: %d reports suppressed\n", missed);
        missed = 0;
        begin = now;
        printed = 0;
    }
    bool ok = printed < 10;
    if (ok) {
        printed++;
    } else {
        missed++;
        atomic_fetch_add(&fault_reports_suppressed_total, 1);
    }
    unlock(&rl_lock);
    return ok;
}

void handle_page_fault_interrupt(struct cpu_state *cpu) {
    // A UMIP-spoofed store's fault (emu/cpu.h umip_report): consumed here,
    // whatever happens next.
    bool umip = cpu->umip_report;
    cpu->umip_report = false;
    // A data access to a non-canonical address is not a page fault on the
    // hardware but #GP(0), before any translation: SIGSEGV with si_code
    // SI_KERNEL and no address, REG_TRAPNO 13 (camd, Linux 6.12, a load and a
    // store at 0x8000000000001000 and at 0x0000900000001000). It came out as
    // SEGV_MAPERR at the address. (A spoofed store is Linux's copy_to_user,
    // which fails there like anywhere else.)
    if (!umip && current->abi == GUEST_ABI_AMD64 && !amd64_addr_canonical(cpu->segfault_addr)) {
        handle_general_protection_interrupt(cpu, 0);
        return;
    }
    void *ptr = mem_ptr_fault(current->mem, cpu->segfault_addr,
                              cpu->segfault_was_write ? MEM_WRITE : MEM_READ);

    if (ptr == NULL && task_take_swap_io_fault()) {
        // The mapping is fine; its CONTENTS could not be had -- read back from
        // the swap file, or read to copy a file page past the end of its file
        // for a copy-on-write break. Linux answers that with SIGBUS/BUS_ADRERR,
        // the same as a truncated file mapping (handle_bus_interrupt below), not
        // with SIGSEGV -- the address is valid, the hardware could not deliver it.
        if (guest_fault_reported(SIGBUS_)) {
            printk("ERROR: %d(%s) [%s] SIGBUS on %#llx at %#llx (page contents unreadable)\n",
                   current->pid, current->comm, guest_abi_desc(current->abi).name,
                   (unsigned long long) cpu->segfault_addr,
                   (unsigned long long) current_fault_ip(cpu));
            record_guest_fault_event("swap-io-error", cpu, cpu->segfault_addr,
                                     cpu->segfault_was_write);
        }
        struct siginfo_ bus_info = {
            .code = BUS_ADRERR_,
            .fault.addr = cpu->segfault_addr,
        };
        deliver_signal(current, SIGBUS_, bus_info);
        return;
    }

    if (ptr == NULL) {
        bool report = guest_fault_reported(SIGSEGV_);
        if (report) {
            printk("ERROR: %d(%s) [%s] page fault on %#llx at %#llx%s\n",
                   current->pid, current->comm, guest_abi_desc(current->abi).name,
                   (unsigned long long) cpu->segfault_addr,
                   (unsigned long long) current_fault_ip(cpu),
                   cpu->segfault_was_write ? " (write)" : " (read)");
            if (current->abi == GUEST_ABI_ARM64) {
                for (int i = 0; i < 31; i += 4)
                    printk("  x%d=%#llx x%d=%#llx x%d=%#llx x%d=%#llx\n",
                           i, (unsigned long long) cpu->arm64_regs[i],
                           i + 1, i + 1 < 31 ? (unsigned long long) cpu->arm64_regs[i + 1] : 0,
                           i + 2, i + 2 < 31 ? (unsigned long long) cpu->arm64_regs[i + 2] : 0,
                           i + 3, i + 3 < 31 ? (unsigned long long) cpu->arm64_regs[i + 3] : 0);
                printk("  sp=%#llx pc=%#llx tpidr=%#llx\n",
                       (unsigned long long) cpu->arm64_sp,
                       (unsigned long long) cpu->arm64_pc,
                       (unsigned long long) cpu->arm64_tpidr);
                dump_addr_backing("  pc-backing", current_fault_ip(cpu));
                dump_arm64_fault_memdump(cpu);
                arm64_watch_dump();
            }
            if (current->abi == GUEST_ABI_RISCV64) {
                for (int i = 0; i < 32; i += 4)
                    printk("  x%d=%#llx x%d=%#llx x%d=%#llx x%d=%#llx\n",
                           i, (unsigned long long) cpu->riscv64_regs[i],
                           i + 1, (unsigned long long) cpu->riscv64_regs[i + 1],
                           i + 2, (unsigned long long) cpu->riscv64_regs[i + 2],
                           i + 3, (unsigned long long) cpu->riscv64_regs[i + 3]);
                printk("  pc=%#llx\n", (unsigned long long) cpu->riscv64_pc);
            }
            if (current->abi == GUEST_ABI_PPC64)
                dump_ppc64_regs(cpu);
            dump_opcode_window(current_fault_ip(cpu));
            if (current->abi == GUEST_ABI_AMD64) {
                dump_amd64_regs(cpu);
                dump_fault_pt_state(cpu->segfault_addr);
                dump_amd64_cc1_trace(cpu);
                dump_amd64_cc1_jit_trace(cpu);
            }
            record_guest_fault_event("page-fault", cpu, cpu->segfault_addr, cpu->segfault_was_write);
        }
        struct siginfo_ info = {
            .code = mem_segv_reason(current->mem, cpu->segfault_addr),
            .fault.addr = cpu->segfault_addr,
        };
        // force_sig_info_umip_fault: SEGV_MAPERR at the operand, CR2 that
        // address and the error code a user write's.
        if (umip) {
            info.code = SEGV_MAPERR_;
            info.fault.addr = cpu->umip_report_addr;
            cpu->segfault_addr = cpu->umip_report_addr;
            cpu->segfault_was_write = true;
        }
        if (report)
            dump_stack(8);
        deliver_signal(current, SIGSEGV_, info);
    }
}

static void dump_fault_pt_state(guest_addr_t addr) {
    enum { PT_FAULT_LOG_BUDGET = 8 };
    static unsigned fault_pt_log_count;
    if (fault_pt_log_count >= PT_FAULT_LOG_BUDGET)
        return;
    fault_pt_log_count++;

    // Bare read_lock, not the quiesce-aware pair dump_addr_backing uses: this
    // site, i386_gpf_addr_needs_page_fault and handle_i386_stack_store_gpf are
    // docs/simulated_swap_plan.md item 11, deliberately untouched here.
    read_lock(&current->mem->lock);
    page_t center = PAGE(addr);
    page_t start = center > 1 ? center - 1 : center;
    page_t end = center + 1;
    printk("amd64 fault pt: floor=%#llx ceiling=%#llx page=%#llx\n",
           (unsigned long long) ((guest_addr_t) current->mem->mmap_floor << PAGE_BITS),
           (unsigned long long) ((guest_addr_t) current->mem->mmap_ceiling << PAGE_BITS),
           (unsigned long long) center);
    for (page_t page = start; page <= end; page++) {
        struct pt_entry *pt = mem_pt(current->mem, page);
        if (pt == NULL) {
            printk("amd64 fault pt: %#llx unmapped\n",
                   (unsigned long long) ((guest_addr_t) page << PAGE_BITS));
            continue;
        }
        const char *name = NULL;
        if (pt->data != NULL)
            name = pt->data->name;
        printk("amd64 fault pt: %#llx flags=%#x anon=%d cow=%d shared=%d off=%#zx name=%s\n",
               (unsigned long long) ((guest_addr_t) page << PAGE_BITS),
               pt->flags,
               !!(pt->flags & P_ANONYMOUS),
               !!(pt->flags & P_COW),
               !!(pt->flags & P_SHARED),
               pt_offset(pt),
               name != NULL ? name : "-");
    }
    read_unlock(&current->mem->lock);
}

// error_code is the #GP's: a selector, an `int n` gate, or 0 (see
// INT_GPF_CODE in emu/interrupt.h).
static void handle_general_protection_interrupt(struct cpu_state *cpu, word_t error_code) {
    // Consumed here whatever happens next, so a stale one cannot turn a later
    // fault that reported nothing into a page fault at 0.
    bool reported = cpu->segfault_reported;
    cpu->segfault_reported = false;
    if (handle_i386_read_fault_gpf(cpu, reported))
        return;
    if (handle_i386_write_fault_gpf(cpu, reported))
        return;
    if (handle_i386_call_stack_gpf(cpu))
        return;
    if (handle_i386_stack_store_gpf(cpu))
        return;

    guest_addr_t ip = current_fault_ip(cpu);
    uint8_t first_opcode = 0;
    bool have_first_opcode = user_get(ip, first_opcode) == 0;
    if (guest_fault_reported(SIGSEGV_)) {
        printk("ERROR: %d(%s) [%s] general protection fault(%#x) at %#llx: ",
               current->pid, current->comm, guest_abi_desc(current->abi).name, error_code,
               (unsigned long long) ip);
        for (int i = 0; i < 8; i++) {
            uint8_t b;
            if (user_get(ip + i, b))
                break;
            printk("%02x ", b);
        }
        printk("\n");
        dump_opcode_window(ip);
        if (current->abi == GUEST_ABI_PPC64)
            dump_ppc64_regs(cpu);
        if (current->abi == GUEST_ABI_AMD64) {
            dump_amd64_regs(cpu);
            dump_amd64_cc1_trace(cpu);
            dump_amd64_cc1_jit_trace(cpu);
            if (have_first_opcode && first_opcode == 0xf4) {
                dump_amd64_hlt_tls_state(cpu);
                if (amd64_hlt_is_zero_sentinel_trap(ip))
                    dump_amd64_hlt_zero_sentinel_state(cpu);
            }
        }
        record_guest_fault_event("general-protection-fault", cpu, cpu->segfault_addr, cpu->segfault_was_write);
        dump_stack(8);
    }
    cpu->trapno = INT_GPF;
    cpu->gp_error_code = error_code;
    cpu->segfault_addr = 0;
    cpu->segfault_was_write = false;
    // x86 Linux delivers a user-mode #GP with force_sig(SIGSEGV)
    // (gp_user_force_sig_segv): si_code SI_KERNEL and no address, so si_addr
    // reads NULL. Where it happened is the frame's REG_RIP/REG_EIP -- the
    // instruction itself -- and what happened is REG_TRAPNO 13 and REG_ERR,
    // the error code. Measured on camd (Linux 6.12, -m64 and -m32) for port
    // I/O, HLT, CLI, STI, `int n`, bad selectors in MOV and POP Sreg, IRET and
    // sigreturn, and non-canonical addresses. si_addr used to be the
    // instruction here, which a handler reading it as the faulting data
    // address took for a wild pointer. arm64 and riscv64 have no #GP; what
    // reaches this for them keeps the PC.
    bool x86 = current->abi == GUEST_ABI_I386 || current->abi == GUEST_ABI_AMD64;
    struct siginfo_ info = {
        .code = SI_KERNEL_,
        .fault.addr = x86 ? 0 : current_fault_ip(cpu),
    };
    deliver_signal(current, SIGSEGV_, info);
}

static bool i386_gpf_fetch_u8(addr_t *ip, byte_t *value) {
    if (user_get(*ip, *value))
        return false;
    (*ip)++;
    return true;
}

static bool i386_gpf_fetch_i8(addr_t *ip, int8_t *value) {
    if (user_get(*ip, *value))
        return false;
    (*ip)++;
    return true;
}

static bool i386_gpf_fetch_i32(addr_t *ip, int32_t *value) {
    if (user_get(*ip, *value))
        return false;
    (*ip) += sizeof(*value);
    return true;
}

static bool i386_gpf_decode_ea32(struct cpu_state *cpu, addr_t *ip, byte_t modrm,
                                 guest_addr_t segment_base, guest_addr_t *addr) {
    unsigned mod = modrm >> 6;
    unsigned rm = modrm & 7;
    if (mod == 3)
        return false;

    dword_t effective = segment_base;
    if (rm == 4) {
        byte_t sib;
        if (!i386_gpf_fetch_u8(ip, &sib))
            return false;
        unsigned scale = sib >> 6;
        unsigned index = (sib >> 3) & 7;
        unsigned base = sib & 7;

        if (!(mod == 0 && base == 5))
            effective += cpu->regs[base];
        if (index != 4)
            effective += cpu->regs[index] << scale;
        if (mod == 0 && base == 5) {
            int32_t disp32;
            if (!i386_gpf_fetch_i32(ip, &disp32))
                return false;
            effective += disp32;
        } else if (mod == 1) {
            int8_t disp8;
            if (!i386_gpf_fetch_i8(ip, &disp8))
                return false;
            effective += disp8;
        } else if (mod == 2) {
            int32_t disp32;
            if (!i386_gpf_fetch_i32(ip, &disp32))
                return false;
            effective += disp32;
        }
    } else {
        if (!(mod == 0 && rm == 5))
            effective += cpu->regs[rm];
        if (mod == 0 && rm == 5) {
            int32_t disp32;
            if (!i386_gpf_fetch_i32(ip, &disp32))
                return false;
            effective += disp32;
        } else if (mod == 1) {
            int8_t disp8;
            if (!i386_gpf_fetch_i8(ip, &disp8))
                return false;
            effective += disp8;
        } else if (mod == 2) {
            int32_t disp32;
            if (!i386_gpf_fetch_i32(ip, &disp32))
                return false;
            effective += disp32;
        }
    }

    *addr = effective;
    return true;
}

static bool i386_gpf_decode_prefix_and_opcode(struct cpu_state *cpu, addr_t *ip, byte_t *opcode,
                                              guest_addr_t *segment_base) {
    *ip = cpu->eip;
    *segment_base = 0;

    for (;;) {
        byte_t prefix;
        if (!i386_gpf_fetch_u8(ip, &prefix))
            return false;
        switch (prefix) {
            case 0x64:
            case 0x65:
                *segment_base = cpu->tls_ptr;
                break;
            case 0x66:
            case 0x67:
            case 0xf0:
            case 0xf2:
            case 0xf3:
                break;
            default:
                *opcode = prefix;
                return true;
        }
    }
}

static bool i386_gpf_decode_write_addr(struct cpu_state *cpu, guest_addr_t *addr) {
    addr_t ip;
    byte_t opcode;
    byte_t modrm;
    guest_addr_t segment_base;
    if (!i386_gpf_decode_prefix_and_opcode(cpu, &ip, &opcode, &segment_base) ||
            !i386_gpf_fetch_u8(&ip, &modrm))
        return false;

    unsigned reg = (modrm >> 3) & 7;
    switch (opcode) {
        case 0x89:
            break;
        case 0xc7:
            if (reg != 0)
                return false;
            break;
        case 0x83:
            if (reg == 7)
                return false;
            break;
        default:
            return false;
    }

    return i386_gpf_decode_ea32(cpu, &ip, modrm, segment_base, addr);
}

static bool i386_gpf_decode_read_addr(struct cpu_state *cpu, guest_addr_t *addr) {
    addr_t ip;
    byte_t opcode;
    byte_t modrm;
    guest_addr_t segment_base;
    if (!i386_gpf_decode_prefix_and_opcode(cpu, &ip, &opcode, &segment_base) ||
            !i386_gpf_fetch_u8(&ip, &modrm))
        return false;

    unsigned reg = (modrm >> 3) & 7;
    switch (opcode) {
        case 0xff:
            if (reg != 2 && reg != 4)
                return false;
            break;
        default:
            return false;
    }

    return i386_gpf_decode_ea32(cpu, &ip, modrm, segment_base, addr);
}

static bool i386_gpf_addr_needs_page_fault(guest_addr_t fault_addr, int type) {
    read_lock(&current->mem->lock);
    struct pt_entry *entry = mem_pt(current->mem, PAGE(fault_addr));
    bool needs_page_fault = entry == NULL || entry->data == NULL || entry->data->data == NULL ||
            (type == MEM_WRITE && !P_WRITABLE(entry->flags));
    read_unlock(&current->mem->lock);
    return needs_page_fault;
}

static bool handle_i386_read_fault_gpf(struct cpu_state *cpu, bool reported) {
    if (current->abi == GUEST_ABI_AMD64)
        return false;

    guest_addr_t fault_addr = 0;
    if ((reported || cpu->segfault_addr != 0) && !cpu->segfault_was_write) {
        // Read gadget explicitly reported the fault address: route it through
        // the page-fault path unconditionally (same reasoning as the write
        // helper -- a lock-free re-check races a sibling thread resolving the
        // page and would fall through to a spurious SIGSEGV). mem_ptr_fault
        // is a no-op if the page is already readable; the load re-executes.
        // A reported address of 0 is a NULL dereference, and counts: see
        // segfault_reported in emu/cpu.h. A non-zero address counts without
        // the flag, as before: the interrupt gadget clears the flag, and it
        // also carries gen.c's SEGFAULT, an instruction fetch that faulted.
        cpu->trapno = INT_PF;
        cpu->segfault_was_write = false;
        handle_page_fault_interrupt(cpu);
        return true;
    }
    if (!i386_gpf_decode_read_addr(cpu, &fault_addr))
        return false;
    if (!i386_gpf_addr_needs_page_fault(fault_addr, MEM_READ))
        return false;

    cpu->trapno = INT_PF;
    cpu->segfault_addr = fault_addr;
    cpu->segfault_was_write = false;
    handle_page_fault_interrupt(cpu);
    return true;
}

static bool handle_i386_write_fault_gpf(struct cpu_state *cpu, bool reported) {
    if (current->abi == GUEST_ABI_AMD64)
        return false;

    guest_addr_t fault_addr = 0;
    if (cpu->segfault_was_write && (reported || cpu->segfault_addr != 0)) {
        // The write gadget explicitly reported a translation failure at this
        // exact address (segfault_write in gadgets-*/memory.S set segfault_addr
        // + segfault_was_write before raising INT_GPF). Route it straight into
        // the page-fault path unconditionally: mem_ptr_fault resolves a COW
        // break / mapping under the write lock, or -- for a genuinely
        // unwritable page -- delivers a real SIGSEGV. Do NOT gate on the
        // lock-free i386_gpf_addr_needs_page_fault re-check here: after a
        // fork() the parent's shared pages are P_COW, and a sibling thread can
        // break the COW between the gadget's fault and this handler, making the
        // page read back as writable. Gating then falls through to a spurious
        // SIGSEGV instead of just restarting the (idempotent) faulting store --
        // exactly the signalfd_epoll_deadlock crash on a LOCK-prefixed atomic
        // (3 forker threads racing sibling waiters, issue #477). handle_page_
        // fault_interrupt is a no-op when the page is already writable, so the
        // instruction simply re-executes.
        cpu->trapno = INT_PF;
        cpu->segfault_was_write = true;
        handle_page_fault_interrupt(cpu);
        return true;
    }

    if (!i386_gpf_decode_write_addr(cpu, &fault_addr))
        return false;
    if (!i386_gpf_addr_needs_page_fault(fault_addr, MEM_WRITE))
        return false;
    cpu->trapno = INT_PF;
    cpu->segfault_addr = fault_addr;
    cpu->segfault_was_write = true;
    handle_page_fault_interrupt(cpu);
    return true;
}

static bool handle_i386_call_stack_gpf(struct cpu_state *cpu) {
    if (current->abi == GUEST_ABI_AMD64)
        return false;

    addr_t ip;
    byte_t opcode;
    byte_t modrm = 0;
    guest_addr_t segment_base;
    if (!i386_gpf_decode_prefix_and_opcode(cpu, &ip, &opcode, &segment_base))
        return false;

    bool is_call = false;
    switch (opcode) {
        case 0xe8:
            is_call = true;
            break;
        case 0xff:
            if (!i386_gpf_fetch_u8(&ip, &modrm))
                return false;
            is_call = ((modrm >> 3) & 7) == 2;
            break;
        default:
            return false;
    }
    if (!is_call)
        return false;

    guest_addr_t push_addr = cpu->esp - 4;
    if (!i386_gpf_addr_needs_page_fault(push_addr, MEM_WRITE))
        return false;
    cpu->trapno = INT_PF;
    cpu->segfault_addr = push_addr;
    cpu->segfault_was_write = true;
    handle_page_fault_interrupt(cpu);
    return true;
}

static bool handle_i386_stack_store_gpf(struct cpu_state *cpu) {
    if (current->abi == GUEST_ABI_AMD64)
        return false;

    byte_t opcode;
    byte_t modrm;
    byte_t sib;
    if (user_get(cpu->eip, opcode) || user_get(cpu->eip + 1, modrm) || user_get(cpu->eip + 2, sib))
        return false;

    // Detect `mov [esp], r32` style faults. If the stack page itself is the
    // real problem, report it as a write fault on ESP instead of a generic GPF
    // at EIP.
    if (opcode != 0x89 || (modrm & 0xc7) != 0x04 || sib != 0x24)
        return false;

    read_lock(&current->mem->lock);
    void *ptr = mem_ptr(current->mem, cpu->esp, MEM_WRITE);
    int segv_code = ptr == NULL ? mem_segv_reason(current->mem, cpu->esp) : 0;
    read_unlock(&current->mem->lock);

    if (ptr != NULL)
        return false;

    cpu->trapno = INT_PF;
    cpu->segfault_addr = cpu->esp;
    cpu->segfault_was_write = true;
    struct siginfo_ info = {
        .code = segv_code,
        .fault.addr = cpu->esp,
    };
    deliver_signal(current, SIGSEGV_, info);
    return true;
}

static int amd64_nop_instruction_len(guest_addr_t ip) {
    byte_t bytes[16];
    for (size_t i = 0; i < sizeof(bytes); i++) {
        if (user_get(ip + i, bytes[i]))
            return 0;
    }

    int i = 0;
    while (i < (int) sizeof(bytes) && (bytes[i] == 0x66 || bytes[i] == 0x2e || bytes[i] == 0x3e))
        i++;
    if (i >= (int) sizeof(bytes))
        return 0;

    if (bytes[i] == 0x90)
        return i + 1;

    if (i + 2 >= (int) sizeof(bytes) || bytes[i] != 0x0f || bytes[i + 1] != 0x1f)
        return 0;
    i += 2;

    byte_t modrm = bytes[i++];
    if (((modrm >> 3) & 7) != 0)
        return 0;

    int mod = modrm >> 6;
    int rm = modrm & 7;
    bool has_sib = mod != 3 && rm == 4;
    int disp_len = 0;

    if (has_sib) {
        byte_t sib = bytes[i++];
        int base = sib & 7;
        if (mod == 0 && base == 5)
            disp_len = 4;
    } else if (mod == 0 && rm == 5) {
        disp_len = 4;
    }

    if (mod == 1)
        disp_len = 1;
    else if (mod == 2)
        disp_len = 4;

    if (i + disp_len > (int) sizeof(bytes))
        return 0;
    return i + disp_len;
}


// Name the file/region backing a guest address, for fault diagnosis: tells
// whether a faulting PC lives in a mapped file (libc/node .text) vs an
// anonymous region (V8's own JIT-generated code), and the file offset so the
// exact instruction can be disassembled from the on-disk binary.
//
// The page-table read has to be under the mem lock. A leaf is immortal once
// allocated, but the `struct data` it points at is not: a sibling thread's
// munmap drops the last refcount and free()s it in pt_unmap_always_unlocked
// (emu/memory.c), so the lockless pt->data->{name,fd,file_offset} reads this
// used to do were a use-after-free on a path any guest can reach by faulting.
// A fault in one thread says nothing about what its siblings are doing to the
// address space at that instant; a dull single-threaded guest was measured
// freeing 267-457 of these per second.
//
// The path lookup must NOT be under that lock. generic_getpath on a fakefs
// root takes the fakefs metadata lock and runs a SQLite query (fs/fake.c,
// fakefs_getpath), and holding an address-space lock across filesystem work
// that can block on another guest thread is a shape this codebase has already
// been bitten by. So take a counted reference to the fd while the lock is
// held and resolve the path after dropping it. Plain fd_retain, not
// fd_retain_if_live: the data struct owns a reference of its own (kernel/mmap.c
// stores `fd_retain(fd)`) and the read lock keeps the data struct alive, so
// the refcount cannot already have reached zero here.
//
// Dropping that reference again at the end can be the LAST one: a sibling that
// unmapped the region while we were printing has already handed the data
// struct's own reference to mem->deferred_fds (pt_unmap_always_unlocked, in
// emu/memory.c) and mem_write_unlock_with_pokes has drained it. So ->close can
// run from inside a fatal fault report, and for a FUSE-backed mapping that is
// a cache writeback plus a FLUSH the daemon has to answer (fusefs_close in
// fs/fuse.c) -- a round trip to another guest process, in the middle of
// printing a crash. That is acceptable here only because no lock is held at
// that point: the mem read lock is released above, and the whole report runs
// from handle_interrupt, which task_run_current (kernel/task.c) calls after
// read_unlocking the address space. Holding nothing is exactly the condition
// mem_defer_fd_close exists to buy for the munmap path, where the write lock
// IS held (see sys_munmap_guest in kernel/mmap.c).
static void dump_addr_backing(const char *label, guest_addr_t addr) {
    struct mem *mem = current != NULL ? current->mem : NULL;
    if (mem == NULL)
        return;

    char path[MAX_PATH] = "";
    struct fd *path_fd = NULL;
    bool mapped = false;
    bool anonymous = false;
    unsigned flags = 0;
    size_t data_off = 0;
    size_t file_off = 0;

    mem_read_lock_quiesce_aware(mem);
    struct pt_entry *pt = mem_pt(mem, PAGE(addr));
    if (pt != NULL && pt->data != NULL) {
        struct data *data = pt->data;
        mapped = true;
        anonymous = data->fd == NULL && data->name == NULL;
        flags = pt->flags;
        data_off = pt_offset(pt);
        file_off = data->file_offset;
        if (data->name != NULL) {
            // The characters outlive the struct (data->name is only ever set
            // to a literal -- kernel/exec.c's "[vdso]" and "[vvar]"), but the
            // pointer to them lives in the struct, so it is read here.
            strncpy(path, data->name, sizeof(path) - 1);
        } else if (data->fd != NULL) {
            path_fd = fd_retain(data->fd);
        }
    }
    mem_read_unlock_quiesce_aware(mem);

    if (!mapped) {
        printk("%s %#llx: unmapped\n", label, (unsigned long long) addr);
        return;
    }
    if (path_fd != NULL) {
        generic_getpath(path_fd, path);
        fd_close(path_fd);
    }
    // file_offset is the region's offset at its first page; add the address's
    // distance into this page's mapping via pt_offset(pt) (offset within data).
    printk("%s %#llx: %s%s flags=%#x data_off=%zu file_off=%zu\n",
           label, (unsigned long long) addr,
           path[0] ? path : "[anon]",
           anonymous ? " (anonymous/JIT)" : "",
           flags, data_off, file_off);
}

static void dump_opcode_window(guest_addr_t ip) {
    const int before = 4;
    const int after = 12;

    printk("opcode window around %#llx: ", (unsigned long long) ip);
    for (int i = -before; i < after; i++) {
        uint8_t b;
        guest_addr_t addr = ip + i;
        if (i == 0)
            printk("[");
        if (user_get(addr, b))
            printk("??");
        else
            printk("%02x", b);
        if (i == 0)
            printk("]");
        else
            printk(" ");
    }
    printk("\n");
}

static void dump_guest_byte_window(const char *label, guest_addr_t addr) {
    const int before = 8;
    const int after = 8;

    printk("%s around %#llx: ", label, (unsigned long long) addr);
    for (int i = -before; i < after; i++) {
        uint8_t b;
        guest_addr_t byte_addr = addr + i;
        if (i == 0)
            printk("[");
        if (user_get(byte_addr, b))
            printk("??");
        else
            printk("%02x", b);
        if (i == 0)
            printk("]");
        else
            printk(" ");
    }
    printk("\n");
}

static bool amd64_hlt_is_zero_sentinel_trap(guest_addr_t ip) {
    static const uint8_t pattern[] = {0xf4, 0x80, 0x3f, 0x00, 0x74, 0x01, 0xf4};
    uint8_t bytes[sizeof(pattern)];

    for (size_t i = 0; i < sizeof(bytes); i++) {
        if (user_get(ip + i, bytes[i]))
            return false;
    }
    return memcmp(bytes, pattern, sizeof(pattern)) == 0;
}

static void dump_amd64_regs(const struct cpu_state *cpu) {
    printk("amd64 regs: rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx\n",
           (unsigned long long) cpu->amd64_regs[amd64_rax],
           (unsigned long long) cpu->amd64_regs[amd64_rbx],
           (unsigned long long) cpu->amd64_regs[amd64_rcx],
           (unsigned long long) cpu->amd64_regs[amd64_rdx],
           (unsigned long long) cpu->amd64_regs[amd64_rsi],
           (unsigned long long) cpu->amd64_regs[amd64_rdi]);
    printk("amd64 regs: rbp=%#llx rsp=%#llx r8=%#llx r9=%#llx r10=%#llx r11=%#llx\n",
           (unsigned long long) cpu->amd64_regs[amd64_rbp],
           (unsigned long long) cpu->amd64_regs[amd64_rsp],
           (unsigned long long) cpu->amd64_regs[amd64_r8],
           (unsigned long long) cpu->amd64_regs[amd64_r9],
           (unsigned long long) cpu->amd64_regs[amd64_r10],
           (unsigned long long) cpu->amd64_regs[amd64_r11]);
    printk("amd64 regs: r12=%#llx r13=%#llx r14=%#llx r15=%#llx rip=%#llx\n",
           (unsigned long long) cpu->amd64_regs[amd64_r12],
           (unsigned long long) cpu->amd64_regs[amd64_r13],
           (unsigned long long) cpu->amd64_regs[amd64_r14],
           (unsigned long long) cpu->amd64_regs[amd64_r15],
           (unsigned long long) cpu->amd64_rip);
    printk("amd64 flags: eflags=%#x zf=%u cf=%u of=%u sf=%u pf=%u df=%u af_ops=%u\n",
           cpu->eflags,
           cpu->zf ? 1u : 0u,
           cpu->cf ? 1u : 0u,
           cpu->of ? 1u : 0u,
           cpu->sf ? 1u : 0u,
           cpu->pf ? 1u : 0u,
           cpu->df ? 1u : 0u,
           cpu->af_ops);
}

static void dump_amd64_hlt_tls_state(const struct cpu_state *cpu) {
    qword_t fs_base = cpu->tls_ptr;
    qword_t fs_self = 0;
    qword_t fs_dtv = 0;
    int self_fault = fs_base == 0 ? 1 : user_get(fs_base, fs_self);
    int dtv_fault = fs_base == 0 ? 1 : user_get(fs_base + 8, fs_dtv);

    printk("amd64 hlt tls: fsbase=%#llx rax=%#llx rbp=%#llx fs:[0]=",
           (unsigned long long) fs_base,
           (unsigned long long) cpu->amd64_regs[amd64_rax],
           (unsigned long long) cpu->amd64_regs[amd64_rbp]);
    if (self_fault)
        printk("??");
    else
        printk("%#llx", (unsigned long long) fs_self);
    printk(" fs:[8]=");
    if (dtv_fault)
        printk("??");
    else
        printk("%#llx", (unsigned long long) fs_dtv);
    printk("\n");
}

static void dump_amd64_hlt_zero_sentinel_state(const struct cpu_state *cpu) {
    guest_addr_t r8 = cpu->amd64_regs[amd64_r8];
    guest_addr_t rdi = cpu->amd64_regs[amd64_rdi];
    uint8_t r8_byte = 0;
    uint8_t rdi_byte = 0;
    int r8_fault = user_get(r8, r8_byte);
    int rdi_fault = user_get(rdi, rdi_byte);

    printk("amd64 hlt zero-sentinel: r8=%#llx byte=",
           (unsigned long long) r8);
    if (r8_fault)
        printk("??");
    else
        printk("%02x", r8_byte);
    printk(" rdi=%#llx byte=",
           (unsigned long long) rdi);
    if (rdi_fault)
        printk("??");
    else
        printk("%02x", rdi_byte);
    printk("\n");

    dump_guest_byte_window("amd64 hlt r8 window", r8);
    dump_guest_byte_window("amd64 hlt rdi window", rdi);
}

struct amd64_trap_rex_prefix {
    bool present;
    bool w;
    bool r;
    bool x;
    bool b;
};

struct amd64_trap_modrm {
    bool is_reg;
    uint8_t reg;
    uint8_t rm;
    bool has_base;
    uint8_t base;
    bool has_index;
    uint8_t index;
    uint8_t scale;
    bool rip_relative;
    int32_t disp;
};

static inline void amd64_trap_sync_legacy_regs(struct cpu_state *cpu) {
    cpu->eax = (dword_t) cpu->amd64_regs[amd64_rax];
    cpu->ecx = (dword_t) cpu->amd64_regs[amd64_rcx];
    cpu->edx = (dword_t) cpu->amd64_regs[amd64_rdx];
    cpu->ebx = (dword_t) cpu->amd64_regs[amd64_rbx];
    cpu->esp = (dword_t) cpu->amd64_regs[amd64_rsp];
    cpu->ebp = (dword_t) cpu->amd64_regs[amd64_rbp];
    cpu->esi = (dword_t) cpu->amd64_regs[amd64_rsi];
    cpu->edi = (dword_t) cpu->amd64_regs[amd64_rdi];
    cpu->eip = (dword_t) cpu->amd64_rip;
}

static inline qword_t amd64_trap_mask(unsigned size) {
    switch (size) {
    case 8: return 0xff;
    case 16: return 0xffff;
    case 32: return 0xffffffffu;
    case 64: return ~0ull;
    default: return 0;
    }
}

static inline qword_t amd64_trap_sign_bit(unsigned size) {
    return 1ull << (size - 1);
}

static inline qword_t amd64_trap_trunc(qword_t value, unsigned size) {
    return value & amd64_trap_mask(size);
}

static inline bool amd64_trap_guest_addr_ok(qword_t guest_addr, unsigned size, guest_addr_t *addr_out) {
    if (!guest_abi_range_valid(GUEST_ABI_AMD64, guest_addr, size))
        return false;
    *addr_out = guest_addr;
    return true;
}

static inline qword_t amd64_trap_reg_get(const struct cpu_state *cpu, unsigned reg, unsigned size) {
    qword_t value = cpu->amd64_regs[reg & 0xf];
    switch (size) {
    case 8: return value & 0xff;
    case 16: return value & 0xffff;
    case 32: return (uint32_t) value;
    case 64: return value;
    default: return value;
    }
}

static inline void amd64_trap_reg_set(struct cpu_state *cpu, unsigned reg, unsigned size, qword_t value) {
    reg &= 0xf;
    switch (size) {
    case 8:
        cpu->amd64_regs[reg] = (cpu->amd64_regs[reg] & ~0xffull) | (value & 0xff);
        break;
    case 16:
        cpu->amd64_regs[reg] = (cpu->amd64_regs[reg] & ~0xffffull) | (value & 0xffff);
        break;
    case 32:
        cpu->amd64_regs[reg] = (uint32_t) value;
        break;
    case 64:
        cpu->amd64_regs[reg] = value;
        break;
    default:
        break;
    }
}

static inline void amd64_trap_set_add_flags(struct cpu_state *cpu, qword_t lhs, qword_t rhs, qword_t result, unsigned size) {
    qword_t mask = amd64_trap_mask(size);
    qword_t lhs_masked = amd64_trap_trunc(lhs, size);
    qword_t rhs_masked = amd64_trap_trunc(rhs, size);
    qword_t res_masked = amd64_trap_trunc(result, size);
    cpu->cf = size == 64 ? res_masked < lhs_masked : ((lhs_masked + rhs_masked) & ~mask) != 0;
    cpu->of = ((~(lhs_masked ^ rhs_masked) & (lhs_masked ^ res_masked)) & amd64_trap_sign_bit(size)) != 0;
    cpu->af = ((lhs_masked ^ rhs_masked ^ res_masked) >> 4) & 1;
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & amd64_trap_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static bool amd64_trap_fetch_u8(guest_addr_t *ip, byte_t *out) {
    if (user_get(*ip, *out))
        return false;
    (*ip)++;
    return true;
}

static bool amd64_trap_fetch_i8(guest_addr_t *ip, int8_t *out) {
    return amd64_trap_fetch_u8(ip, (byte_t *) out);
}

static bool amd64_trap_fetch_i32(guest_addr_t *ip, int32_t *out) {
    if (user_get(*ip, *out))
        return false;
    *ip += sizeof(*out);
    return true;
}

static bool amd64_trap_mem_read(qword_t guest_addr, unsigned size, qword_t *value) {
    guest_addr_t addr;
    if (!amd64_trap_guest_addr_ok(guest_addr, size, &addr))
        return false;
    switch (size) {
    case 8: {
        uint8_t tmp;
        if (user_get(addr, tmp))
            return false;
        *value = tmp;
        return true;
    }
    case 16: {
        uint16_t tmp;
        if (user_get(addr, tmp))
            return false;
        *value = tmp;
        return true;
    }
    case 32: {
        uint32_t tmp;
        if (user_get(addr, tmp))
            return false;
        *value = tmp;
        return true;
    }
    case 64: {
        uint64_t tmp;
        if (user_get(addr, tmp))
            return false;
        *value = tmp;
        return true;
    }
    default:
        return false;
    }
}

static bool amd64_trap_mem_write(qword_t guest_addr, unsigned size, qword_t value) {
    guest_addr_t addr;
    if (!amd64_trap_guest_addr_ok(guest_addr, size, &addr))
        return false;
    switch (size) {
    case 8: {
        uint8_t tmp = value;
        return user_put(addr, tmp) == 0;
    }
    case 16: {
        uint16_t tmp = value;
        return user_put(addr, tmp) == 0;
    }
    case 32: {
        uint32_t tmp = value;
        return user_put(addr, tmp) == 0;
    }
    case 64: {
        uint64_t tmp = value;
        return user_put(addr, tmp) == 0;
    }
    default:
        return false;
    }
}

static bool amd64_trap_decode_modrm(guest_addr_t *ip, struct amd64_trap_rex_prefix rex, struct amd64_trap_modrm *modrm) {
    byte_t modrm_byte;
    if (!amd64_trap_fetch_u8(ip, &modrm_byte))
        return false;

    unsigned mod = modrm_byte >> 6;
    modrm->reg = ((modrm_byte >> 3) & 7) | (rex.r ? 8 : 0);
    modrm->rm = (modrm_byte & 7) | (rex.b ? 8 : 0);
    modrm->is_reg = mod == 3;
    modrm->has_base = false;
    modrm->has_index = false;
    modrm->rip_relative = false;
    modrm->disp = 0;
    modrm->scale = 0;

    if (modrm->is_reg)
        return true;

    unsigned rm_low = modrm_byte & 7;
    if (rm_low == 4) {
        byte_t sib;
        if (!amd64_trap_fetch_u8(ip, &sib))
            return false;
        unsigned base_low = sib & 7;
        unsigned index_low = (sib >> 3) & 7;
        modrm->scale = sib >> 6;
        // In 64-bit mode, SIB index 100 means "no index" only when REX.X is clear.
        if (index_low != 4 || rex.x) {
            modrm->has_index = true;
            modrm->index = index_low | (rex.x ? 8 : 0);
        }
        if (mod == 0 && base_low == 5) {
            modrm->has_base = false;
        } else {
            modrm->has_base = true;
            modrm->base = base_low | (rex.b ? 8 : 0);
        }
    } else if (mod == 0 && rm_low == 5) {
        modrm->rip_relative = true;
    } else {
        modrm->has_base = true;
        modrm->base = modrm->rm;
    }

    if (mod == 1) {
        int8_t disp8;
        if (!amd64_trap_fetch_i8(ip, &disp8))
            return false;
        modrm->disp = disp8;
    } else if (mod == 2 || (mod == 0 && (rm_low == 5 || (rm_low == 4 && !modrm->has_base)))) {
        int32_t disp32;
        if (!amd64_trap_fetch_i32(ip, &disp32))
            return false;
        modrm->disp = disp32;
    }
    return true;
}

static qword_t amd64_trap_effective_addr(struct cpu_state *cpu, const struct amd64_trap_modrm *modrm, enum amd64_seg seg_prefix, guest_addr_t rip_after_modrm) {
    qword_t addr = (qword_t) (sqword_t) modrm->disp;
    if (modrm->rip_relative)
        addr += rip_after_modrm;
    if (modrm->has_base)
        addr += cpu->amd64_regs[modrm->base];
    if (modrm->has_index)
        addr += cpu->amd64_regs[modrm->index] << modrm->scale;
    addr += amd64_seg_base(cpu, seg_prefix);
    return addr;
}

static bool amd64_trap_read_rm(struct cpu_state *cpu, const struct amd64_trap_modrm *modrm, enum amd64_seg seg_prefix, guest_addr_t rip_after_modrm, unsigned size, qword_t *value) {
    if (modrm->is_reg) {
        *value = amd64_trap_reg_get(cpu, modrm->rm, size);
        return true;
    }
    return amd64_trap_mem_read(amd64_trap_effective_addr(cpu, modrm, seg_prefix, rip_after_modrm), size, value);
}

static bool amd64_trap_write_rm(struct cpu_state *cpu, const struct amd64_trap_modrm *modrm, enum amd64_seg seg_prefix, guest_addr_t rip_after_modrm, unsigned size, qword_t value) {
    if (modrm->is_reg) {
        amd64_trap_reg_set(cpu, modrm->rm, size, value);
        return true;
    }
    return amd64_trap_mem_write(amd64_trap_effective_addr(cpu, modrm, seg_prefix, rip_after_modrm), size, value);
}

static bool amd64_trap_read_xmm_rm(struct cpu_state *cpu, const struct amd64_trap_modrm *modrm, enum amd64_seg seg_prefix,
        guest_addr_t rip_after_modrm, union xmm_reg *value) {
    if (modrm->is_reg) {
        *value = cpu->xmm[modrm->rm & 0xf];
        return true;
    }

    guest_addr_t addr;
    if (!amd64_trap_guest_addr_ok(amd64_trap_effective_addr(cpu, modrm, seg_prefix, rip_after_modrm), sizeof(*value), &addr))
        return false;
    return user_read(addr, value, sizeof(*value)) == 0;
}

static bool amd64_try_emulate_sse2_packed_integer(guest_addr_t ip, struct cpu_state *cpu) {
    struct amd64_trap_rex_prefix rex = {};
    bool operand_size_prefix = false;
    enum amd64_seg seg_prefix = AMD64_SEG_NONE;
    byte_t opcode;
    guest_addr_t decode_ip = ip;

    while (true) {
        if (!amd64_trap_fetch_u8(&decode_ip, &opcode))
            return false;
        if (opcode == 0x66) {
            operand_size_prefix = true;
            continue;
        }
        if (opcode == 0x2e || opcode == 0x3e) {
            continue;
        }
        if (opcode == 0x67) {
            continue;
        }
        if (opcode == 0x64) {
            seg_prefix = AMD64_SEG_FS;
            continue;
        }
        if (opcode == 0x65) {
            seg_prefix = AMD64_SEG_GS;
            continue;
        }
        if (opcode >= 0x40 && opcode <= 0x4f) {
            rex.present = true;
            rex.w = (opcode & 0x8) != 0;
            rex.r = (opcode & 0x4) != 0;
            rex.x = (opcode & 0x2) != 0;
            rex.b = (opcode & 0x1) != 0;
            continue;
        }
        break;
    }

    if (opcode != 0x0f)
        return false;
    if (!amd64_trap_fetch_u8(&decode_ip, &opcode))
        return false;

    // 66 0F D4/F4/F5 = paddq / pmuludq / pmaddwd (xmm); no-prefix 0F F5 =
    // pmaddwd (mmx). These are emulated here in the #UD handler rather than the
    // JIT bridge: the bridge cannot do the xmm paddq/pmuludq forms, and bridging
    // MMX pmaddwd trips a JIT block-chaining bug (the instruction *after* it
    // faults though its next_ip is correct). The #UD path advances rip one
    // instruction at a time, so it is immune -- the same reason paddq/pmuludq
    // already live here.
    struct amd64_trap_modrm modrm;
    if (operand_size_prefix) {
        if (opcode != 0xd4 && opcode != 0xf4 && opcode != 0xf5)
            return false;
        if (!amd64_trap_decode_modrm(&decode_ip, rex, &modrm))
            return false;
        union xmm_reg src;
        if (!amd64_trap_read_xmm_rm(cpu, &modrm, seg_prefix, decode_ip, &src))
            return false;
        union xmm_reg *dst = &cpu->xmm[modrm.reg & 0xf];
        switch (opcode) {
        case 0xd4: // PADDQ xmm, xmm/m128
            dst->qw[0] += src.qw[0];
            dst->qw[1] += src.qw[1];
            break;
        case 0xf4: // PMULUDQ xmm, xmm/m128
            dst->qw[0] = (uint64_t) dst->u32[0] * src.u32[0];
            dst->qw[1] = (uint64_t) dst->u32[2] * src.u32[2];
            break;
        case 0xf5: // PMADDWD xmm, xmm/m128
            vec_madd_d128(NULL, &src, dst);
            break;
        }
    } else {
        if (opcode != 0xf5) // no-prefix: only MMX pmaddwd is handled here
            return false;
        if (!amd64_trap_decode_modrm(&decode_ip, rex, &modrm))
            return false;
        if (modrm.reg >= 8 || (modrm.is_reg && modrm.rm >= 8))
            return false; // mm[] has 8 entries; reject an invalid MMX encoding (-> #UD)
        union mm_reg src_mm;
        if (modrm.is_reg) {
            src_mm = CPU_MMX(cpu, modrm.rm & 7);
        } else {
            qword_t v;
            if (!amd64_trap_read_rm(cpu, &modrm, seg_prefix, decode_ip, 64, &v))
                return false;
            src_mm.qw = v;
        }
        vec_madd_d64(NULL, &src_mm, &CPU_MMX(cpu, modrm.reg & 7));
    }

    cpu->amd64_rip = decode_ip;
    amd64_trap_sync_legacy_regs(cpu);
    return true;
}

static bool amd64_try_emulate_add(guest_addr_t ip, struct cpu_state *cpu) {
    struct amd64_trap_rex_prefix rex = {};
    bool operand_size_prefix = false;
    enum amd64_seg seg_prefix = AMD64_SEG_NONE;
    byte_t opcode;
    guest_addr_t decode_ip = ip;

    while (true) {
        if (!amd64_trap_fetch_u8(&decode_ip, &opcode))
            return false;
        if (opcode == 0x66) {
            operand_size_prefix = true;
            continue;
        }
        if (opcode == 0x2e || opcode == 0x3e) {
            continue;
        }
        if (opcode == 0x67) {
            continue;
        }
        if (opcode == 0x64) {
            seg_prefix = AMD64_SEG_FS;
            continue;
        }
        if (opcode == 0x65) {
            seg_prefix = AMD64_SEG_GS;
            continue;
        }
        if (opcode >= 0x40 && opcode <= 0x4f) {
            rex.present = true;
            rex.w = (opcode & 0x8) != 0;
            rex.r = (opcode & 0x4) != 0;
            rex.x = (opcode & 0x2) != 0;
            rex.b = (opcode & 0x1) != 0;
            continue;
        }
        break;
    }

    if (opcode != 0x01)
        return false;

    unsigned op_size = rex.w ? 64 : (operand_size_prefix ? 16 : 32);
    struct amd64_trap_modrm modrm;
    if (!amd64_trap_decode_modrm(&decode_ip, rex, &modrm))
        return false;

    qword_t lhs, rhs, result;
    if (!amd64_trap_read_rm(cpu, &modrm, seg_prefix, decode_ip, op_size, &lhs))
        return false;
    rhs = amd64_trap_reg_get(cpu, modrm.reg, op_size);
    result = amd64_trap_trunc(lhs + rhs, op_size);
    if (!amd64_trap_write_rm(cpu, &modrm, seg_prefix, decode_ip, op_size, result))
        return false;

    amd64_trap_set_add_flags(cpu, lhs, rhs, result, op_size);
    cpu->amd64_rip = decode_ip;
    amd64_trap_sync_legacy_regs(cpu);
    return true;
}

void handle_illegal_instruction_interrupt(struct cpu_state *cpu) {
    guest_addr_t ip = current_fault_ip(cpu);
    if (current->abi == GUEST_ABI_AMD64) {
        int nop_len = amd64_nop_instruction_len(ip);
        if (nop_len > 0) {
            cpu->amd64_rip = ip + nop_len;
            amd64_trap_sync_legacy_regs(cpu);
            return;
        }
        if (amd64_try_emulate_add(ip, cpu))
            return;
        if (amd64_try_emulate_sse2_packed_integer(ip, cpu))
            return;
    }

    if (guest_fault_reported(SIGILL_)) {
        printk("ERROR: %d(%s) [%s] illegal instruction at %#llx: ",
               current->pid, current->comm, guest_abi_desc(current->abi).name, (unsigned long long) ip);
        for (int i = 0; i < 8; i++) {
            uint8_t b;
            if (user_get(ip + i, b))
                break;
            printk("%02x ", b);
        }
        printk("\n");
        dump_opcode_window(ip);
        if (current->abi == GUEST_ABI_PPC64)
            dump_ppc64_regs(cpu);
        if (current->abi == GUEST_ABI_AMD64) {
            dump_amd64_regs(cpu);
            dump_amd64_cc1_trace(cpu);
            dump_amd64_cc1_jit_trace(cpu);
        }
        record_guest_fault_event("illegal-instruction", cpu, current_fault_ip(cpu), false);
        dump_stack(8);
    }
    // x86 Linux reports #UD as ILL_ILLOPN (handle_invalid_op), for 32- and
    // 64-bit tasks alike; arm64 and riscv64 report an undefined instruction as
    // ILL_ILLOPC.
    struct siginfo_ info = {
        .code = current->abi == GUEST_ABI_AMD64 || current->abi == GUEST_ABI_I386 ?
            ILL_ILLOPN_ : ILL_ILLOPC_,
        .fault.addr = current_fault_ip(cpu),
    };
    deliver_signal(current, SIGILL_, info);
}

static void handle_bus_interrupt(struct cpu_state *cpu) {
    // A host bad-access (SIGBUS) taken by the JIT on a file-backed guest mapping
    // whose backing shrank (ftruncate under a live mmap), reverse-mapped to the
    // guest fault address by jit_translate_host_fault(). Unlike a page fault the
    // guest page is validly mapped in iSH's page table, so there is nothing for
    // mem_ptr_fault to resolve -- deliver a guest SIGBUS directly, matching
    // Linux (accessing a truncated page of a file mapping => SIGBUS/BUS_ADRERR).
    if (guest_fault_reported(SIGBUS_)) {
        printk("ERROR: %d(%s) [%s] SIGBUS on %#llx at %#llx (file-backed mmap truncated)\n",
               current->pid, current->comm, guest_abi_desc(current->abi).name,
               (unsigned long long) cpu->segfault_addr,
               (unsigned long long) current_fault_ip(cpu));
        record_guest_fault_event("bus-error", cpu, cpu->segfault_addr, cpu->segfault_was_write);
    }
    struct siginfo_ info = {
        .code = BUS_ADRERR_,
        .fault.addr = cpu->segfault_addr,
    };
    deliver_signal(current, SIGBUS_, info);
}

// A misaligned atomic (INT_ALIGN): Linux's alignment fault, SIGBUS with
// BUS_ADRALN at the address.
static void handle_alignment_interrupt(struct cpu_state *cpu) {
    if (guest_fault_reported(SIGBUS_)) {
        printk("ERROR: %d(%s) [%s] alignment fault on %#llx at %#llx\n",
               current->pid, current->comm, guest_abi_desc(current->abi).name,
               (unsigned long long) cpu->segfault_addr,
               (unsigned long long) current_fault_ip(cpu));
        record_guest_fault_event("alignment", cpu, cpu->segfault_addr, cpu->segfault_was_write);
    }
    struct siginfo_ info = {
        .code = BUS_ADRALN_,
        .fault.addr = cpu->segfault_addr,
    };
    deliver_signal(current, SIGBUS_, info);
}

static void handle_arithmetic_interrupt(struct cpu_state *cpu) {
    if (guest_fault_reported(SIGFPE_)) {
        printk("ERROR: %d(%s) [%s] arithmetic fault at 0x%x\n",
               current->pid, current->comm, guest_abi_desc(current->abi).name, cpu->eip);
        dump_stack(8);
    }
    // #DE is vector 0: the frame's REG_TRAPNO, which was whatever trap came
    // before it.
    cpu->trapno = INT_DIV;
    struct siginfo_ info = {
        .code = FPE_INTDIV_,
        .fault.addr = current_fault_ip(cpu),
    };
    deliver_signal(current, SIGFPE_, info);
}

// #MF (math_error -> fpu__exception_code): the first of swd & ~cwd's IE
// (the stack faults too), ZE, OE, DE or UE, and PE, as SIGFPE at the waiting
// instruction, trap 16, error 0. Nothing unmasked is a spurious #MF, and
// Linux sends nothing for it.
static void handle_x87_math_interrupt(struct cpu_state *cpu) {
    unsigned err = cpu->fsw & ~cpu->fcw;
    int code;
    if (err & 0x001)
        code = FPE_FLTINV_;
    else if (err & 0x004)
        code = FPE_FLTDIV_;
    else if (err & 0x008)
        code = FPE_FLTOVF_;
    else if (err & 0x012)
        code = FPE_FLTUND_;
    else if (err & 0x020)
        code = FPE_FLTRES_;
    else
        return;
    cpu->trapno = INT_MF;
    deliver_signal(current, SIGFPE_, (struct siginfo_) {
        .code = code,
        .fault.addr = current_fault_ip(cpu),
    });
}

// #XM, the same for an SSE or AVX instruction (fpu__exception_code): what
// MXCSR holds and does not mask, at the instruction, which has not run.
static void handle_simd_math_interrupt(struct cpu_state *cpu) {
    if (current->abi == GUEST_ABI_PPC64) {
        // Linux's __parse_fpscr: the first of these recorded and enabled
        dword_t on = cpu->ppc64_fpscr >> 22 & cpu->ppc64_fpscr;
        deliver_signal(current, SIGFPE_, (struct siginfo_) {
            .code = on & 0x80 ? FPE_FLTINV_ :
                on & 0x40 ? FPE_FLTOVF_ :
                on & 0x20 ? FPE_FLTUND_ :
                on & 0x10 ? FPE_FLTDIV_ : FPE_FLTRES_,
            .fault.addr = cpu->ppc64_pc,
        });
        return;
    }
    unsigned err = cpu->mxcsr & ~(cpu->mxcsr >> 7);
    int code = err & 0x001 ? FPE_FLTINV_ :
        err & 0x004 ? FPE_FLTDIV_ :
        err & 0x008 ? FPE_FLTOVF_ :
        err & 0x012 ? FPE_FLTUND_ : FPE_FLTRES_;
    cpu->trapno = INT_XM;
    deliver_signal(current, SIGFPE_, (struct siginfo_) {
        .code = code,
        .fault.addr = current_fault_ip(cpu),
    });
}

static void handle_privileged_instruction_interrupt(struct cpu_state *cpu) {
    cpu->trapno = INT_GPF;
    handle_general_protection_interrupt(cpu, 0);
}

// `int $4` (CD 04), whose gate user mode may use: #OF, a trap. Linux sends
// SIGSEGV with force_sig -- si_code SI_KERNEL, no address -- REG_TRAPNO 4
// and REG_ERR 0, reported after the instruction (camd, -m32 and -m64). It
// used to reach the unhandled-interrupt exit.
static void handle_overflow_interrupt(struct cpu_state *cpu) {
    cpu->trapno = INT_OVERFLOW;
    deliver_signal(current, SIGSEGV_, (struct siginfo_) {
        .sig = SIGSEGV_,
        .code = SI_KERNEL_,
    });
}

void handle_timer_interrupt(__attribute__((unused)) struct cpu_state *cpu) {
    // task_run_current released mem->lock at kernel/task.c:918 before calling
    // handle_interrupt at :921, so this is the one point during guest execution
    // where the thread holds no mem lock and may reclaim or block. A guest
    // committing memory faster than the pager can reclaim it gets poked from
    // tlb_handle_miss and lands here to pay for it.
    mem_fault_backpressure();
}
