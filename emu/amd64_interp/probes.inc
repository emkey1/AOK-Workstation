// Part of emu/amd64_interp.c, which #includes it here: the debugging probes the
// AMD64_*_TRACE switches turn on, and the dumps they write. Not compiled on its
// own: kept in amd64_interp.c's translation unit, whose static helpers inline
// into the interpreter's hot path.

static unsigned amd64_cc1_slot_probe_count;
static unsigned amd64_cc1_cmp_probe_count;
static unsigned amd64_cc1_je_probe_count;
static unsigned amd64_cc1_va_list_branch_probe_count;
static unsigned amd64_cc1_slot_write_probe_count;
static unsigned amd64_cc1_va_list_init_probe_count;
static unsigned amd64_cc1_xfer_probe_count;
static unsigned amd64_bash_cond_probe_count;

#define AMD64_CC1_NULL_SLOT_ADDR 0x2e416f0ull
#define AMD64_CC1_CMP_GLOBAL_ADDR 0x2e403a0ull
#define AMD64_CC1_SYSV_SLOT_ADDR 0x2e416f8ull
#define AMD64_CC1_ABI_FLAG_ADDR 0x2e6cbf0ull
#define AMD64_CC1_MS_VARIANT_ADDR 0x2e6cbccull
#define AMD64_CC1_VA_LIST_HOOK_RIP 0x11b1610ull
#define AMD64_CC1_VA_LIST_HOOK_JNE_RIP 0x11b1617ull
#define AMD64_CC1_VA_LIST_HOOK_FALLBACK_JMP_RIP 0x11b1620ull
#define AMD64_CC1_VA_LIST_COMPLEX_RIP 0x11b1628ull
#define AMD64_CC1_VA_LIST_GETTER_RIP 0x11b10d0ull
#define AMD64_CC1_VA_LIST_INIT_ENTRY_RIP 0x11b1704ull
#define AMD64_CC1_VA_LIST_INIT_SYSV_STORE_RIP 0x11b17dbull
#define AMD64_CC1_VA_LIST_INIT_ATTR_CALL_RIP 0x11b1817ull
#define AMD64_CC1_VA_LIST_INIT_ATTR_RET_RIP 0x11b181cull
#define AMD64_CC1_VA_LIST_INIT_MS_STORE_RIP 0x11b1823ull

#define AMD64_BASH_COND_UNEXP_RIP 0x20f50ull
#define AMD64_BASH_COND_BINOP_RIP 0x23967ull
#define AMD64_BASH_SYNTAXTAB_ADDR 0xbf540ull
#define AMD64_BASH_TOKEN_A_ADDR 0xc6bccull
#define AMD64_BASH_TOKEN_B_ADDR 0xc6bd0ull
#define AMD64_BASH_LINE_NUMBER_ADDR 0xc6ab4ull
#define AMD64_BASH_PARSER_STATE_ADDR 0xc6b2cull
#define AMD64_BASH_EXTENDED_GLOB_ADDR 0xcea9cull

static inline bool amd64_guest_addr_ok(qword_t guest_addr, unsigned size, guest_addr_t *addr_out);
static inline bool amd64_mem_read(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, void *out, unsigned size);

static bool amd64_trace_undefined_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_AMD64_UNDEFINED") != NULL ? 1 : 0;
    return enabled;
}

#define AMD64_CC1_TRACE_COUNT 64
struct amd64_cc1_trace {
    qword_t rip;
    qword_t rax;
    qword_t rbx;
    qword_t rcx;
    qword_t rdx;
    qword_t rsi;
    qword_t rdi;
    qword_t rsp;
    qword_t rbp;
    qword_t r8;
    qword_t r9;
    qword_t r12;
    uint8_t bytes[8];
    uint8_t byte_count;
};

static struct amd64_cc1_trace amd64_cc1_trace[AMD64_CC1_TRACE_COUNT];
static unsigned amd64_cc1_trace_next;
static pid_t_ amd64_cc1_trace_pid;

#define AMD64_AS_TRACE_COUNT 16384
struct amd64_as_trace {
    qword_t rip;
    qword_t rax;
    qword_t rbx;
    qword_t rcx;
    qword_t rdx;
    qword_t rsi;
    qword_t rdi;
    qword_t rsp;
    qword_t rbp;
    qword_t r8;
    qword_t r9;
    qword_t r12;
    uint8_t bytes[8];
    uint8_t byte_count;
};

static struct amd64_as_trace amd64_as_trace[AMD64_AS_TRACE_COUNT];
static unsigned amd64_as_trace_next;
static pid_t_ amd64_as_trace_pid;

#define AMD64_AS_EVENT_COUNT 128
#define AMD64_AS_RESET_DONE_RIP 0x7ffffdf67be1ull
#define AMD64_AS_STATE31_WRITE1_DONE_RIP 0x7ffffdf6bbbfull
#define AMD64_AS_STATE31_WRITE2_DONE_RIP 0x7ffffdf76c74ull
#define AMD64_AS_STATE31_CHECK_DONE_RIP 0x7ffffdf6f25bull
#define AMD64_AS_STATE31_ADDR 0x7ffffdfff8b1ull

enum amd64_as_event_kind {
    amd64_as_event_reset_done = 1,
    amd64_as_event_state31_write,
    amd64_as_event_state31_check,
};

struct amd64_as_event {
    qword_t rip;
    qword_t rax;
    qword_t rbx;
    qword_t rcx;
    qword_t rdx;
    qword_t rsi;
    qword_t rdi;
    qword_t r12;
    uint8_t state31;
    uint8_t kind;
};

static struct amd64_as_event amd64_as_events[AMD64_AS_EVENT_COUNT];
static unsigned amd64_as_event_next;
static pid_t_ amd64_as_event_pid;

enum amd64_as_suspect_kind {
    amd64_as_suspect_bt = 1,
    amd64_as_suspect_stack,
};

enum amd64_as_stack_op {
    amd64_as_stack_push = 1,
    amd64_as_stack_pop,
    amd64_as_stack_leave,
};

#define AMD64_AS_SUSPECT_COUNT 256
struct amd64_as_suspect {
    qword_t rip;
    qword_t lhs;
    qword_t value;
    qword_t addr;
    qword_t bit_index;
    qword_t bit;
    qword_t old_rsp;
    qword_t new_rsp;
    uint8_t kind;
    uint8_t op;
    uint8_t size;
    uint8_t aux;
};

static struct amd64_as_suspect amd64_as_suspects[AMD64_AS_SUSPECT_COUNT];
static unsigned amd64_as_suspect_next;
static pid_t_ amd64_as_suspect_pid;

#define AMD64_AS_FOCUS_COUNT 128
struct amd64_as_focus {
    qword_t rip;
    qword_t rax;
    qword_t rbx;
    qword_t rcx;
    qword_t rdx;
    qword_t rsi;
    qword_t rdi;
    qword_t rsp;
    qword_t rbp;
    qword_t r12;
};

static struct amd64_as_focus amd64_as_focus[AMD64_AS_FOCUS_COUNT];
static unsigned amd64_as_focus_next;
static pid_t_ amd64_as_focus_pid;
static pid_t_ amd64_as_template_probe_pid;
static qword_t amd64_as_template_probe_entry;
static qword_t amd64_as_template_probe_cmp;

enum amd64_as_state_region_kind {
    amd64_as_state_region_block = 1,
    amd64_as_state_region_desc,
};

#define AMD64_AS_STATE_WRITE_COUNT 256
struct amd64_as_state_write {
    qword_t rip;
    qword_t addr;
    qword_t value;
    qword_t region_base;
    qword_t snapshot_addr;
    uint8_t size;
    uint8_t region_kind;
    uint8_t region_index;
    uint8_t byte_count;
    uint8_t bytes[16];
};

static struct amd64_as_state_write amd64_as_state_writes[AMD64_AS_STATE_WRITE_COUNT];
static unsigned amd64_as_state_write_next;
static pid_t_ amd64_as_state_write_pid;

#define AMD64_AS_FOCUS_DISPATCH_RIP 0x7ffffdee87f8ull
#define AMD64_AS_FOCUS_CASE0_RIP 0x7ffffdee88ffull
#define AMD64_AS_FOCUS_SOURCE_BRANCH_RIP 0x7ffffdea6758ull
#define AMD64_AS_FOCUS_SOURCE_SET_RIP 0x7ffffdea6956ull
#define AMD64_AS_FOCUS_SOURCE_CHECK_RIP 0x7ffffdea6abeull
#define AMD64_AS_FOCUS_BUILD_RIP 0x7ffffdea6b57ull
#define AMD64_AS_FOCUS_TEMPLATE_MOFFS_RIP 0x7ffffdee9a9eull
#define AMD64_AS_FOCUS_TEMPLATE_MOFFS_CMP_RIP 0x7ffffdee9aa3ull
#define AMD64_AS_ERROR_PRINTF_ENTRY_RIP 0x7ffffdea6600ull
#define AMD64_AS_ERROR_WRAPPER_RIP 0x7ffffdee4e2dull
#define AMD64_AS_ERROR_REPORT_RIP 0x7ffffdee89d4ull
#define AMD64_AS_ERROR_PRE_COUNT 192u
#define AMD64_AS_ERROR_POST_COUNT 16u

static inline bool amd64_trace_read_guest(qword_t addr, void *out, size_t size);
static inline bool amd64_as_is_template_moffs_probe(struct cpu_state *cpu);
static inline bool amd64_trace_try_read_lock(wrlock_t *lock);
static bool amd64_trace_read_task_guest_cstring(const struct task *task, qword_t addr,
        char *buf, size_t size);
static bool amd64_resolve_task_image_base(const struct task *task, qword_t *base);

static inline bool amd64_cc1_trace_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_CC1") != NULL ? 1 : 0;
    return enabled == 1 &&
        current != NULL &&
        current->abi == GUEST_ABI_AMD64 &&
        strcmp(current->comm, "cc1") == 0;
}

static inline bool amd64_cc1_trace_record_enabled(void) {
    // Runs on EVERY amd64 instruction (amd64_step_to_interrupt). Unlike the other
    // trace checks it has no getenv gate, so guard the strcmp with a one-byte
    // pre-filter: only "cc1" begins with 'c', so every other guest skips the
    // per-instruction strcmp call entirely. Behavior-identical (comm[0]=='c' is
    // implied by comm=="cc1"; a non-'c' comm can never equal "cc1").
    return current != NULL &&
        current->abi == GUEST_ABI_AMD64 &&
        current->comm[0] == 'c' &&
        strcmp(current->comm, "cc1") == 0;
}

static inline bool amd64_as_trace_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_AS") != NULL ? 1 : 0;
    return enabled == 1 &&
        current != NULL &&
        current->abi == GUEST_ABI_AMD64 &&
        strcmp(current->comm, "as") == 0;
}

static inline bool amd64_as_stderr_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_AS_STDERR") != NULL ? 1 : 0;
    return enabled == 1;
}

static inline bool amd64_as_alu_stderr_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_AS_ALU") != NULL ? 1 : 0;
    return enabled == 1;
}

static inline bool amd64_suspect_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_AMD64_SUSPECT") != NULL ? 1 : 0;
    if (!enabled)
        return false;
    if (amd64_as_trace_enabled())
        return true;
    return current != NULL && current->abi == GUEST_ABI_AMD64;
}

static inline bool amd64_bash_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_AMD64_BASH") != NULL ? 1 : 0;
    if (!enabled)
        return false;
    return current != NULL && current->abi == GUEST_ABI_AMD64 && strcmp(current->comm, "bash") == 0;
}

static inline bool amd64_as_is_error_path_rip(qword_t rip) {
    qword_t image_base = 0;
    if (current != NULL && current->abi == GUEST_ABI_AMD64 &&
            strcmp(current->comm, "as") == 0 &&
            amd64_resolve_task_image_base(current, &image_base)) {
        qword_t off = rip - image_base;
        if (off == 0x49a9e || off == 0x49aa3)
            return true;
    }
    switch (rip) {
    case AMD64_AS_ERROR_REPORT_RIP:
    case AMD64_AS_ERROR_WRAPPER_RIP:
    case AMD64_AS_ERROR_PRINTF_ENTRY_RIP:
    case AMD64_AS_FOCUS_DISPATCH_RIP:
    case AMD64_AS_FOCUS_CASE0_RIP:
    case AMD64_AS_FOCUS_SOURCE_BRANCH_RIP:
    case AMD64_AS_FOCUS_SOURCE_SET_RIP:
    case AMD64_AS_FOCUS_SOURCE_CHECK_RIP:
    case AMD64_AS_FOCUS_BUILD_RIP:
    case AMD64_AS_FOCUS_TEMPLATE_MOFFS_RIP:
    case AMD64_AS_FOCUS_TEMPLATE_MOFFS_CMP_RIP:
        return true;
    default:
        return false;
    }
}

static inline bool amd64_as_is_template_moffs_probe(struct cpu_state *cpu) {
    uint8_t bytes[10] = {};
    static const uint8_t entry[] = {0x89, 0xd6, 0x83, 0xce, 0x01};
    static const uint8_t cmp[] = {0x66, 0x81, 0xfe, 0xa1, 0x00};
    if (cpu == NULL || current == NULL || current->abi != GUEST_ABI_AMD64 ||
            strcmp(current->comm, "as") != 0)
        return false;
    if (amd64_as_template_probe_pid == current->pid &&
            (cpu->amd64_current_insn_rip == amd64_as_template_probe_entry ||
             cpu->amd64_current_insn_rip == amd64_as_template_probe_cmp))
        return true;
    if (!amd64_trace_read_guest(cpu->amd64_current_insn_rip, bytes, sizeof(bytes)))
        return false;
    return memcmp(bytes, entry, sizeof(entry)) == 0 ||
        memcmp(bytes, cmp, sizeof(cmp)) == 0;
}

static void amd64_as_scan_template_probe(struct cpu_state *cpu) {
    static const uint8_t pattern[] = {
        0x89, 0xd6, 0x83, 0xce, 0x01, 0x66, 0x81, 0xfe, 0xa1, 0x00,
    };

    if (!amd64_as_trace_enabled() || current == NULL || current->mem == NULL ||
            amd64_as_template_probe_pid == current->pid)
        return;

    amd64_as_template_probe_pid = current->pid;
    amd64_as_template_probe_entry = 0;
    amd64_as_template_probe_cmp = 0;

    if (!amd64_trace_try_read_lock(&current->mem->lock))
        return;
    for (page_t page = 0; page < current->mem->page_limit; mem_next_page(current->mem, &page)) {
        struct pt_entry *pt = mem_pt(current->mem, page);
        if (pt == NULL || pt->data == NULL || pt->data->data == NULL)
            continue;
        uint8_t *base = (uint8_t *) pt->data->data + pt_offset(pt);
        for (size_t off = 0; off + sizeof(pattern) <= PAGE_SIZE; off++) {
            if (memcmp(base + off, pattern, sizeof(pattern)) != 0)
                continue;
            amd64_as_template_probe_entry = ((qword_t) page << PAGE_BITS) + off;
            amd64_as_template_probe_cmp = amd64_as_template_probe_entry + 5;
            break;
        }
        if (amd64_as_template_probe_entry != 0)
            break;
    }
    read_unlock(&current->mem->lock);

    if (amd64_as_template_probe_entry != 0 && amd64_as_stderr_enabled())
        fprintf(stderr, "amd64 as template probe: entry=%#llx cmp=%#llx current_rip=%#llx\n",
                (unsigned long long) amd64_as_template_probe_entry,
                (unsigned long long) amd64_as_template_probe_cmp,
                (unsigned long long) cpu->amd64_current_insn_rip);
}

static inline bool amd64_trace_copy_guest_locked(guest_addr_t guest_addr, void *out, size_t size) {
    uint8_t *dst = out;
    size_t copied = 0;

    while (copied < size) {
        struct pt_entry *pt = mem_pt(current->mem, PAGE(guest_addr + copied));
        if (pt == NULL || pt->data == NULL || pt->data->data == NULL)
            return false;
        size_t page_off = PGOFFSET(guest_addr + copied);
        size_t chunk = PAGE_SIZE - page_off;
        if (chunk > size - copied)
            chunk = size - copied;
        memcpy(dst + copied, (uint8_t *) pt->data->data + pt_offset(pt) + page_off, chunk);
        copied += chunk;
    }

    return true;
}

static inline bool amd64_trace_try_read_lock(wrlock_t *lock) {
    return trylockr(lock) == 0;
}

static bool amd64_trace_read_current_guest(qword_t guest_addr, void *out, size_t size) {
    guest_addr_t addr;
    if (current == NULL || current->mem == NULL || out == NULL)
        return false;
    if (!amd64_guest_addr_ok(guest_addr, size, &addr))
        return false;

    bool ok;
    if (!amd64_trace_try_read_lock(&current->mem->lock))
        return false;
    ok = amd64_trace_copy_guest_locked(addr, out, size);
    read_unlock(&current->mem->lock);
    return ok;
}

static void amd64_trace_as_event(struct cpu_state *cpu, enum amd64_as_event_kind kind) {
    if (!amd64_as_trace_enabled())
        return;

    if (amd64_as_event_pid != current->pid) {
        memset(amd64_as_events, 0, sizeof(amd64_as_events));
        amd64_as_event_next = 0;
        amd64_as_event_pid = current->pid;
    }

    struct amd64_as_event *event = &amd64_as_events[amd64_as_event_next++ % AMD64_AS_EVENT_COUNT];
    memset(event, 0, sizeof(*event));
    event->kind = kind;
    event->rip = cpu->amd64_current_insn_rip;
    event->rax = cpu->amd64_regs[amd64_rax];
    event->rbx = cpu->amd64_regs[amd64_rbx];
    event->rcx = cpu->amd64_regs[amd64_rcx];
    event->rdx = cpu->amd64_regs[amd64_rdx];
    event->rsi = cpu->amd64_regs[amd64_rsi];
    event->rdi = cpu->amd64_regs[amd64_rdi];
    event->r12 = cpu->amd64_regs[amd64_r12];
    amd64_trace_read_current_guest(AMD64_AS_STATE31_ADDR, &event->state31, sizeof(event->state31));
}

static struct amd64_as_suspect *amd64_trace_as_suspect_reserve(void) {
    if (!amd64_suspect_trace_enabled())
        return NULL;

    if (amd64_as_suspect_pid != current->pid) {
        memset(amd64_as_suspects, 0, sizeof(amd64_as_suspects));
        amd64_as_suspect_next = 0;
        amd64_as_suspect_pid = current->pid;
    }

    struct amd64_as_suspect *suspect =
        &amd64_as_suspects[amd64_as_suspect_next++ % AMD64_AS_SUSPECT_COUNT];
    memset(suspect, 0, sizeof(*suspect));
    suspect->rip = current->cpu.amd64_current_insn_rip;
    return suspect;
}

static const char *amd64_as_stack_op_name(unsigned op) {
    switch (op) {
    case amd64_as_stack_push:
        return "push";
    case amd64_as_stack_pop:
        return "pop";
    case amd64_as_stack_leave:
        return "leave";
    default:
        return "unknown";
    }
}

static void amd64_dump_recent_suspects(pid_t_ pid, const char *tag) {
    if (amd64_as_suspect_pid != pid || amd64_as_suspect_next == 0)
        return;

    unsigned total = amd64_as_suspect_next;
    unsigned count = total < AMD64_AS_SUSPECT_COUNT ? total : AMD64_AS_SUSPECT_COUNT;
    unsigned start = total >= AMD64_AS_SUSPECT_COUNT ? total - AMD64_AS_SUSPECT_COUNT : 0;
    printk("[amd64-jit] %s recent-suspects pid=%d count=%u\n", tag, pid, count);
    for (unsigned i = 0; i < count; i++) {
        const struct amd64_as_suspect *suspect =
            &amd64_as_suspects[(start + i) % AMD64_AS_SUSPECT_COUNT];
        switch (suspect->kind) {
        case amd64_as_suspect_bt:
            printk("[amd64-jit]   suspect[%02u] kind=bt rip=%#llx op=%#x size=%u mem=%u index=%#llx bit=%#llx addr=%#llx lhs=%#llx value=%#llx\n",
                   i,
                   (unsigned long long) suspect->rip,
                   suspect->op,
                   suspect->size,
                   suspect->aux,
                   (unsigned long long) suspect->bit_index,
                   (unsigned long long) suspect->bit,
                   (unsigned long long) suspect->addr,
                   (unsigned long long) suspect->lhs,
                   (unsigned long long) suspect->value);
            break;
        case amd64_as_suspect_stack:
            printk("[amd64-jit]   suspect[%02u] kind=stack op=%s size=%u rip=%#llx old-rsp=%#llx new-rsp=%#llx value=%#llx\n",
                   i,
                   amd64_as_stack_op_name(suspect->op),
                   suspect->size,
                   (unsigned long long) suspect->rip,
                   (unsigned long long) suspect->old_rsp,
                   (unsigned long long) suspect->new_rsp,
                   (unsigned long long) suspect->value);
            break;
        default:
            break;
        }
    }
}

static void amd64_dump_recent_suspects_for_stack_slot(pid_t_ pid, qword_t slot_addr,
        const char *tag) {
    if (amd64_as_suspect_pid != pid || amd64_as_suspect_next == 0)
        return;

    unsigned total = amd64_as_suspect_next;
    unsigned count = total < AMD64_AS_SUSPECT_COUNT ? total : AMD64_AS_SUSPECT_COUNT;
    unsigned start = total >= AMD64_AS_SUSPECT_COUNT ? total - AMD64_AS_SUSPECT_COUNT : 0;
    unsigned matches = 0;

    printk("[amd64-jit] %s slot-suspects pid=%d slot=%#llx count=%u\n",
           tag, pid, (unsigned long long) slot_addr, count);
    for (unsigned i = 0; i < count; i++) {
        const struct amd64_as_suspect *suspect =
            &amd64_as_suspects[(start + i) % AMD64_AS_SUSPECT_COUNT];
        if (suspect->kind != amd64_as_suspect_stack)
            continue;
        if (suspect->old_rsp != slot_addr && suspect->new_rsp != slot_addr)
            continue;
        matches++;
        printk("[amd64-jit]   slot-suspect[%02u] op=%s size=%u rip=%#llx old-rsp=%#llx new-rsp=%#llx value=%#llx\n",
               i,
               amd64_as_stack_op_name(suspect->op),
               suspect->size,
               (unsigned long long) suspect->rip,
               (unsigned long long) suspect->old_rsp,
               (unsigned long long) suspect->new_rsp,
               (unsigned long long) suspect->value);
    }
    printk("[amd64-jit] %s slot-suspects-matches=%u\n", tag, matches);
}

static void amd64_trace_as_bt(struct cpu_state *cpu, uint8_t op, unsigned size,
        bool is_mem, qword_t bit_index, qword_t bit, qword_t addr,
        qword_t lhs, qword_t value) {
    struct amd64_as_suspect *suspect = amd64_trace_as_suspect_reserve();
    if (suspect == NULL)
        return;
    suspect->kind = amd64_as_suspect_bt;
    suspect->op = op;
    suspect->size = size;
    suspect->aux = is_mem ? 1 : 0;
    suspect->lhs = lhs;
    suspect->value = value;
    suspect->addr = addr;
    suspect->bit_index = bit_index;
    suspect->bit = bit;
    if (amd64_as_alu_stderr_enabled()) {
        uint8_t insn_bytes[8] = {};
        bool have_insn_bytes = amd64_trace_read_guest(cpu->amd64_current_insn_rip,
                insn_bytes, sizeof(insn_bytes));
        fprintf(stderr,
                "amd64 as bt: rip=%#llx op=%#x size=%u mem=%u index=%#llx bit=%#llx addr=%#llx lhs=%#llx value=%#llx cf=%u%s\n",
                (unsigned long long) cpu->amd64_current_insn_rip,
                op,
                size,
                is_mem ? 1u : 0u,
                (unsigned long long) bit_index,
                (unsigned long long) bit,
                (unsigned long long) addr,
                (unsigned long long) lhs,
                (unsigned long long) value,
                cpu->cf,
                have_insn_bytes ? "" : " bytes=?");
        if (have_insn_bytes) {
            fprintf(stderr,
                    "amd64 as bt: bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                    insn_bytes[0], insn_bytes[1], insn_bytes[2], insn_bytes[3],
                    insn_bytes[4], insn_bytes[5], insn_bytes[6], insn_bytes[7]);
        }
    }
}

static void amd64_trace_as_stack(unsigned op, unsigned size,
        qword_t old_rsp, qword_t new_rsp, qword_t value) {
    struct amd64_as_suspect *suspect = amd64_trace_as_suspect_reserve();
    if (suspect == NULL)
        return;
    suspect->kind = amd64_as_suspect_stack;
    suspect->op = op;
    suspect->size = size;
    suspect->old_rsp = old_rsp;
    suspect->new_rsp = new_rsp;
    suspect->value = value;
}

static bool amd64_mem_read_direct(qword_t guest_addr, void *out, unsigned size) {
    guest_addr_t addr;
    unsigned copied = 0;
    if (current == NULL || current->mem == NULL)
        return false;
    if (!amd64_guest_addr_ok(guest_addr, size, &addr))
        return false;
    while (copied < size) {
        guest_addr_t chunk_addr = addr + copied;
        void *ptr = mem_ptr(current->mem, chunk_addr, MEM_READ);
        unsigned chunk = PAGE_SIZE - PGOFFSET(chunk_addr);
        if (ptr == NULL)
            return false;
        if (chunk > size - copied)
            chunk = size - copied;
        memcpy((char *) out + copied, ptr, chunk);
        copied += chunk;
    }
    return true;
}

static void amd64_trace_as_focus(struct cpu_state *cpu) {
    if (!amd64_as_trace_enabled())
        return;

    if (amd64_as_is_template_moffs_probe(cpu))
        goto record_focus;
    return;

record_focus:
    if (amd64_as_focus_pid != current->pid) {
        memset(amd64_as_focus, 0, sizeof(amd64_as_focus));
        amd64_as_focus_next = 0;
        amd64_as_focus_pid = current->pid;
    }

    struct amd64_as_focus *focus = &amd64_as_focus[amd64_as_focus_next++ % AMD64_AS_FOCUS_COUNT];
    memset(focus, 0, sizeof(*focus));
    focus->rip = cpu->amd64_current_insn_rip;
    focus->rax = cpu->amd64_regs[amd64_rax];
    focus->rbx = cpu->amd64_regs[amd64_rbx];
    focus->rcx = cpu->amd64_regs[amd64_rcx];
    focus->rdx = cpu->amd64_regs[amd64_rdx];
    focus->rsi = cpu->amd64_regs[amd64_rsi];
    focus->rdi = cpu->amd64_regs[amd64_rdi];
    focus->rsp = cpu->amd64_regs[amd64_rsp];
    focus->rbp = cpu->amd64_regs[amd64_rbp];
    focus->r12 = cpu->amd64_regs[amd64_r12];
    if (amd64_as_stderr_enabled()) {
        static pid_t_ amd64_as_focus_image_base_pid;
        static qword_t amd64_as_focus_image_base;
        qword_t dword_at_rdx = 0;
        qword_t image_base = 0;
        uint8_t insn_bytes[8] = {};
        char rbx_text[64];
        char rsi_text[64];
        char rdi_text[64];
        if (amd64_as_focus_image_base_pid != current->pid) {
            amd64_as_focus_image_base = 0;
            if (!amd64_resolve_task_image_base(current, &amd64_as_focus_image_base))
                amd64_as_focus_image_base = 0;
            amd64_as_focus_image_base_pid = current->pid;
        }
        image_base = amd64_as_focus_image_base;
        bool have_dword_at_rdx = amd64_trace_read_guest(focus->rdx, &dword_at_rdx, sizeof(uint32_t));
        bool have_insn_bytes = amd64_trace_read_guest(focus->rip, insn_bytes, sizeof(insn_bytes));
        bool have_rbx_text = amd64_trace_read_task_guest_cstring(current, focus->rbx,
                rbx_text, sizeof(rbx_text));
        bool have_rsi_text = amd64_trace_read_task_guest_cstring(current, focus->rsi,
                rsi_text, sizeof(rsi_text));
        bool have_rdi_text = amd64_trace_read_task_guest_cstring(current, focus->rdi,
                rdi_text, sizeof(rdi_text));
        fprintf(stderr,
                "amd64 as focus: rip=%#llx off=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx rbp=%#llx r12=%#llx%s%s%s%s%s\n",
                (unsigned long long) focus->rip,
                (unsigned long long) (image_base == 0 || focus->rip < image_base ? 0 : focus->rip - image_base),
                (unsigned long long) focus->rax,
                (unsigned long long) focus->rbx,
                (unsigned long long) focus->rcx,
                (unsigned long long) focus->rdx,
                (unsigned long long) focus->rsi,
                (unsigned long long) focus->rdi,
                (unsigned long long) focus->rsp,
                (unsigned long long) focus->rbp,
                (unsigned long long) focus->r12,
                have_insn_bytes ? "" : " bytes=?",
                have_dword_at_rdx ? "" : " [rdx]=?",
                have_rbx_text ? "" : " rbx_str=?",
                have_rsi_text ? "" : " rsi_str=?",
                have_rdi_text ? "" : " rdi_str=?");
        if (have_insn_bytes) {
            fprintf(stderr,
                    "amd64 as focus: bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                    insn_bytes[0], insn_bytes[1], insn_bytes[2], insn_bytes[3],
                    insn_bytes[4], insn_bytes[5], insn_bytes[6], insn_bytes[7]);
        }
        if (have_dword_at_rdx)
            fprintf(stderr, "amd64 as focus: [rdx]=%#llx\n", (unsigned long long) dword_at_rdx);
        if (have_rbx_text)
            fprintf(stderr, "amd64 as focus: rbx_str=\"%s\"\n", rbx_text);
        if (have_rsi_text)
            fprintf(stderr, "amd64 as focus: rsi_str=\"%s\"\n", rsi_text);
        if (have_rdi_text)
            fprintf(stderr, "amd64 as focus: rdi_str=\"%s\"\n", rdi_text);
    }
}

static inline bool amd64_trace_copy_task_guest_locked(const struct task *task,
        guest_addr_t guest_addr, void *out, size_t size) {
    uint8_t *dst = out;
    size_t copied = 0;

    if (task == NULL || task->mem == NULL)
        return false;

    while (copied < size) {
        struct pt_entry *pt = mem_pt(task->mem, PAGE(guest_addr + copied));
        if (pt == NULL || pt->data == NULL || pt->data->data == NULL)
            return false;
        size_t page_off = PGOFFSET(guest_addr + copied);
        size_t chunk = PAGE_SIZE - page_off;
        if (chunk > size - copied)
            chunk = size - copied;
        memcpy(dst + copied, (uint8_t *) pt->data->data + pt_offset(pt) + page_off, chunk);
        copied += chunk;
    }

    return true;
}

static inline bool amd64_trace_read_guest(qword_t addr, void *out, size_t size) {
    if (current == NULL || current->mem == NULL)
        return false;
    guest_addr_t guest_addr;
    if (!amd64_guest_addr_ok(addr, size, &guest_addr))
        return false;
    bool ok = false;
    if (!amd64_trace_try_read_lock(&current->mem->lock))
        return false;
    ok = amd64_trace_copy_guest_locked(guest_addr, out, size);
    read_unlock(&current->mem->lock);
    return ok;
}

static inline bool amd64_trace_read_task_guest(const struct task *task, qword_t addr,
        void *out, size_t size) {
    if (task == NULL || task->mem == NULL)
        return false;
    guest_addr_t guest_addr;
    if (!amd64_guest_addr_ok(addr, size, &guest_addr))
        return false;
    bool ok = false;
    if (!amd64_trace_try_read_lock(&task->mem->lock))
        return false;
    ok = amd64_trace_copy_task_guest_locked(task, guest_addr, out, size);
    read_unlock(&task->mem->lock);
    return ok;
}

static bool amd64_trace_read_task_guest_cstring(const struct task *task, qword_t addr,
        char *buf, size_t size) {
    if (buf == NULL || size == 0) 
        return false;
    buf[0] = '\0';
    if (task == NULL || task->mem == NULL)
        return false;

    guest_addr_t guest_addr;
    if (!amd64_guest_addr_ok(addr, 1, &guest_addr))
        return false;

    size_t i;
    for (i = 0; i + 1 < size; i++) {
        char ch;
        if (!amd64_trace_read_task_guest(task, addr + i, &ch, sizeof(ch)))
            break;
        if (ch == '\0')
            break;
        if ((unsigned char) ch < 0x20 || (unsigned char) ch > 0x7e)
            buf[i] = '.';
        else
            buf[i] = ch;
    }
    buf[i] = '\0';
    return i != 0;
}

static inline bool amd64_trace_read_guest_cstring(qword_t addr, char *buf, size_t size) {
    if (size == 0)
        return false;
    buf[0] = '\0';
    if (addr == 0)
        return false;
    for (size_t i = 0; i + 1 < size; i++) {
        uint8_t ch = 0;
        if (!amd64_trace_read_guest(addr + i, &ch, sizeof(ch)))
            return false;
        buf[i] = ch;
        if (ch == '\0')
            return true;
    }
    buf[size - 1] = '\0';
    return true;
}

static inline void amd64_trace_bash_cond_probe(struct cpu_state *cpu) {
    if (!amd64_bash_trace_enabled() || amd64_bash_cond_probe_count >= 8)
        return;

    qword_t rip = cpu->amd64_current_insn_rip;
    if (rip != AMD64_BASH_COND_UNEXP_RIP && rip != AMD64_BASH_COND_BINOP_RIP)
        return;

    dword_t line = 0;
    dword_t token_a = 0;
    dword_t token_b = 0;
    dword_t parser_state = 0;
    dword_t extended_glob = 0;
    dword_t syn_dollar = 0;
    dword_t syn_star = 0;
    dword_t syn_dash = 0;
    dword_t syn_lbrack = 0;
    dword_t syn_rbrack = 0;
    dword_t syn_i = 0;
    char token_text[64];
    char format_text[96];

    bool have_line = amd64_trace_read_guest(AMD64_BASH_LINE_NUMBER_ADDR, &line, sizeof(line));
    bool have_token_a = amd64_trace_read_guest(AMD64_BASH_TOKEN_A_ADDR, &token_a, sizeof(token_a));
    bool have_token_b = amd64_trace_read_guest(AMD64_BASH_TOKEN_B_ADDR, &token_b, sizeof(token_b));
    bool have_parser_state = amd64_trace_read_guest(AMD64_BASH_PARSER_STATE_ADDR, &parser_state, sizeof(parser_state));
    bool have_extended_glob = amd64_trace_read_guest(AMD64_BASH_EXTENDED_GLOB_ADDR, &extended_glob, sizeof(extended_glob));
    bool have_syn_dollar = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x24u, &syn_dollar, sizeof(syn_dollar));
    bool have_syn_star = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x2au, &syn_star, sizeof(syn_star));
    bool have_syn_dash = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x2du, &syn_dash, sizeof(syn_dash));
    bool have_syn_lbrack = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x5bu, &syn_lbrack, sizeof(syn_lbrack));
    bool have_syn_rbrack = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x5du, &syn_rbrack, sizeof(syn_rbrack));
    bool have_syn_i = amd64_trace_read_guest(AMD64_BASH_SYNTAXTAB_ADDR + 4 * 0x69u, &syn_i, sizeof(syn_i));
    bool have_token_text = amd64_trace_read_guest_cstring(cpu->amd64_regs[amd64_rdx], token_text, sizeof(token_text));
    bool have_format_text = amd64_trace_read_guest_cstring(cpu->amd64_regs[amd64_rsi], format_text, sizeof(format_text));

    amd64_bash_cond_probe_count++;
    printk("amd64 bash cond probe: rip=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rbp=%#llx line=%u%s tok_a=%#x%s tok_b=%#x%s parser_state=%#x%s extglob=%#x%s\n",
           (unsigned long long) rip,
           (unsigned long long) cpu->amd64_regs[amd64_rax],
           (unsigned long long) cpu->amd64_regs[amd64_rbx],
           (unsigned long long) cpu->amd64_regs[amd64_rcx],
           (unsigned long long) cpu->amd64_regs[amd64_rdx],
           (unsigned long long) cpu->amd64_regs[amd64_rsi],
           (unsigned long long) cpu->amd64_regs[amd64_rbp],
           line, have_line ? "" : "<?>",
           token_a, have_token_a ? "" : "<?>",
           token_b, have_token_b ? "" : "<?>",
           parser_state, have_parser_state ? "" : "<?>",
           extended_glob, have_extended_glob ? "" : "<?>");
    printk("amd64 bash cond probe: format=%s%s token=%s%s syn[$]=%#x%s syn[*]=%#x%s syn[-]=%#x%s syn[[]=%#x%s syn[]]=%#x%s syn[i]=%#x%s\n",
           have_format_text ? "\"" : "<unreadable>",
           have_format_text ? format_text : "",
           have_token_text ? "\"" : "<unreadable>",
           have_token_text ? token_text : "",
           syn_dollar, have_syn_dollar ? "" : "<?>",
           syn_star, have_syn_star ? "" : "<?>",
           syn_dash, have_syn_dash ? "" : "<?>",
           syn_lbrack, have_syn_lbrack ? "" : "<?>",
           syn_rbrack, have_syn_rbrack ? "" : "<?>",
           syn_i, have_syn_i ? "" : "<?>");
}

static inline void amd64_trace_cc1_slot_probe(struct cpu_state *cpu, qword_t rip, qword_t addr, qword_t value) {
    (void) cpu;
    if (!amd64_cc1_trace_enabled() || rip != 0x1288c6dull || amd64_cc1_slot_probe_count >= 4)
        return;

    amd64_cc1_slot_probe_count++;
    uint8_t bytes[32] = {};
    size_t have_bytes = 0;
    struct pt_entry *pt = NULL;
    if (amd64_trace_try_read_lock(&current->mem->lock)) {
        guest_addr_t guest_addr;
        if (amd64_guest_addr_ok(addr, sizeof(bytes), &guest_addr)) {
            if (amd64_trace_copy_guest_locked(guest_addr, bytes, sizeof(bytes))) {
                have_bytes = sizeof(bytes);
            }
        }
        pt = mem_pt(current->mem, PAGE(addr));
        read_unlock(&current->mem->lock);
    }
    printk("amd64 cc1 slot probe: rip=%#llx addr=%#llx value=%#llx\n",
           (unsigned long long) rip,
           (unsigned long long) addr,
           (unsigned long long) value);
    if (pt == NULL) {
        printk("amd64 cc1 slot probe: page=%#llx unmapped\n",
               (unsigned long long) PAGE(addr));
    } else {
        const char *name = pt->data != NULL ? pt->data->name : "-";
        printk("amd64 cc1 slot probe: page=%#llx flags=%#x off=%#zx name=%s\n",
               (unsigned long long) PAGE(addr),
               pt->flags,
               pt_offset(pt),
               name != NULL ? name : "-");
    }

    if (have_bytes != 0) {
        printk("amd64 cc1 slot probe bytes:");
        for (size_t i = 0; i < have_bytes; i++)
            printk(" %02x", bytes[i]);
        printk("\n");
    }
}

static inline void amd64_trace_cc1_cmp_probe(struct cpu_state *cpu, qword_t rip, qword_t addr,
        qword_t lhs, qword_t rhs, qword_t result, unsigned size) {
    if (!amd64_cc1_trace_enabled() || rip != 0x11257e0ull || amd64_cc1_cmp_probe_count >= 4)
        return;

    amd64_cc1_cmp_probe_count++;
    printk("amd64 cc1 cmp probe: rip=%#llx addr=%#llx lhs=%#llx rhs=%#llx result=%#llx size=%u zf=%d sf=%d of=%d cf=%d\n",
           (unsigned long long) rip,
           (unsigned long long) addr,
           (unsigned long long) lhs,
           (unsigned long long) rhs,
           (unsigned long long) result,
           size,
           cpu->zf,
           cpu->sf,
           cpu->of,
           cpu->cf);
}

static inline void amd64_trace_cc1_je_probe(struct cpu_state *cpu, qword_t rip, bool taken, qword_t target) {
    if (!amd64_cc1_trace_enabled() || rip != 0x11257efull || amd64_cc1_je_probe_count >= 4)
        return;

    amd64_cc1_je_probe_count++;
    printk("amd64 cc1 je probe: rip=%#llx zf=%d taken=%d target=%#llx rdi=%#llx rbp=%#llx\n",
           (unsigned long long) rip,
           cpu->zf,
           taken,
           (unsigned long long) target,
           (unsigned long long) cpu->amd64_regs[amd64_rdi],
           (unsigned long long) cpu->amd64_regs[amd64_rbp]);
}

static inline void amd64_trace_cc1_va_list_branch_probe(struct cpu_state *cpu, qword_t rip,
        bool taken, qword_t target, const char *kind) {
    if (!amd64_cc1_trace_enabled() || amd64_cc1_va_list_branch_probe_count >= 8)
        return;
    if (rip != AMD64_CC1_VA_LIST_HOOK_JNE_RIP && rip != AMD64_CC1_VA_LIST_HOOK_FALLBACK_JMP_RIP)
        return;

    qword_t abi_flags = 0;
    qword_t ms_slot = 0;
    qword_t sysv_slot = 0;
    bool have_abi_flags = false;
    bool have_ms_slot = false;
    bool have_sysv_slot = false;

    have_abi_flags = amd64_trace_read_guest(AMD64_CC1_ABI_FLAG_ADDR, &abi_flags, sizeof(abi_flags));
    have_ms_slot = amd64_trace_read_guest(AMD64_CC1_NULL_SLOT_ADDR, &ms_slot, sizeof(ms_slot));
    have_sysv_slot = amd64_trace_read_guest(AMD64_CC1_SYSV_SLOT_ADDR, &sysv_slot, sizeof(sysv_slot));

    amd64_cc1_va_list_branch_probe_count++;
    printk("amd64 cc1 va_list branch: rip=%#llx kind=%s taken=%d target=%#llx zf=%d cf=%d sf=%d of=%d rdi=%#llx rbp=%#llx flags=%#llx%s ms=%#llx%s sysv=%#llx%s\n",
           (unsigned long long) rip,
           kind,
           taken,
           (unsigned long long) target,
           cpu->zf,
           cpu->cf,
           cpu->sf,
           cpu->of,
           (unsigned long long) cpu->amd64_regs[amd64_rdi],
           (unsigned long long) cpu->amd64_regs[amd64_rbp],
           (unsigned long long) abi_flags,
           have_abi_flags ? "" : "<?>",
           (unsigned long long) ms_slot,
           have_ms_slot ? "" : "<?>",
           (unsigned long long) sysv_slot,
           have_sysv_slot ? "" : "<?>");
}

static inline void amd64_trace_cc1_xfer_probe(struct cpu_state *cpu, struct tlb *tlb,
        qword_t saved_rip, qword_t target, const char *kind) {
    uint8_t bytes[16] = {};
    bool have_bytes = false;
    guest_addr_t insn_addr;

    if (!amd64_cc1_trace_enabled() || amd64_cc1_xfer_probe_count >= 32)
        return;

    if (amd64_guest_addr_ok(saved_rip, sizeof(bytes), &insn_addr) &&
            tlb_read(tlb, insn_addr, bytes, sizeof(bytes))) {
        have_bytes = true;
    }

    amd64_cc1_xfer_probe_count++;
    printk("amd64 cc1 xfer: kind=%s from=%#llx to=%#llx rsp=%#llx rbp=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx r12=%#llx r13=%#llx r14=%#llx r15=%#llx\n",
           kind,
           (unsigned long long) saved_rip,
           (unsigned long long) target,
           (unsigned long long) cpu->amd64_regs[amd64_rsp],
           (unsigned long long) cpu->amd64_regs[amd64_rbp],
           (unsigned long long) cpu->amd64_regs[amd64_rax],
           (unsigned long long) cpu->amd64_regs[amd64_rbx],
           (unsigned long long) cpu->amd64_regs[amd64_rcx],
           (unsigned long long) cpu->amd64_regs[amd64_rdx],
           (unsigned long long) cpu->amd64_regs[amd64_rsi],
           (unsigned long long) cpu->amd64_regs[amd64_rdi],
           (unsigned long long) cpu->amd64_regs[amd64_r12],
           (unsigned long long) cpu->amd64_regs[amd64_r13],
           (unsigned long long) cpu->amd64_regs[amd64_r14],
           (unsigned long long) cpu->amd64_regs[amd64_r15]);
    if (have_bytes) {
        printk("amd64 cc1 xfer bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
               bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
               bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    }
}

static inline bool amd64_trace_range_intersects(qword_t base_a, unsigned size_a, qword_t base_b, unsigned size_b) {
    qword_t end_a = base_a + size_a;
    qword_t end_b = base_b + size_b;
    return base_a < end_b && base_b < end_a;
}

static inline void amd64_trace_cc1_slot_write_probe(struct cpu_state *cpu, qword_t guest_addr,
        const void *value, unsigned size) {
    if (!amd64_cc1_trace_enabled() || amd64_cc1_slot_write_probe_count >= 16)
        return;
    if (!amd64_trace_range_intersects(guest_addr, size, AMD64_CC1_NULL_SLOT_ADDR, 8) &&
            !amd64_trace_range_intersects(guest_addr, size, AMD64_CC1_CMP_GLOBAL_ADDR, 8))
        return;

    amd64_cc1_slot_write_probe_count++;
    qword_t observed = 0;
    memcpy(&observed, value, size < sizeof(observed) ? size : sizeof(observed));
    printk("amd64 cc1 slot write: rip=%#llx addr=%#llx size=%u value=%#llx rdi=%#llx rbp=%#llx\n",
           (unsigned long long) cpu->amd64_current_insn_rip,
           (unsigned long long) guest_addr,
           size,
           (unsigned long long) observed,
           (unsigned long long) cpu->amd64_regs[amd64_rdi],
           (unsigned long long) cpu->amd64_regs[amd64_rbp]);
}

static inline void amd64_trace_cc1_va_list_init_probe(struct cpu_state *cpu) {
    if (!amd64_cc1_trace_enabled() || amd64_cc1_va_list_init_probe_count >= 24)
        return;

    qword_t rip = cpu->amd64_current_insn_rip;
    if (rip != AMD64_CC1_VA_LIST_HOOK_RIP &&
            rip != AMD64_CC1_VA_LIST_COMPLEX_RIP &&
            rip != AMD64_CC1_VA_LIST_GETTER_RIP &&
            rip != AMD64_CC1_VA_LIST_INIT_ENTRY_RIP &&
            rip != AMD64_CC1_VA_LIST_INIT_SYSV_STORE_RIP &&
            rip != AMD64_CC1_VA_LIST_INIT_ATTR_CALL_RIP &&
            rip != AMD64_CC1_VA_LIST_INIT_ATTR_RET_RIP &&
            rip != AMD64_CC1_VA_LIST_INIT_MS_STORE_RIP)
        return;

    qword_t ms_slot = 0;
    qword_t sysv_slot = 0;
    qword_t abi_flags = 0;
    uint32_t option = 0;
    bool have_ms_slot = false;
    bool have_sysv_slot = false;
    bool have_abi_flags = false;
    bool have_option = false;

    have_ms_slot = amd64_trace_read_guest(AMD64_CC1_NULL_SLOT_ADDR, &ms_slot, sizeof(ms_slot));
    have_sysv_slot = amd64_trace_read_guest(AMD64_CC1_SYSV_SLOT_ADDR, &sysv_slot, sizeof(sysv_slot));
    have_abi_flags = amd64_trace_read_guest(AMD64_CC1_ABI_FLAG_ADDR, &abi_flags, sizeof(abi_flags));
    have_option = amd64_trace_read_guest(AMD64_CC1_MS_VARIANT_ADDR, &option, sizeof(option));

    amd64_cc1_va_list_init_probe_count++;
    printk("amd64 cc1 va_list init: rip=%#llx rax=%#llx rbx=%#llx rdi=%#llx rsi=%#llx rbp=%#llx flags=%#llx%s ms=%#llx%s sysv=%#llx%s opt=%#x%s\n",
           (unsigned long long) rip,
           (unsigned long long) cpu->amd64_regs[amd64_rax],
           (unsigned long long) cpu->amd64_regs[amd64_rbx],
           (unsigned long long) cpu->amd64_regs[amd64_rdi],
           (unsigned long long) cpu->amd64_regs[amd64_rsi],
           (unsigned long long) cpu->amd64_regs[amd64_rbp],
           (unsigned long long) abi_flags,
           have_abi_flags ? "" : "<?>",
           (unsigned long long) ms_slot,
           have_ms_slot ? "" : "<?>",
           (unsigned long long) sysv_slot,
           have_sysv_slot ? "" : "<?>",
           option,
           have_option ? "" : "<?>");
}

static inline void amd64_trace_cc1_step(struct cpu_state *cpu) {
    if (amd64_cc1_trace_pid != current->pid) {
        memset(amd64_cc1_trace, 0, sizeof(amd64_cc1_trace));
        amd64_cc1_trace_next = 0;
        amd64_cc1_trace_pid = current->pid;
    }

    struct amd64_cc1_trace *trace = &amd64_cc1_trace[amd64_cc1_trace_next++ % AMD64_CC1_TRACE_COUNT];
    memset(trace, 0, sizeof(*trace));
    trace->rip = cpu->amd64_current_insn_rip;
    trace->rax = cpu->amd64_regs[amd64_rax];
    trace->rbx = cpu->amd64_regs[amd64_rbx];
    trace->rcx = cpu->amd64_regs[amd64_rcx];
    trace->rdx = cpu->amd64_regs[amd64_rdx];
    trace->rsi = cpu->amd64_regs[amd64_rsi];
    trace->rdi = cpu->amd64_regs[amd64_rdi];
    trace->rsp = cpu->amd64_regs[amd64_rsp];
    trace->rbp = cpu->amd64_regs[amd64_rbp];
    trace->r8 = cpu->amd64_regs[amd64_r8];
    trace->r9 = cpu->amd64_regs[amd64_r9];
    trace->r12 = cpu->amd64_regs[amd64_r12];

    guest_addr_t guest_addr;
    if (!amd64_guest_addr_ok(trace->rip, sizeof(trace->bytes), &guest_addr) || current->mem == NULL)
        return;

    if (amd64_trace_try_read_lock(&current->mem->lock)) {
        if (amd64_trace_copy_guest_locked(guest_addr, trace->bytes, sizeof(trace->bytes))) {
            trace->byte_count = sizeof(trace->bytes);
        }
        read_unlock(&current->mem->lock);
    }

    amd64_trace_cc1_va_list_init_probe(cpu);
}

static inline void amd64_trace_as_step(struct cpu_state *cpu) {
    if (!amd64_as_trace_enabled())
        return;

    if (amd64_as_trace_pid != current->pid) {
        memset(amd64_as_trace, 0, sizeof(amd64_as_trace));
        amd64_as_trace_next = 0;
        amd64_as_trace_pid = current->pid;
        memset(amd64_as_events, 0, sizeof(amd64_as_events));
        amd64_as_event_next = 0;
        amd64_as_event_pid = current->pid;
        memset(amd64_as_suspects, 0, sizeof(amd64_as_suspects));
        amd64_as_suspect_next = 0;
        amd64_as_suspect_pid = current->pid;
        memset(amd64_as_focus, 0, sizeof(amd64_as_focus));
        amd64_as_focus_next = 0;
        amd64_as_focus_pid = current->pid;
    }

    amd64_as_scan_template_probe(cpu);

    struct amd64_as_trace *trace = &amd64_as_trace[amd64_as_trace_next++ % AMD64_AS_TRACE_COUNT];
    memset(trace, 0, sizeof(*trace));
    trace->rip = cpu->amd64_current_insn_rip;
    trace->rax = cpu->amd64_regs[amd64_rax];
    trace->rbx = cpu->amd64_regs[amd64_rbx];
    trace->rcx = cpu->amd64_regs[amd64_rcx];
    trace->rdx = cpu->amd64_regs[amd64_rdx];
    trace->rsi = cpu->amd64_regs[amd64_rsi];
    trace->rdi = cpu->amd64_regs[amd64_rdi];
    trace->rsp = cpu->amd64_regs[amd64_rsp];
    trace->rbp = cpu->amd64_regs[amd64_rbp];
    trace->r8 = cpu->amd64_regs[amd64_r8];
    trace->r9 = cpu->amd64_regs[amd64_r9];
    trace->r12 = cpu->amd64_regs[amd64_r12];

    guest_addr_t guest_addr;
    if (!amd64_guest_addr_ok(trace->rip, sizeof(trace->bytes), &guest_addr) || current->mem == NULL)
        return;

    if (amd64_trace_try_read_lock(&current->mem->lock)) {
        if (amd64_trace_copy_guest_locked(guest_addr, trace->bytes, sizeof(trace->bytes)))
            trace->byte_count = sizeof(trace->bytes);
        read_unlock(&current->mem->lock);
    }

    amd64_trace_as_focus(cpu);

    switch (trace->rip) {
    case AMD64_AS_RESET_DONE_RIP:
        amd64_trace_as_event(cpu, amd64_as_event_reset_done);
        break;
    case AMD64_AS_STATE31_WRITE1_DONE_RIP:
    case AMD64_AS_STATE31_WRITE2_DONE_RIP:
        amd64_trace_as_event(cpu, amd64_as_event_state31_write);
        break;
    case AMD64_AS_STATE31_CHECK_DONE_RIP:
        amd64_trace_as_event(cpu, amd64_as_event_state31_check);
        break;
    default:
        break;
    }

}

#define AMD64_AS_STATE_BLOCK_OFFSET 0xd3880ull
#define AMD64_AS_STATE_DUMP_SIZE 0x40u
#define AMD64_AS_STATE_TRACE_WINDOW 0x140u
#define AMD64_AS_DESCRIPTOR_SIZE 16u

static bool amd64_trace_read_task_u32(const struct task *task, qword_t addr, uint32_t *value) {
    return amd64_trace_read_task_guest(task, addr, value, sizeof(*value));
}

static bool amd64_trace_read_task_u64(const struct task *task, qword_t addr, uint64_t *value) {
    return amd64_trace_read_task_guest(task, addr, value, sizeof(*value));
}

static void amd64_dump_as_descriptor_task(const struct task *task, unsigned index, qword_t ptr,
        uint32_t slot_1c, uint32_t slot_48, uint32_t slot_88, uint32_t slot_9c) {
    if (ptr == 0 && slot_1c == 0 && slot_48 == 0 && slot_88 == 0 && slot_9c == 0)
        return;

    printk("amd64 as desc[%u]: slot_1c=%#x slot_48=%#x slot_88=%#x slot_9c=%#x ptr=%#llx",
           index,
           slot_1c,
           slot_48,
           slot_88,
           slot_9c,
           (unsigned long long) ptr);
    if (amd64_as_stderr_enabled()) {
        fprintf(stderr,
                "amd64 as desc[%u]: slot_1c=%#x slot_48=%#x slot_88=%#x slot_9c=%#x ptr=%#llx",
                index,
                slot_1c,
                slot_48,
                slot_88,
                slot_9c,
                (unsigned long long) ptr);
    }
    if (ptr == 0) {
        printk("\n");
        if (amd64_as_stderr_enabled())
            fprintf(stderr, "\n");
        return;
    }

    uint8_t desc[16] = {};
    if (!amd64_trace_read_task_guest(task, ptr, desc, sizeof(desc))) {
        printk(" unreadable\n");
        if (amd64_as_stderr_enabled())
            fprintf(stderr, " unreadable\n");
        return;
    }

    printk(" flags=%#x kind=%#x raw="
           "%02x %02x %02x %02x %02x %02x %02x %02x "
           "%02x %02x %02x %02x %02x %02x %02x %02x\n",
           desc[0xc],
           desc[0xd],
           desc[0], desc[1], desc[2], desc[3],
           desc[4], desc[5], desc[6], desc[7],
           desc[8], desc[9], desc[10], desc[11],
           desc[12], desc[13], desc[14], desc[15]);
    if (amd64_as_stderr_enabled()) {
        fprintf(stderr,
                " flags=%#x kind=%#x raw="
                "%02x %02x %02x %02x %02x %02x %02x %02x "
                "%02x %02x %02x %02x %02x %02x %02x %02x\n",
                desc[0xc],
                desc[0xd],
                desc[0], desc[1], desc[2], desc[3],
                desc[4], desc[5], desc[6], desc[7],
                desc[8], desc[9], desc[10], desc[11],
                desc[12], desc[13], desc[14], desc[15]);
    }
}

static bool amd64_read_task_auxv64(const struct task *task, qword_t type, qword_t *value) {
    if (task == NULL || task->mm == NULL || value == NULL)
        return false;
    guest_addr_t start = task->mm->auxv_start;
    guest_addr_t end = task->mm->auxv_end;
    if (start == 0 || end <= start)
        return false;

    struct aux64_ent ent;
    for (guest_addr_t addr = start; addr + sizeof(ent) <= end; addr += sizeof(ent)) {
        if (!amd64_trace_read_task_guest(task, addr, &ent, sizeof(ent)))
            return false;
        if (ent.type == 0)
            break;
        if (ent.type == type) {
            *value = ent.value;
            return true;
        }
    }
    return false;
}

static bool amd64_resolve_task_image_base(const struct task *task, qword_t *base) {
    if (task == NULL || task->abi != GUEST_ABI_AMD64 || base == NULL)
        return false;

    qword_t phdr_addr = 0;
    qword_t phent_size = 0;
    qword_t phnum = 0;
    if (!amd64_read_task_auxv64(task, AX_PHDR, &phdr_addr) ||
            !amd64_read_task_auxv64(task, AX_PHENT, &phent_size) ||
            !amd64_read_task_auxv64(task, AX_PHNUM, &phnum))
        return false;
    if (phdr_addr == 0 || phent_size < sizeof(struct prg_header64) || phnum == 0 || phnum > 128)
        return false;

    for (qword_t i = 0; i < phnum; i++) {
        struct prg_header64 ph;
        qword_t addr = phdr_addr + i * phent_size;
        if (!amd64_trace_read_task_guest(task, addr, &ph, sizeof(ph)))
            return false;
        if (ph.type == PT_PHDR) {
            *base = phdr_addr - ph.vaddr;
            return true;
        }
    }
    return false;
}

static inline bool amd64_trace_intersects_guest_range(qword_t guest_addr, unsigned size,
        qword_t watch_addr, unsigned watch_size) {
    qword_t end = guest_addr + size;
    qword_t watch_end = watch_addr + watch_size;
    return guest_addr < watch_end && end > watch_addr;
}

static bool amd64_trace_as_state_region(qword_t guest_addr, unsigned size,
        qword_t *region_base, uint8_t *region_kind, uint8_t *region_index) {
    static pid_t_ amd64_as_image_base_pid;
    static qword_t amd64_as_image_base;

    if (!amd64_as_trace_enabled())
        return false;

    if (amd64_as_image_base_pid != current->pid) {
        amd64_as_image_base = 0;
        if (!amd64_resolve_task_image_base(current, &amd64_as_image_base))
            return false;
        amd64_as_image_base_pid = current->pid;
    }

    qword_t state_addr = amd64_as_image_base + AMD64_AS_STATE_BLOCK_OFFSET;
    if (amd64_trace_intersects_guest_range(guest_addr, size, state_addr, AMD64_AS_STATE_TRACE_WINDOW)) {
        *region_base = state_addr;
        *region_kind = amd64_as_state_region_block;
        *region_index = 0;
        return true;
    }

    for (unsigned i = 0; i <= 4; i++) {
        uint64_t ptr = 0;
        if (!amd64_trace_read_current_guest(state_addr + 0x60 + (qword_t) i * 8, &ptr, sizeof(ptr)) || ptr == 0)
            continue;
        if (!amd64_trace_intersects_guest_range(guest_addr, size, ptr, AMD64_AS_DESCRIPTOR_SIZE))
            continue;
        *region_base = ptr;
        *region_kind = amd64_as_state_region_desc;
        *region_index = i;
        return true;
    }

    return false;
}

static void amd64_trace_as_state_write(struct cpu_state *cpu, qword_t guest_addr,
        const void *value, unsigned size) {
    qword_t region_base = 0;
    uint8_t region_kind = 0;
    uint8_t region_index = 0;
    if (!amd64_trace_as_state_region(guest_addr, size, &region_base, &region_kind, &region_index))
        return;

    if (amd64_as_state_write_pid != current->pid) {
        memset(amd64_as_state_writes, 0, sizeof(amd64_as_state_writes));
        amd64_as_state_write_next = 0;
        amd64_as_state_write_pid = current->pid;
    }

    struct amd64_as_state_write *entry =
        &amd64_as_state_writes[amd64_as_state_write_next++ % AMD64_AS_STATE_WRITE_COUNT];
    memset(entry, 0, sizeof(*entry));
    entry->rip = cpu->amd64_current_insn_rip;
    entry->addr = guest_addr;
    entry->region_base = region_base;
    entry->region_kind = region_kind;
    entry->region_index = region_index;
    entry->size = size;
    memcpy(&entry->value, value, size < sizeof(entry->value) ? size : sizeof(entry->value));

    if (region_kind == amd64_as_state_region_desc) {
        entry->snapshot_addr = region_base;
    } else {
        qword_t offset = guest_addr - region_base;
        entry->snapshot_addr = region_base + (offset & ~0xfULL);
    }

    if (amd64_trace_read_current_guest(entry->snapshot_addr, entry->bytes, sizeof(entry->bytes)))
        entry->byte_count = sizeof(entry->bytes);
}

void dump_amd64_cc1_trace(const struct cpu_state *cpu) {
    (void) cpu;
    if (current == NULL || current->abi != GUEST_ABI_AMD64 || strcmp(current->comm, "cc1") != 0)
        return;
    if (amd64_cc1_trace_pid != current->pid)
        return;

    unsigned total = amd64_cc1_trace_next;
    if (total == 0)
        return;

    unsigned count = total < AMD64_CC1_TRACE_COUNT ? total : AMD64_CC1_TRACE_COUNT;
    unsigned start = total >= AMD64_CC1_TRACE_COUNT ? total - AMD64_CC1_TRACE_COUNT : 0;
    printk("amd64 cc1 trace (%u entries):\n", count);
    for (unsigned i = 0; i < count; i++) {
        const struct amd64_cc1_trace *trace = &amd64_cc1_trace[(start + i) % AMD64_CC1_TRACE_COUNT];
        printk("cc1[%02u] rip=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx rbp=%#llx r8=%#llx r9=%#llx r12=%#llx bytes=",
               i,
               (unsigned long long) trace->rip,
               (unsigned long long) trace->rax,
               (unsigned long long) trace->rbx,
               (unsigned long long) trace->rcx,
               (unsigned long long) trace->rdx,
               (unsigned long long) trace->rsi,
               (unsigned long long) trace->rdi,
               (unsigned long long) trace->rsp,
               (unsigned long long) trace->rbp,
               (unsigned long long) trace->r8,
               (unsigned long long) trace->r9,
               (unsigned long long) trace->r12);
        for (unsigned j = 0; j < trace->byte_count; j++)
            printk("%02x%s", trace->bytes[j], j + 1 == trace->byte_count ? "" : " ");
        printk("\n");
    }
}

void dump_amd64_as_trace_task(const struct task *task) {
    if (task == NULL || task->abi != GUEST_ABI_AMD64 || strcmp(task->comm, "as") != 0)
        return;
    if (amd64_as_trace_pid != task->pid)
        return;

    if (amd64_as_state_write_pid == task->pid && amd64_as_state_write_next != 0) {
        unsigned total = amd64_as_state_write_next;
        unsigned count = total < AMD64_AS_STATE_WRITE_COUNT ? total : AMD64_AS_STATE_WRITE_COUNT;
        unsigned start = total >= AMD64_AS_STATE_WRITE_COUNT ? total - AMD64_AS_STATE_WRITE_COUNT : 0;
        printk("amd64 as state writes pid=%d (%u entries):\n", task->pid, count);
        for (unsigned i = 0; i < count; i++) {
            const struct amd64_as_state_write *entry =
                &amd64_as_state_writes[(start + i) % AMD64_AS_STATE_WRITE_COUNT];
            const char *kind = entry->region_kind == amd64_as_state_region_desc ? "desc" : "state";
            printk("as_state_write[%02u] kind=%s index=%u rip=%#llx addr=%#llx size=%u value=%#llx region=%#llx snapshot=%#llx",
                   i,
                   kind,
                   entry->region_index,
                   (unsigned long long) entry->rip,
                   (unsigned long long) entry->addr,
                   entry->size,
                   (unsigned long long) entry->value,
                   (unsigned long long) entry->region_base,
                   (unsigned long long) entry->snapshot_addr);
            if (entry->byte_count == 0) {
                printk(" bytes=?\n");
                continue;
            }
            printk(" bytes=");
            for (unsigned j = 0; j < entry->byte_count; j++)
                printk("%02x%s", entry->bytes[j], j + 1 == entry->byte_count ? "" : " ");
            printk("\n");
        }
    }

    if (amd64_as_event_pid == task->pid && amd64_as_event_next != 0) {
        unsigned total = amd64_as_event_next;
        unsigned count = total < AMD64_AS_EVENT_COUNT ? total : AMD64_AS_EVENT_COUNT;
        unsigned start = total >= AMD64_AS_EVENT_COUNT ? total - AMD64_AS_EVENT_COUNT : 0;
        printk("amd64 as state31 events pid=%d (%u entries):\n", task->pid, count);
        for (unsigned i = 0; i < count; i++) {
            const struct amd64_as_event *event = &amd64_as_events[(start + i) % AMD64_AS_EVENT_COUNT];
            const char *kind = "unknown";
            switch (event->kind) {
            case amd64_as_event_reset_done:
                kind = "reset_done";
                break;
            case amd64_as_event_state31_write:
                kind = "state31_write";
                break;
            case amd64_as_event_state31_check:
                kind = "state31_check";
                break;
            default:
                break;
            }
            printk("as_event[%02u] kind=%s rip=%#llx state31=%#x rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx r12=%#llx\n",
                   i,
                   kind,
                   (unsigned long long) event->rip,
                   event->state31,
                   (unsigned long long) event->rax,
                   (unsigned long long) event->rbx,
                   (unsigned long long) event->rcx,
                   (unsigned long long) event->rdx,
                   (unsigned long long) event->rsi,
                   (unsigned long long) event->rdi,
                   (unsigned long long) event->r12);
        }
    }

    if (amd64_as_suspect_pid == task->pid && amd64_as_suspect_next != 0) {
        unsigned total = amd64_as_suspect_next;
        unsigned count = total < AMD64_AS_SUSPECT_COUNT ? total : AMD64_AS_SUSPECT_COUNT;
        unsigned start = total >= AMD64_AS_SUSPECT_COUNT ? total - AMD64_AS_SUSPECT_COUNT : 0;
        printk("amd64 as suspect ops pid=%d (%u entries):\n", task->pid, count);
        for (unsigned i = 0; i < count; i++) {
            const struct amd64_as_suspect *suspect =
                &amd64_as_suspects[(start + i) % AMD64_AS_SUSPECT_COUNT];
            switch (suspect->kind) {
            case amd64_as_suspect_bt:
                printk("as_suspect[%02u] kind=bt rip=%#llx op=%#x size=%u mem=%u index=%#llx bit=%#llx addr=%#llx lhs=%#llx value=%#llx aux=%#x\n",
                       i,
                       (unsigned long long) suspect->rip,
                       suspect->op,
                       suspect->size,
                       suspect->aux,
                       (unsigned long long) suspect->bit_index,
                       (unsigned long long) suspect->bit,
                       (unsigned long long) suspect->addr,
                       (unsigned long long) suspect->lhs,
                       (unsigned long long) suspect->value,
                       suspect->aux);
                break;
            case amd64_as_suspect_stack:
                printk("as_suspect[%02u] kind=stack rip=%#llx op=%u size=%u old_rsp=%#llx new_rsp=%#llx value=%#llx\n",
                       i,
                       (unsigned long long) suspect->rip,
                       suspect->op,
                       suspect->size,
                       (unsigned long long) suspect->old_rsp,
                       (unsigned long long) suspect->new_rsp,
                       (unsigned long long) suspect->value);
                break;
            default:
                break;
            }
        }
    }

    if (amd64_as_focus_pid == task->pid && amd64_as_focus_next != 0) {
        unsigned total = amd64_as_focus_next;
        unsigned count = total < AMD64_AS_FOCUS_COUNT ? total : AMD64_AS_FOCUS_COUNT;
        unsigned start = total >= AMD64_AS_FOCUS_COUNT ? total - AMD64_AS_FOCUS_COUNT : 0;
        printk("amd64 as focus pid=%d (%u entries):\n", task->pid, count);
        for (unsigned i = 0; i < count; i++) {
            const struct amd64_as_focus *focus =
                &amd64_as_focus[(start + i) % AMD64_AS_FOCUS_COUNT];
            qword_t dword_at_rdx = 0;
            bool have_dword_at_rdx = amd64_trace_read_task_guest(task, focus->rdx,
                    &dword_at_rdx, sizeof(uint32_t));
            char rbx_text[64];
            char rsi_text[64];
            char rdi_text[64];
            bool have_rbx_text = amd64_trace_read_task_guest_cstring(task, focus->rbx,
                    rbx_text, sizeof(rbx_text));
            bool have_rsi_text = amd64_trace_read_task_guest_cstring(task, focus->rsi,
                    rsi_text, sizeof(rsi_text));
            bool have_rdi_text = amd64_trace_read_task_guest_cstring(task, focus->rdi,
                    rdi_text, sizeof(rdi_text));
            printk("as_focus[%02u] rip=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx rbp=%#llx r12=%#llx%s%s%s%s\n",
                   i,
                   (unsigned long long) focus->rip,
                   (unsigned long long) focus->rax,
                   (unsigned long long) focus->rbx,
                   (unsigned long long) focus->rcx,
                   (unsigned long long) focus->rdx,
                   (unsigned long long) focus->rsi,
                   (unsigned long long) focus->rdi,
                   (unsigned long long) focus->rsp,
                   (unsigned long long) focus->rbp,
                   (unsigned long long) focus->r12,
                   have_dword_at_rdx ? "" : " [rdx]=?",
                   have_rbx_text ? "" : " rbx_str=?",
                   have_rsi_text ? "" : " rsi_str=?",
                   have_rdi_text ? "" : " rdi_str=?");
            if (have_dword_at_rdx)
                printk("as_focus[%02u] [rdx]=%#llx\n", i, (unsigned long long) dword_at_rdx);
            if (have_rbx_text)
                printk("as_focus[%02u] rbx_str=\"%s\"\n", i, rbx_text);
            if (have_rsi_text)
                printk("as_focus[%02u] rsi_str=\"%s\"\n", i, rsi_text);
            if (have_rdi_text)
                printk("as_focus[%02u] rdi_str=\"%s\"\n", i, rdi_text);
        }
    }

    unsigned total = amd64_as_trace_next;
    if (total == 0)
        return;

    unsigned count = total < AMD64_AS_TRACE_COUNT ? total : AMD64_AS_TRACE_COUNT;
    unsigned start = total >= AMD64_AS_TRACE_COUNT ? total - AMD64_AS_TRACE_COUNT : 0;

    bool have_error_window = false;
    unsigned window_first = 0;
    unsigned window_count = count;
    unsigned trigger_index = 0;
    qword_t trigger_rip = 0;
    for (unsigned i = 0; i < count; i++) {
        const struct amd64_as_trace *trace = &amd64_as_trace[(start + i) % AMD64_AS_TRACE_COUNT];
        if (!amd64_as_is_error_path_rip(trace->rip))
            continue;

        unsigned pre = i < AMD64_AS_ERROR_PRE_COUNT ? i : AMD64_AS_ERROR_PRE_COUNT;
        unsigned post = count - i;
        if (post > AMD64_AS_ERROR_POST_COUNT)
            post = AMD64_AS_ERROR_POST_COUNT;
        window_first = i - pre;
        window_count = pre + post;
        trigger_index = i;
        trigger_rip = trace->rip;
        have_error_window = true;
        break;
    }

    if (have_error_window) {
        printk("amd64 as trace pid=%d (%u entries, showing %u around error path rip=%#llx at trace index=%u):\n",
               task->pid,
               count,
               window_count,
               (unsigned long long) trigger_rip,
               trigger_index);
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr,
                    "amd64 as trace pid=%d (%u entries, showing %u around error path rip=%#llx at trace index=%u):\n",
                    task->pid,
                    count,
                    window_count,
                    (unsigned long long) trigger_rip,
                    trigger_index);
        }
    } else {
        printk("amd64 as trace pid=%d (%u entries):\n", task->pid, count);
        if (amd64_as_stderr_enabled())
            fprintf(stderr, "amd64 as trace pid=%d (%u entries):\n", task->pid, count);
    }

    for (unsigned i = 0; i < window_count; i++) {
        unsigned trace_index = window_first + i;
        const struct amd64_as_trace *trace =
            &amd64_as_trace[(start + trace_index) % AMD64_AS_TRACE_COUNT];
        printk("as[%02u] rip=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx rbp=%#llx r8=%#llx r9=%#llx r12=%#llx bytes=",
               trace_index,
               (unsigned long long) trace->rip,
               (unsigned long long) trace->rax,
               (unsigned long long) trace->rbx,
               (unsigned long long) trace->rcx,
               (unsigned long long) trace->rdx,
               (unsigned long long) trace->rsi,
               (unsigned long long) trace->rdi,
               (unsigned long long) trace->rsp,
               (unsigned long long) trace->rbp,
               (unsigned long long) trace->r8,
               (unsigned long long) trace->r9,
               (unsigned long long) trace->r12);
        for (unsigned j = 0; j < trace->byte_count; j++)
            printk("%02x%s", trace->bytes[j], j + 1 == trace->byte_count ? "" : " ");
        printk("\n");
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr,
                    "as[%02u] rip=%#llx rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx rbp=%#llx r8=%#llx r9=%#llx r12=%#llx bytes=",
                    trace_index,
                    (unsigned long long) trace->rip,
                    (unsigned long long) trace->rax,
                    (unsigned long long) trace->rbx,
                    (unsigned long long) trace->rcx,
                    (unsigned long long) trace->rdx,
                    (unsigned long long) trace->rsi,
                    (unsigned long long) trace->rdi,
                    (unsigned long long) trace->rsp,
                    (unsigned long long) trace->rbp,
                    (unsigned long long) trace->r8,
                    (unsigned long long) trace->r9,
                    (unsigned long long) trace->r12);
            for (unsigned j = 0; j < trace->byte_count; j++)
                fprintf(stderr, "%02x%s", trace->bytes[j], j + 1 == trace->byte_count ? "" : " ");
            fprintf(stderr, "\n");
        }
    }
}

void dump_amd64_as_state_task(const struct task *task) {
    if (task == NULL || task->abi != GUEST_ABI_AMD64 || strcmp(task->comm, "as") != 0)
        return;

    qword_t image_base = 0;
    if (!amd64_resolve_task_image_base(task, &image_base)) {
        printk("amd64 as state: failed to resolve image base\n");
        if (amd64_as_stderr_enabled())
            fprintf(stderr, "amd64 as state: failed to resolve image base\n");
        return;
    }

    qword_t state_addr = image_base + AMD64_AS_STATE_BLOCK_OFFSET;
    uint8_t state[AMD64_AS_STATE_DUMP_SIZE] = {};
    if (!amd64_trace_read_task_guest(task, state_addr, state, sizeof(state))) {
        printk("amd64 as state: image_base=%#llx state=%#llx unreadable\n",
               (unsigned long long) image_base,
               (unsigned long long) state_addr);
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr, "amd64 as state: image_base=%#llx state=%#llx unreadable\n",
                    (unsigned long long) image_base,
                    (unsigned long long) state_addr);
        }
        return;
    }

    uint32_t slot_f8 = 0;
    uint8_t slot_fc = 0;
    uint8_t slot_100 = 0;
    uint32_t slot_124 = 0;
    uint32_t slot_104 = 0;
    uint32_t slot_108 = 0;
    uint32_t slot_10c = 0;
    uint32_t slot_110 = 0;
    uint32_t slot_114 = 0;
    uint32_t slot_118 = 0;
    uint64_t slot_b0 = 0;
    uint64_t slot_b8 = 0;
    uint64_t slot_c0 = 0;
    uint64_t slot_c8 = 0;
    uint64_t slot_128 = 0;
    bool have_f8 = amd64_trace_read_task_guest(task, state_addr + 0xf8, &slot_f8, sizeof(slot_f8));
    bool have_fc = amd64_trace_read_task_guest(task, state_addr + 0xfc, &slot_fc, sizeof(slot_fc));
    bool have_100 = amd64_trace_read_task_guest(task, state_addr + 0x100, &slot_100, sizeof(slot_100));
    bool have_104 = amd64_trace_read_task_u32(task, state_addr + 0x104, &slot_104);
    bool have_108 = amd64_trace_read_task_u32(task, state_addr + 0x108, &slot_108);
    bool have_10c = amd64_trace_read_task_u32(task, state_addr + 0x10c, &slot_10c);
    bool have_110 = amd64_trace_read_task_u32(task, state_addr + 0x110, &slot_110);
    bool have_114 = amd64_trace_read_task_u32(task, state_addr + 0x114, &slot_114);
    bool have_118 = amd64_trace_read_task_u32(task, state_addr + 0x118, &slot_118);
    bool have_124 = amd64_trace_read_task_guest(task, state_addr + 0x124, &slot_124, sizeof(slot_124));
    bool have_b0 = amd64_trace_read_task_u64(task, state_addr + 0xb0, &slot_b0);
    bool have_b8 = amd64_trace_read_task_u64(task, state_addr + 0xb8, &slot_b8);
    bool have_c0 = amd64_trace_read_task_u64(task, state_addr + 0xc0, &slot_c0);
    bool have_c8 = amd64_trace_read_task_u64(task, state_addr + 0xc8, &slot_c8);
    bool have_128 = amd64_trace_read_task_u64(task, state_addr + 0x128, &slot_128);

    printk("amd64 as state: image_base=%#llx state=%#llx op=%02x%02x mode=%#x flags=%#x extra=%#x state31=%#x%s%s%s%s\n",
           (unsigned long long) image_base,
           (unsigned long long) state_addr,
           state[5],
           state[4],
           state[6],
           state[8],
           state[0xb],
           state[0x31],
           have_f8 ? "" : " f8=?",
           have_fc ? "" : " fc=?",
           have_100 ? "" : " 100=?",
           have_124 ? "" : " 124=?");
    if (amd64_as_stderr_enabled()) {
        fprintf(stderr,
                "amd64 as state: image_base=%#llx state=%#llx op=%02x%02x mode=%#x flags=%#x extra=%#x state31=%#x%s%s%s%s\n",
                (unsigned long long) image_base,
                (unsigned long long) state_addr,
                state[5],
                state[4],
                state[6],
                state[8],
                state[0xb],
                state[0x31],
                have_f8 ? "" : " f8=?",
                have_fc ? "" : " fc=?",
                have_100 ? "" : " 100=?",
                have_124 ? "" : " 124=?");
    }
    if (have_f8 || have_fc || have_100 || have_124) {
        printk("amd64 as state ext: slot_f8=%#x slot_fc=%#x slot_100=%#x slot_124=%#x\n",
               have_f8 ? slot_f8 : 0,
               have_fc ? slot_fc : 0,
               have_100 ? slot_100 : 0,
               have_124 ? slot_124 : 0);
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr,
                    "amd64 as state ext: slot_f8=%#x slot_fc=%#x slot_100=%#x slot_124=%#x\n",
                    have_f8 ? slot_f8 : 0,
                    have_fc ? slot_fc : 0,
                    have_100 ? slot_100 : 0,
                    have_124 ? slot_124 : 0);
        }
    }
    if (have_104 || have_108 || have_10c || have_110 || have_114 || have_118) {
        printk("amd64 as state ext2: slot_104=%#x slot_108=%#x slot_10c=%#x slot_110=%#x slot_114=%#x slot_118=%#x\n",
               have_104 ? slot_104 : 0,
               have_108 ? slot_108 : 0,
               have_10c ? slot_10c : 0,
               have_110 ? slot_110 : 0,
               have_114 ? slot_114 : 0,
               have_118 ? slot_118 : 0);
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr,
                    "amd64 as state ext2: slot_104=%#x slot_108=%#x slot_10c=%#x slot_110=%#x slot_114=%#x slot_118=%#x\n",
                    have_104 ? slot_104 : 0,
                    have_108 ? slot_108 : 0,
                    have_10c ? slot_10c : 0,
                    have_110 ? slot_110 : 0,
                    have_114 ? slot_114 : 0,
                    have_118 ? slot_118 : 0);
        }
    }
    if (have_b0 || have_b8 || have_c0 || have_c8 || have_128) {
        printk("amd64 as ptrs: slot_b0=%#llx slot_b8=%#llx slot_c0=%#llx slot_c8=%#llx slot_128=%#llx\n",
               (unsigned long long) (have_b0 ? slot_b0 : 0),
               (unsigned long long) (have_b8 ? slot_b8 : 0),
               (unsigned long long) (have_c0 ? slot_c0 : 0),
               (unsigned long long) (have_c8 ? slot_c8 : 0),
               (unsigned long long) (have_128 ? slot_128 : 0));
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr,
                    "amd64 as ptrs: slot_b0=%#llx slot_b8=%#llx slot_c0=%#llx slot_c8=%#llx slot_128=%#llx\n",
                    (unsigned long long) (have_b0 ? slot_b0 : 0),
                    (unsigned long long) (have_b8 ? slot_b8 : 0),
                    (unsigned long long) (have_c0 ? slot_c0 : 0),
                    (unsigned long long) (have_c8 ? slot_c8 : 0),
                    (unsigned long long) (have_128 ? slot_128 : 0));
        }
    }

    for (unsigned i = 0; i < sizeof(state); i += 16) {
        printk("amd64 as state[%02x]: "
               "%02x %02x %02x %02x %02x %02x %02x %02x "
               "%02x %02x %02x %02x %02x %02x %02x %02x\n",
               i,
               state[i + 0], state[i + 1], state[i + 2], state[i + 3],
               state[i + 4], state[i + 5], state[i + 6], state[i + 7],
               state[i + 8], state[i + 9], state[i + 10], state[i + 11],
               state[i + 12], state[i + 13], state[i + 14], state[i + 15]);
    }

    for (unsigned i = 0; i <= 4; i++) {
        uint32_t slot_1c = 0, slot_48 = 0, slot_88 = 0, slot_9c = 0;
        uint64_t ptr = 0;
        bool have_1c = amd64_trace_read_task_u32(task, state_addr + 0x1c + (qword_t) i * 4, &slot_1c);
        bool have_48 = amd64_trace_read_task_u32(task, state_addr + 0x48 + (qword_t) i * 4, &slot_48);
        bool have_88 = amd64_trace_read_task_u32(task, state_addr + 0x88 + (qword_t) i * 4, &slot_88);
        bool have_9c = amd64_trace_read_task_u32(task, state_addr + 0x9c + (qword_t) i * 4, &slot_9c);
        bool have_ptr = amd64_trace_read_task_u64(task, state_addr + 0x60 + (qword_t) i * 8, &ptr);
        amd64_dump_as_descriptor_task(task, i, have_ptr ? ptr : 0,
                                      have_1c ? slot_1c : 0,
                                      have_48 ? slot_48 : 0,
                                      have_88 ? slot_88 : 0,
                                      have_9c ? slot_9c : 0);
    }
}

void dump_amd64_as_stack_task(const struct task *task) {
    if (task == NULL || task->abi != GUEST_ABI_AMD64 || strcmp(task->comm, "as") != 0)
        return;

    const struct cpu_state *cpu = &task->cpu;
    qword_t rsp = cpu->amd64_regs[amd64_rsp];
    qword_t rbp = cpu->amd64_regs[amd64_rbp];

    printk("amd64 as stack pid=%d rip=%#llx rsp=%#llx rbp=%#llx\n",
           task->pid,
           (unsigned long long) cpu->amd64_rip,
           (unsigned long long) rsp,
           (unsigned long long) rbp);
    if (amd64_as_stderr_enabled()) {
        fprintf(stderr, "amd64 as stack pid=%d rip=%#llx rsp=%#llx rbp=%#llx\n",
                task->pid,
                (unsigned long long) cpu->amd64_rip,
                (unsigned long long) rsp,
                (unsigned long long) rbp);
    }

    for (unsigned i = 0; i < 12; i++) {
        qword_t addr = rsp + (qword_t) i * 8;
        qword_t value = 0;
        if (amd64_trace_read_task_guest(task, addr, &value, sizeof(value))) {
            printk("as stack[%02u] addr=%#llx value=%#llx%s\n",
                   i,
                   (unsigned long long) addr,
                   (unsigned long long) value,
                   addr == rbp ? " <rbp>" : "");
            if (amd64_as_stderr_enabled()) {
                fprintf(stderr, "as stack[%02u] addr=%#llx value=%#llx%s\n",
                        i,
                        (unsigned long long) addr,
                        (unsigned long long) value,
                        addr == rbp ? " <rbp>" : "");
            }
        } else {
            printk("as stack[%02u] addr=%#llx unreadable%s\n",
                   i,
                   (unsigned long long) addr,
                   addr == rbp ? " <rbp>" : "");
            if (amd64_as_stderr_enabled()) {
                fprintf(stderr, "as stack[%02u] addr=%#llx unreadable%s\n",
                        i,
                        (unsigned long long) addr,
                        addr == rbp ? " <rbp>" : "");
            }
        }
    }

    qword_t frame = rbp;
    for (unsigned depth = 0; depth < 4; depth++) {
        qword_t next_rbp = 0;
        qword_t return_rip = 0;
        if (!amd64_trace_read_task_guest(task, frame, &next_rbp, sizeof(next_rbp)) ||
                !amd64_trace_read_task_guest(task, frame + 8, &return_rip, sizeof(return_rip))) {
            printk("as frame[%u] rbp=%#llx unreadable\n",
                   depth, (unsigned long long) frame);
            if (amd64_as_stderr_enabled())
                fprintf(stderr, "as frame[%u] rbp=%#llx unreadable\n",
                        depth, (unsigned long long) frame);
            break;
        }
        printk("as frame[%u] rbp=%#llx next=%#llx ret=%#llx\n",
               depth,
               (unsigned long long) frame,
               (unsigned long long) next_rbp,
               (unsigned long long) return_rip);
        if (amd64_as_stderr_enabled()) {
            fprintf(stderr, "as frame[%u] rbp=%#llx next=%#llx ret=%#llx\n",
                    depth,
                    (unsigned long long) frame,
                    (unsigned long long) next_rbp,
                    (unsigned long long) return_rip);
        }
        if (next_rbp <= frame || (next_rbp & 7) != 0)
            break;
        frame = next_rbp;
    }
}
