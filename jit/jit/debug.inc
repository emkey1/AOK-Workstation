// Part of jit/jit.c, which #includes it here: the debugging and statistics
// switches: compile timing, the cc1 trace, the chaining switches, the amd64
// compile statistics and the i386 single-step and no-cache switches. Not
// compiled on its own: kept in jit.c's translation unit, which the run loops
// share: their helpers inline into the hottest path there is.

// ---- Optional compile-time timing (ISH_JIT_TIMING=1) ---------------------
// Measures wall time actually spent inside block translation (decode + gen +
// hle_try_emit), isolated from everything else a process does (page faults,
// syscalls, interpreter execution, application logic). This is the Phase-0
// measurement for the persistent JIT code cache proposal
// (jit_code_cache_plan.md): translation's share of a workload's wall time is
// the ceiling on what a warm code cache (bundle-load memcpy instead of
// decode+gen) could ever save. Off by default -- clock_gettime() around every
// block compile is measurable overhead on its own, so this must never run
// unconditionally. Mirrors amd64_jit_stats_enabled/hle_stats' lazy-getenv +
// atomic-counter + dup'd-stderr-at-exit pattern (see cli_halt in main.c).
static atomic_ullong jit_timing_ns_total;
static atomic_ulong jit_timing_count_total;
static atomic_ullong jit_timing_bytes_total; // sum of compiled code[] sizes, in bytes -- estimates what an on-disk cache would need to store
static atomic_ullong jit_timing_ns_by_arch[JIT_TIMING_ARCHS];
static atomic_ulong jit_timing_count_by_arch[JIT_TIMING_ARCHS];
static atomic_ulong jit_timing_inherited_by_arch[JIT_TIMING_ARCHS]; // of those, copied from the parent (jit_fork)
static const char *const jit_timing_arch_names[JIT_TIMING_ARCHS] = {"i386", "amd64", "arm64", "riscv64", "ppc64"};

// -1 until the first compile reads ISH_JIT_TIMING; /proc/ish/jit_timing can
// turn it on and off at run time (the app has no environment to set).
static atomic_int jit_timing_state = -1;

static bool jit_timing_enabled(void) {
    int state = atomic_load_explicit(&jit_timing_state, memory_order_relaxed);
    if (state == -1) {
        int env = getenv("ISH_JIT_TIMING") != NULL ? 1 : 0;
        atomic_compare_exchange_strong(&jit_timing_state, &state, env);
        state = atomic_load_explicit(&jit_timing_state, memory_order_relaxed);
    }
    return state == 1;
}

static unsigned long long jit_timing_now_ns(void) {
    // RAW: Darwin's CLOCK_MONOTONIC ticks in microseconds, coarser than one
    // block's translation.
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (unsigned long long) ts.tv_sec * 1000000000ULL + (unsigned long long) ts.tv_nsec;
}

static void jit_timing_note(unsigned arch_idx, unsigned long long elapsed_ns, size_t bytes) {
    atomic_fetch_add_explicit(&jit_timing_ns_total, elapsed_ns, memory_order_relaxed);
    atomic_fetch_add_explicit(&jit_timing_count_total, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&jit_timing_bytes_total, bytes, memory_order_relaxed);
    atomic_fetch_add_explicit(&jit_timing_ns_by_arch[arch_idx], elapsed_ns, memory_order_relaxed);
    atomic_fetch_add_explicit(&jit_timing_count_by_arch[arch_idx], 1, memory_order_relaxed);
}

// /proc/ish/jit_timing: writing 1 zeroes the counters and starts counting,
// so a workload can be measured on its own inside the app; 0 stops.
void jit_timing_set(bool on) {
    if (on) {
        atomic_store_explicit(&jit_timing_ns_total, 0, memory_order_relaxed);
        atomic_store_explicit(&jit_timing_count_total, 0, memory_order_relaxed);
        atomic_store_explicit(&jit_timing_bytes_total, 0, memory_order_relaxed);
        for (unsigned i = 0; i < JIT_TIMING_ARCHS; i++) {
            atomic_store_explicit(&jit_timing_ns_by_arch[i], 0, memory_order_relaxed);
            atomic_store_explicit(&jit_timing_count_by_arch[i], 0, memory_order_relaxed);
            atomic_store_explicit(&jit_timing_inherited_by_arch[i], 0, memory_order_relaxed);
        }
    }
    atomic_store_explicit(&jit_timing_state, on ? 1 : 0, memory_order_relaxed);
}

void jit_timing_get(struct jit_timing_stats *stats) {
    stats->enabled = jit_timing_enabled();
    stats->bytes = atomic_load_explicit(&jit_timing_bytes_total, memory_order_relaxed);
    for (unsigned i = 0; i < JIT_TIMING_ARCHS; i++) {
        stats->arch[i] = jit_timing_arch_names[i];
        stats->ns[i] = atomic_load_explicit(&jit_timing_ns_by_arch[i], memory_order_relaxed);
        stats->blocks[i] = atomic_load_explicit(&jit_timing_count_by_arch[i], memory_order_relaxed);
        stats->inherited[i] = atomic_load_explicit(&jit_timing_inherited_by_arch[i], memory_order_relaxed);
    }
}

// dup'd from stderr by main.c before guest teardown closes the (possibly
// shared) host stderr fd -- see the hle_stats_fd comment in main.c, same
// reason applies here since this also dumps from cli_halt.
int jit_timing_stats_fd = 2;

void jit_timing_dump(void) {
    if (!jit_timing_enabled())
        return;
    unsigned long long total_ns = atomic_load_explicit(&jit_timing_ns_total, memory_order_relaxed);
    unsigned long total_count = atomic_load_explicit(&jit_timing_count_total, memory_order_relaxed);
    unsigned long long total_bytes = atomic_load_explicit(&jit_timing_bytes_total, memory_order_relaxed);
    dprintf(jit_timing_stats_fd,
            "jit-timing: %lu blocks compiled, %llu.%03llu ms total, %llu bytes of code[]\n",
            total_count, total_ns / 1000000ULL, (total_ns / 1000ULL) % 1000ULL, total_bytes);
    for (unsigned i = 0; i < JIT_TIMING_ARCHS; i++) {
        unsigned long count = atomic_load_explicit(&jit_timing_count_by_arch[i], memory_order_relaxed);
        if (count == 0)
            continue;
        unsigned long long ns = atomic_load_explicit(&jit_timing_ns_by_arch[i], memory_order_relaxed);
        dprintf(jit_timing_stats_fd, "jit-timing:   %-8s blocks=%lu ns_total=%llu ns_avg=%llu inherited=%lu\n",
                jit_timing_arch_names[i], count, ns, ns / count,
                atomic_load_explicit(&jit_timing_inherited_by_arch[i], memory_order_relaxed));
    }
    struct jit_xcache_stats xc;
    jit_xcache_get(&xc);
    if (xc.enabled)
        dprintf(jit_timing_stats_fd, "jit-timing:   exec cache hits=%lu misses=%lu stored=%lu refused=%lu bytes=%llu\n",
                xc.hits, xc.misses, xc.stored, xc.refused, xc.bytes);
}
static atomic_bool amd64_jit_enabled = true;
static atomic_ulong amd64_jit_compile_attempts;
static atomic_ulong amd64_jit_compile_successes;
static atomic_ulong amd64_jit_compile_fallbacks;
static atomic_ulong amd64_jit_compile_fallback_by_key[512];
static pthread_mutex_t i386_single_step_comm_lock = PTHREAD_MUTEX_INITIALIZER;
static char i386_single_step_comm[16] = "";
static pthread_mutex_t i386_no_cache_comm_lock = PTHREAD_MUTEX_INITIALIZER;
static char i386_no_cache_comm[16] = "";
static pthread_mutex_t i386_special_trace_lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t_ i386_special_trace_tgid;
static char i386_special_trace_comm[16] = "";
static unsigned i386_special_trace_count;

#define AMD64_CC1_JIT_TRACE_COUNT 128
struct amd64_cc1_jit_trace {
    guest_addr_t block_addr;
    uint8_t bytes[8];
    bool have_bytes;
    qword_t before_rip;
    qword_t after_rip;
    qword_t before_rsp;
    qword_t after_rsp;
    qword_t before_rax;
    qword_t after_rax;
    qword_t before_rdi;
    qword_t after_rdi;
    qword_t before_rsi;
    qword_t after_rsi;
    qword_t before_rdx;
    qword_t after_rdx;
    qword_t before_rcx;
    qword_t after_rcx;
    dword_t before_eflags;
    dword_t after_eflags;
    int interrupt;
};

static struct amd64_cc1_jit_trace amd64_cc1_jit_trace[AMD64_CC1_JIT_TRACE_COUNT];
static unsigned amd64_cc1_jit_trace_next;
static pid_t_ amd64_cc1_jit_trace_pid;

static inline bool amd64_cc1_jit_trace_enabled(void) {
    // Diagnostic ring buffer for bisecting cc1 JIT issues. OFF unless
    // ISH_AMD64_CC1_TRACE is set: it snapshots the full guest cpu_state on every
    // compiled block, which is pure overhead on a normal compile. Gated per
    // compiled block in the amd64 frontend; only "cc1" begins with 'c', so the
    // one-byte pre-filter skips the strcmp for every other guest.
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_AMD64_CC1_TRACE") != NULL ? 1 : 0;
    if (!enabled)
        return false;
    return current != NULL &&
        current->abi == GUEST_ABI_AMD64 &&
        current->comm[0] == 'c' &&
        strcmp(current->comm, "cc1") == 0;
}

enum amd64_cc1_force_interp_mode {
    amd64_cc1_force_interp_none = 0,
    amd64_cc1_force_interp_all,
    amd64_cc1_force_interp_suspect_ranges,
    amd64_cc1_force_interp_suspect_ranges_wide,
};

static int amd64_cc1_force_interp_mode(void) {
    static int mode = -1;
    if (mode != -1)
        return mode;

    const char *value = getenv("ISH_AMD64_CC1_FORCE_INTERP");
    if (value == NULL) {
        // Default OFF: cc1 runs under the JIT like every other guest. This was
        // force_interp_all while bisecting a cc1 miscompile that no longer
        // reproduces (JIT-vs-interp .o output is byte-identical across the
        // corpus); forcing the interpreter makes every gcc/g++ compile ~3x
        // slower. Set ISH_AMD64_CC1_FORCE_INTERP=1 to re-enable if a regression
        // turns up.
        mode = amd64_cc1_force_interp_none;
        return mode;
    }
    if (strcmp(value, "1") == 0 ||
            strcmp(value, "true") == 0 || strcmp(value, "on") == 0 ||
            strcmp(value, "yes") == 0 || strcmp(value, "all") == 0) {
        mode = amd64_cc1_force_interp_all;
        return mode;
    }
    if (strcmp(value, "ranges") == 0 || strcmp(value, "suspect") == 0 ||
            strcmp(value, "narrow") == 0) {
        mode = amd64_cc1_force_interp_suspect_ranges;
        return mode;
    }
    if (strcmp(value, "ranges-wide") == 0 || strcmp(value, "suspect-wide") == 0 ||
            strcmp(value, "wide") == 0) {
        mode = amd64_cc1_force_interp_suspect_ranges_wide;
        return mode;
    }
    mode = amd64_cc1_force_interp_none;
    return mode;
}

static bool amd64_cc1_force_interp_block(guest_addr_t ip) {
    // env-driven RIP-range force-interp, for bisecting an amd64 JIT bug in ANY
    // guest: ISH_AMD64_FORCE_INTERP_LO/_HI (hex) force blocks in [LO, HI) to the
    // interpreter. Read once per process (so each bisection run picks its own range).
    static int range_init = 0;
    static guest_addr_t range_lo = 0, range_hi = 0;
    if (!range_init) {
        const char *lo = getenv("ISH_AMD64_FORCE_INTERP_LO");
        const char *hi = getenv("ISH_AMD64_FORCE_INTERP_HI");
        if (lo != NULL && hi != NULL) {
            range_lo = (guest_addr_t) strtoull(lo, NULL, 0);
            range_hi = (guest_addr_t) strtoull(hi, NULL, 0);
        }
        range_init = 1;
    }
    if (range_hi != 0 && current != NULL && current->abi == GUEST_ABI_AMD64 &&
            ip >= range_lo && ip < range_hi)
        return true;

    if (!amd64_cc1_jit_trace_enabled())
        return false;

    switch (amd64_cc1_force_interp_mode()) {
    case amd64_cc1_force_interp_all:
        return true;
    case amd64_cc1_force_interp_suspect_ranges:
        return (ip >= 0x7ffffdf9f03eull && ip <= 0x7ffffdf9f17eull) ||
            (ip >= 0x7ffffdf83480ull && ip <= 0x7ffffdf83814ull) ||
            (ip >= 0x7ffffdf83a3aull && ip <= 0x7ffffdf83d99ull) ||
            (ip >= 0xf6b080ull && ip <= 0xf7832eull) ||
            (ip >= 0x7ffffdc1adb8ull && ip <= 0x7ffffdc2730dull) ||
            (ip >= 0x7ffffdc88398ull && ip <= 0x7ffffdc8859dull);
    case amd64_cc1_force_interp_suspect_ranges_wide:
        return (ip >= 0x7ffffdf9f03eull && ip <= 0x7ffffdf9f17eull) ||
            (ip >= 0x7ffffdf83480ull && ip <= 0x7ffffdf83814ull) ||
            (ip >= 0x7ffffdf83a3aull && ip <= 0x7ffffdf83d99ull) ||
            (ip >= 0xf6b080ull && ip <= 0xf7832eull) ||
            (ip >= 0x7ffffdc1adb8ull && ip <= 0x7ffffdc2730dull) ||
            (ip >= 0x7ffffdc88398ull && ip <= 0x7ffffdc8859dull) ||
            (ip >= 0x7ffffdc9a330ull && ip <= 0x7ffffdc9a663ull) ||
            (ip >= 0x7ffffdcb83e3ull && ip <= 0x7ffffdcb847bull);
    default:
        return false;
    }
}

static void amd64_cc1_jit_trace_record(guest_addr_t block_addr,
        struct tlb *tlb,
        const struct cpu_state *before, const struct cpu_state *after, int interrupt) {
    struct amd64_cc1_jit_trace *trace;
    if (!amd64_cc1_jit_trace_enabled())
        return;
    if (amd64_cc1_jit_trace_pid != current->pid) {
        memset(amd64_cc1_jit_trace, 0, sizeof(amd64_cc1_jit_trace));
        amd64_cc1_jit_trace_next = 0;
        amd64_cc1_jit_trace_pid = current->pid;
    }
    trace = &amd64_cc1_jit_trace[amd64_cc1_jit_trace_next++ % AMD64_CC1_JIT_TRACE_COUNT];
    memset(trace, 0, sizeof(*trace));
    trace->block_addr = block_addr;
    trace->have_bytes = tlb != NULL && tlb_read(tlb, block_addr, trace->bytes, sizeof(trace->bytes));
    trace->before_rip = before->amd64_rip;
    trace->after_rip = after->amd64_rip;
    trace->before_rsp = before->amd64_regs[amd64_rsp];
    trace->after_rsp = after->amd64_regs[amd64_rsp];
    trace->before_rax = before->amd64_regs[amd64_rax];
    trace->after_rax = after->amd64_regs[amd64_rax];
    trace->before_rdi = before->amd64_regs[amd64_rdi];
    trace->after_rdi = after->amd64_regs[amd64_rdi];
    trace->before_rsi = before->amd64_regs[amd64_rsi];
    trace->after_rsi = after->amd64_regs[amd64_rsi];
    trace->before_rdx = before->amd64_regs[amd64_rdx];
    trace->after_rdx = after->amd64_regs[amd64_rdx];
    trace->before_rcx = before->amd64_regs[amd64_rcx];
    trace->after_rcx = after->amd64_regs[amd64_rcx];
    trace->before_eflags = before->eflags;
    trace->after_eflags = after->eflags;
    trace->interrupt = interrupt;
}

void dump_amd64_cc1_jit_trace(const struct cpu_state *cpu) {
    unsigned total, count, start, i;
    (void) cpu;
    if (!amd64_cc1_jit_trace_enabled())
        return;
    if (amd64_cc1_jit_trace_pid != current->pid)
        return;
    total = amd64_cc1_jit_trace_next;
    if (total == 0)
        return;
    count = total < AMD64_CC1_JIT_TRACE_COUNT ? total : AMD64_CC1_JIT_TRACE_COUNT;
    start = total >= AMD64_CC1_JIT_TRACE_COUNT ? total - AMD64_CC1_JIT_TRACE_COUNT : 0;
    printk("amd64 cc1 jit trace (%u entries):\n", count);
    for (i = 0; i < count; i++) {
        const struct amd64_cc1_jit_trace *trace =
            &amd64_cc1_jit_trace[(start + i) % AMD64_CC1_JIT_TRACE_COUNT];
        printk("cc1-jit[%03u] block=%#llx int=%d rip=%#llx->%#llx rsp=%#llx->%#llx rax=%#llx->%#llx rdi=%#llx->%#llx rsi=%#llx->%#llx rdx=%#llx->%#llx rcx=%#llx->%#llx eflags=%#x->%#x\n",
               i,
               (unsigned long long) trace->block_addr,
               trace->interrupt,
               (unsigned long long) trace->before_rip,
               (unsigned long long) trace->after_rip,
               (unsigned long long) trace->before_rsp,
               (unsigned long long) trace->after_rsp,
               (unsigned long long) trace->before_rax,
               (unsigned long long) trace->after_rax,
               (unsigned long long) trace->before_rdi,
               (unsigned long long) trace->after_rdi,
               (unsigned long long) trace->before_rsi,
               (unsigned long long) trace->after_rsi,
               (unsigned long long) trace->before_rdx,
               (unsigned long long) trace->after_rdx,
               (unsigned long long) trace->before_rcx,
               (unsigned long long) trace->after_rcx,
               trace->before_eflags,
               trace->after_eflags);
        if (trace->have_bytes) {
            printk("cc1-jit[%03u] bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                   i,
                   trace->bytes[0], trace->bytes[1], trace->bytes[2], trace->bytes[3],
                   trace->bytes[4], trace->bytes[5], trace->bytes[6], trace->bytes[7]);
        }
    }
}

// ISH_AMD64_NOCHAIN=1: leave the amd64 frontend's branch words unpatched, so
// every block boundary round-trips to C instead of dispatching through
// amd64_chain. Bisection hatch for suspected chaining bugs -- the tagging and
// amd64_branch_dispatch paths still run, so it isolates the patch itself.
// Cached like the gates above: the check sits in the frontend's per-block
// patch loop, where a live getenv() would be a strlen-ing library call on the
// hot path.
static inline __attribute__((always_inline)) bool amd64_jit_chaining_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_AMD64_NOCHAIN") == NULL ? 1 : 0;
    return enabled == 1;
}

// Bisection hatches for the i386 frontend's block linking, mirroring
// ISH_AMD64_NOCHAIN above. Cached, because the checks sit in the per-block
// link loop where a live getenv() would be a strlen-ing library call on the
// hot path.
//   ISH_I386_NOCHAIN=1     -- link nothing; every block boundary round-trips
//                             to C (isolates chaining as a whole).
//   ISH_I386_NOBACKCHAIN=1 -- link forward edges only, the pre-2026-08
//                             behaviour (isolates backward-edge linking).
static inline __attribute__((always_inline)) bool i386_jit_chaining_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_I386_NOCHAIN") == NULL ? 1 : 0;
    return enabled == 1;
}

static inline __attribute__((always_inline)) bool i386_jit_back_chaining_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_I386_NOBACKCHAIN") == NULL ? 1 : 0;
    return enabled == 1;
}

// ISH_I386_CHAIN_MAX=N: patch at most N backward edges, then stop. Counted
// bisect for a suspected bad backward link -- the amd64 chaining postmortem
// credits exactly this knob with naming the failing edge quickly.
static long i386_back_chain_budget_remaining(void) {
    static long limit = -2; // -2 = unread, -1 = unlimited
    if (limit == -2) {
        const char *v = getenv("ISH_I386_CHAIN_MAX");
        limit = v != NULL ? strtol(v, NULL, 0) : -1;
    }
    if (limit < 0)
        return 1; // unlimited
    static _Atomic long used = 0;
    return atomic_fetch_add(&used, 1) < limit ? 1 : 0;
}

// Single cached gate for the per-block debug machinery in the amd64 frontend
// (force-interp ranges, cc1 JIT trace). All off by default; when so, the frontend
// skips amd64_cc1_force_interp_block() and the cc1 cpu_state snapshot entirely
// rather than calling them on every executed block (the hottest loop in the emu).
static inline bool amd64_frontend_debug_active(void) {
    static int active = -1;
    if (active == -1)
        active = (getenv("ISH_AMD64_FORCE_INTERP_HI") != NULL ||
                  getenv("ISH_AMD64_CC1_TRACE") != NULL) ? 1 : 0;
    return active == 1;
}

static void amd64_jit_debug_impl(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    fputs("[amd64-jit] ", stderr);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
}

// Guard the (varargs) debug call at the call site so the arguments aren't even
// evaluated — let alone the variadic call made — when JIT debug is disabled.
// This runs several times per compiled block / frontend entry, so the bare
// call (which previously only returned early *inside* the function) showed up
// as ~420 sampled stacks in the amd64-JIT hot path.
#define amd64_jit_debug(...) do { \
    if (amd64_jit_debug_enabled()) \
        amd64_jit_debug_impl(__VA_ARGS__); \
} while (0)

static void amd64_jit_note_compile_attempt(void) {
    atomic_fetch_add_explicit(&amd64_jit_compile_attempts, 1, memory_order_relaxed);
}

static void amd64_jit_note_compile_success(void) {
    atomic_fetch_add_explicit(&amd64_jit_compile_successes, 1, memory_order_relaxed);
}

static bool amd64_jit_stats_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_JIT_STATS") != NULL ? 1 : 0;
    return enabled == 1;
}

// Dump the per-opcode JIT fallback counts sorted by frequency, so the
// most-often-unimplemented ops (the ones worth turning into native gadgets
// to cut JIT->interp bridges) rank first. key 0x000-0x0ff = one-byte opcode,
// 0x100-0x1ff = 0F-prefixed (op2). Enable with ISH_TRACE_AMD64_JIT_STATS=1.
static void amd64_jit_dump_fallback_histogram(unsigned long total) {
    struct { unsigned key; unsigned long count; } ent[512];
    unsigned n = 0;
    for (unsigned k = 0; k < 512; k++) {
        unsigned long c = atomic_load_explicit(&amd64_jit_compile_fallback_by_key[k],
                memory_order_relaxed);
        if (c != 0) {
            ent[n].key = k;
            ent[n].count = c;
            n++;
        }
    }
    for (unsigned i = 1; i < n; i++) {
        unsigned key = ent[i].key;
        unsigned long count = ent[i].count;
        unsigned j = i;
        while (j > 0 && ent[j - 1].count < count) {
            ent[j] = ent[j - 1];
            j--;
        }
        ent[j].key = key;
        ent[j].count = count;
    }
    fprintf(stderr, "[amd64-jit-stats] block-fallbacks=%lu distinct-ops=%u (top by frequency):\n", total, n);
    unsigned show = n < 24 ? n : 24;
    for (unsigned i = 0; i < show; i++) {
        unsigned key = ent[i].key;
        unsigned long pm = total ? (1000UL * ent[i].count / total) : 0;
        fprintf(stderr, "[amd64-jit-stats]   %s%02x  count=%lu  (%lu.%lu%%)\n",
               key >= 0x100 ? "0f " : "   ", key & 0xff, ent[i].count, pm / 10, pm % 10);
    }
}

static void amd64_jit_note_compile_fallback(const struct gen_state *state, guest_addr_t ip) {
    unsigned key = (state->amd64_fallback_flags & 0x01)
        ? 0x100u | state->amd64_fallback_op2
        : state->amd64_fallback_opcode;
    unsigned long total = atomic_fetch_add_explicit(&amd64_jit_compile_fallbacks, 1,
            memory_order_relaxed) + 1;
    unsigned long key_total = atomic_fetch_add_explicit(&amd64_jit_compile_fallback_by_key[key], 1,
            memory_order_relaxed) + 1;

    if (amd64_jit_debug_enabled() && (total <= 32 || (total & (total - 1)) == 0)) {
        printk("[amd64-jit] fallback total=%lu op=%s%02x flags=%#x count=%lu ip=%#llx fallback_ip=%#llx attempts=%lu success=%lu comm=%s\n",
               total,
               (state->amd64_fallback_flags & 0x01) ? "0f" : "",
               (state->amd64_fallback_flags & 0x01) ? state->amd64_fallback_op2 : state->amd64_fallback_opcode,
               state->amd64_fallback_flags,
               key_total,
               (unsigned long long) ip,
               (unsigned long long) state->amd64_fallback_ip,
               atomic_load_explicit(&amd64_jit_compile_attempts, memory_order_relaxed),
               atomic_load_explicit(&amd64_jit_compile_successes, memory_order_relaxed),
               current != NULL ? current->comm : "?");
    }

    // Periodic sorted dump (powers of two >= 256) so a single run prints the
    // frequency ranking as it converges, without needing an exit hook.
    // The FIRST fallback is dumped as well as the powers of two from eight up.
    // The whole point of this counter is to answer "is it zero", and a
    // threshold of eight cannot distinguish one fallback from none -- which
    // mattered exactly when the count reached one and there was no way to learn
    // which opcode it was without rebuilding.
    if (amd64_jit_stats_enabled() &&
            (total == 1 || (total >= 8 && (total & (total - 1)) == 0)))
        amd64_jit_dump_fallback_histogram(total);
}

void amd64_jit_compile_stats(unsigned long *attempts, unsigned long *successes,
        unsigned long *fallbacks) {
    if (attempts != NULL)
        *attempts = atomic_load_explicit(&amd64_jit_compile_attempts, memory_order_relaxed);
    if (successes != NULL)
        *successes = atomic_load_explicit(&amd64_jit_compile_successes, memory_order_relaxed);
    if (fallbacks != NULL)
        *fallbacks = atomic_load_explicit(&amd64_jit_compile_fallbacks, memory_order_relaxed);
}

bool amd64_jit_is_enabled(void) {
    return atomic_load_explicit(&amd64_jit_enabled, memory_order_relaxed);
}

void amd64_jit_set_enabled(bool enabled) {
    atomic_store_explicit(&amd64_jit_enabled, enabled, memory_order_relaxed);
}

bool i386_single_step_comm_matches(const char *comm) {
    bool match = false;
    if (comm == NULL || comm[0] == '\0')
        return false;
    pthread_mutex_lock(&i386_single_step_comm_lock);
    match = i386_single_step_comm[0] != '\0' &&
            strcmp(i386_single_step_comm, comm) == 0;
    pthread_mutex_unlock(&i386_single_step_comm_lock);
    return match;
}

void i386_single_step_comm_set(const char *comm) {
    pthread_mutex_lock(&i386_single_step_comm_lock);
    if (comm == NULL) {
        i386_single_step_comm[0] = '\0';
    } else {
        strncpy(i386_single_step_comm, comm, sizeof(i386_single_step_comm));
        i386_single_step_comm[sizeof(i386_single_step_comm) - 1] = '\0';
    }
    pthread_mutex_unlock(&i386_single_step_comm_lock);
}

void i386_single_step_comm_get(char *buf, size_t bufsize) {
    if (buf == NULL || bufsize == 0)
        return;
    pthread_mutex_lock(&i386_single_step_comm_lock);
    strncpy(buf, i386_single_step_comm, bufsize);
    buf[bufsize - 1] = '\0';
    pthread_mutex_unlock(&i386_single_step_comm_lock);
}

bool i386_no_cache_comm_matches(const char *comm) {
    bool match = false;
    if (comm == NULL || comm[0] == '\0')
        return false;
    pthread_mutex_lock(&i386_no_cache_comm_lock);
    match = i386_no_cache_comm[0] != '\0' &&
            strcmp(i386_no_cache_comm, comm) == 0;
    pthread_mutex_unlock(&i386_no_cache_comm_lock);
    return match;
}

void i386_no_cache_comm_set(const char *comm) {
    pthread_mutex_lock(&i386_no_cache_comm_lock);
    if (comm == NULL) {
        i386_no_cache_comm[0] = '\0';
    } else {
        strncpy(i386_no_cache_comm, comm, sizeof(i386_no_cache_comm));
        i386_no_cache_comm[sizeof(i386_no_cache_comm) - 1] = '\0';
    }
    pthread_mutex_unlock(&i386_no_cache_comm_lock);
}

void i386_no_cache_comm_get(char *buf, size_t bufsize) {
    if (buf == NULL || bufsize == 0)
        return;
    pthread_mutex_lock(&i386_no_cache_comm_lock);
    strncpy(buf, i386_no_cache_comm, bufsize);
    buf[bufsize - 1] = '\0';
    pthread_mutex_unlock(&i386_no_cache_comm_lock);
}

void i386_special_trace_reset(pid_t_ tgid, const char *comm) {
    pthread_mutex_lock(&i386_special_trace_lock);
    i386_special_trace_tgid = tgid;
    i386_special_trace_count = 0;
    if (comm == NULL) {
        i386_special_trace_comm[0] = '\0';
    } else {
        strncpy(i386_special_trace_comm, comm, sizeof(i386_special_trace_comm));
        i386_special_trace_comm[sizeof(i386_special_trace_comm) - 1] = '\0';
    }
    pthread_mutex_unlock(&i386_special_trace_lock);
}

void i386_trace_special_op(const char *op, addr_t ip) {
    (void) op;
    (void) ip;
}

void i386_trace_special_reg_op(const char *op, addr_t ip, int reg) {
    (void) op;
    (void) ip;
    (void) reg;
}
