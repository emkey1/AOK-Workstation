// Part of kernel/task.c, which #includes it here: ISH_PTHREAD_CANARY, the watcher over each task thread's struct _pthread.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ISH_PTHREAD_CANARY=1: catch whoever corrupts a task thread's host
// `struct _pthread`.
//
// The pread_stack_thread_race SIGSEGV (docs/TODO.md) faults inside Darwin's
// _pthread_exit reading `self->__cleanup_stack`, which holds 0x100000000 --
// not a pointer. The bill is paid on the victim, in a frame that has nothing
// of ours on it, so the crash report names the victim and says nothing at all
// about who put that value there.
//
// So register every task thread's `self` and spin a watcher over that word.
// What it must NOT be is the point: `__cleanup_stack` heads a list of
// pthread_cleanup_push records, and libpthread pushes one itself inside every
// pthread_cond_wait -- so nonzero is normal, and the first version of this
// canary fired on all twelve runs catching AOK parked in mem_quiesce_park.
// A *valid* head is either NULL or the address of a record on this thread's
// own stack, i.e. somewhere in [self - 4 MB, self). Anything else is the
// crash. The instant one appears, suspend every other thread with the mach
// APIs and dump its registers and frame-pointer backtrace, so the writer is
// caught in the act rather than inferred. Addresses are raw and the report
// prints the main image's slide, so `atos -o build/ish -l <load address>`
// symbolises them.
#if defined(__APPLE__)

#define CANARY_SLOTS 256

struct canary_slot {
    _Atomic(uintptr_t) self;
    uint64_t sig; // snapshot of self[0] taken at registration
    // What __cleanup_stack held the last time it was valid, and the scan pass
    // that saw it. 0 -> 0x100000000 means a store into an empty field; a live
    // record pointer -> 0x100000000 means the value arrived through a cleanup
    // pop, i.e. out of the record's __next on the stack.
    uint64_t last_cleanup;
    uint64_t last_cleanup_pass;
    _Atomic int leaving; // the owner has entered do_exit's unregister
    // task_run_current's `struct tlb` local: 24 KB of stack that dominates
    // this thread's frame layout, so a bad stack address is worth reporting
    // relative to it before guessing at what else lives there.
    _Atomic(uintptr_t) tlb_base;
    _Atomic(uintptr_t) tlb_end;
    // The head record and its __next as of the previous scan pass. If __next
    // goes bad while the head is UNCHANGED, something stored into this
    // thread's live stack frame. If the head changed too, the bad value
    // arrived with the push -- i.e. it was already in __cleanup_stack, and the
    // record is only carrying it forward.
    uintptr_t last_head;
    uint64_t last_next;
    uint64_t birth_cleanup; // __cleanup_stack as found at registration
};

static struct canary_slot canary_slots[CANARY_SLOTS];
static _Atomic uint64_t canary_epoch;
static __thread struct canary_slot *canary_my_slot;

static bool task_pthread_canary_enabled(void) {
    static _Atomic int enabled = -1;
    int e = atomic_load_explicit(&enabled, memory_order_relaxed);
    if (e < 0) {
        const char *v = getenv("ISH_PTHREAD_CANARY");
        e = (v != NULL && *v != '\0' && *v != '0') ? 1 : 0;
        atomic_store_explicit(&enabled, e, memory_order_relaxed);
    }
    return e == 1;
}

// Everything below runs with the rest of the process frozen, so it allocates
// nothing and calls nothing that could take a lock a suspended thread holds.
static char *canary_put(char *p, const char *s) {
    while (*s != '\0')
        *p++ = *s++;
    return p;
}

static char *canary_hex(char *p, uint64_t v) {
    static const char digits[] = "0123456789abcdef";
    *p++ = '0';
    *p++ = 'x';
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        int d = (int) ((v >> shift) & 0xf);
        if (d != 0 || started || shift == 0) {
            started = true;
            *p++ = digits[d];
        }
    }
    return p;
}

static char *canary_dec(char *p, uint64_t v) {
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char) ('0' + (int) (v % 10));
        v /= 10;
    } while (v != 0);
    while (n-- > 0)
        *p++ = tmp[n];
    return p;
}

// Frame-pointer unwind. Only ever called on a suspended thread whose sp we
// know, so the range check below is what keeps a garbage fp from faulting.
static char *canary_backtrace(char *p, uint64_t fp, uint64_t sp) {
    uint64_t prev = 0;
    for (int depth = 0; depth < 32; depth++) {
        if (fp == 0 || (fp & 0xf) != 0 || fp <= prev || fp < sp || fp - sp > (32u << 20))
            break;
        uint64_t next = ((const uint64_t *) fp)[0];
        uint64_t lr = ((const uint64_t *) fp)[1] & 0x0000ffffffffffffULL; // strip any PAC
        p = canary_put(p, " ");
        p = canary_hex(p, lr);
        prev = fp;
        fp = next;
    }
    return p;
}

// Defined with the watchpoint block below; 1 if `addr` is currently under a
// hardware watchpoint, 0 if not, -1 if watchpoints are off entirely. A canary
// catch on a WATCHED word that produced no trap is a real finding: the store
// was the owning thread's own.
static int canary_watch_covers(uintptr_t addr);

// Where the bad value was found. The distinction is the whole question: a bad
// list HEAD is a store into the host struct _pthread, while a bad `__next`
// inside a record is a store into the owning thread's own STACK, which
// libpthread then copies into the head on the next cleanup pop -- a completely
// different writer to go looking for.
static uintptr_t canary_bad_record;

static struct canary_slot *canary_bad_slot;
static uint64_t canary_pass;
static __thread const char *canary_self_where;
static const char *canary_report_where;
static _Atomic long canary_unwinds_total;
static _Atomic long canary_unwinds_with_record;
static uintptr_t canary_prev_head;
static uint64_t canary_prev_next;
static bool canary_have_prev_next;

static void canary_report(uintptr_t self, unsigned offset, uint64_t expect, uint64_t got) {
    // Freeze the rest of the process before doing anything else: the writer is
    // nanoseconds ahead of us and every instruction spent formatting is one
    // more it gets to run away in.
    mach_port_t me = mach_thread_self();
    thread_act_array_t acts = NULL;
    mach_msg_type_number_t nacts = 0;
    kern_return_t kr = task_threads(mach_task_self(), &acts, &nacts);
    if (kr == KERN_SUCCESS)
        for (mach_msg_type_number_t i = 0; i < nacts; i++)
            if (acts[i] != me)
                thread_suspend(acts[i]);

    static char buf[256 * 1024];
    char *p = buf;
    p = canary_put(p, "\n*** ISH_PTHREAD_CANARY: host struct _pthread corrupted ***\n victim self=");
    p = canary_hex(p, self);
    p = canary_put(p, " offset=+");
    p = canary_dec(p, offset);
    p = canary_put(p, " expected=");
    p = canary_hex(p, expect);
    p = canary_put(p, " found=");
    p = canary_hex(p, got);
    if (canary_bad_record != 0) {
        p = canary_put(p, "\n  ...found in the __next field of the cleanup record at ");
        p = canary_hex(p, canary_bad_record);
        p = canary_put(p, " (self-");
        p = canary_hex(p, (uint64_t) (self - canary_bad_record));
        p = canary_put(p, "): a store into this thread's own STACK, not into its struct _pthread");
        p = canary_put(p, "\n  the same record's __next one scan pass earlier: ");
        if (!canary_have_prev_next) {
            p = canary_put(p, "NOT SEEN -- the head was ");
            p = canary_hex(p, canary_prev_head);
            p = canary_put(p, " last pass, so this record is NEW and the bad value came in WITH THE PUSH (it was already in __cleanup_stack)");
        } else {
            p = canary_hex(p, canary_prev_next);
            p = canary_put(p, " -- the record was already live, so this is a STORE INTO THE LIVE STACK FRAME");
        }
        p = canary_put(p, "\n  the record's three words (__routine __arg __next):");
        for (int k = 0; k < 3; k++) {
            p = canary_put(p, " ");
            p = canary_hex(p, ((const uint64_t *) canary_bad_record)[k]);
        }
        uintptr_t bad = canary_bad_record + 16;
        uintptr_t tb = canary_bad_slot != NULL
                ? atomic_load_explicit(&canary_bad_slot->tlb_base, memory_order_relaxed) : 0;
        uintptr_t te = canary_bad_slot != NULL
                ? atomic_load_explicit(&canary_bad_slot->tlb_end, memory_order_relaxed) : 0;
        if (tb != 0) {
            p = canary_put(p, "\n  the bad word is at ");
            p = canary_hex(p, bad);
            p = canary_put(p, "; this thread's struct tlb spans ");
            p = canary_hex(p, tb);
            p = canary_put(p, "..");
            p = canary_hex(p, te);
            p = canary_put(p, " -> the word is ");
            if (bad >= tb && bad < te) {
                p = canary_put(p, "INSIDE the tlb, at tlb+");
                p = canary_hex(p, (uint64_t) (bad - tb));
            } else if (bad < tb) {
                p = canary_put(p, "below the tlb by ");
                p = canary_hex(p, (uint64_t) (tb - bad));
                p = canary_put(p, " bytes");
            } else {
                p = canary_put(p, "above the tlb by ");
                p = canary_hex(p, (uint64_t) (bad - te));
                p = canary_put(p, " bytes");
            }
        }
    }
    if (canary_bad_slot != NULL) {
        p = canary_put(p, "\n previous value of this word=");
        p = canary_hex(p, canary_bad_slot->last_cleanup);
        p = canary_put(p, " seen ");
        p = canary_dec(p, canary_pass - canary_bad_slot->last_cleanup_pass);
        p = canary_put(p, " scan pass(es) ago; owner in do_exit unregister: ");
        p = canary_put(p, atomic_load_explicit(&canary_bad_slot->leaving, memory_order_relaxed) ? "YES" : "no");
        p = canary_put(p, "; __cleanup_stack at this thread's birth=");
        p = canary_hex(p, canary_bad_slot->birth_cleanup);
        p = canary_put(p, "; slot still registered: ");
        p = canary_put(p, atomic_load_explicit(&canary_bad_slot->self, memory_order_relaxed) != 0 ? "yes" : "NO (raced with its own exit)");
    }
    if (canary_report_where != NULL) {
        p = canary_put(p, "\n caught by the victim's OWN thread at: ");
        p = canary_put(p, canary_report_where);
        p = canary_put(p, "; last seen good at: ");
        p = canary_put(p, canary_self_where != NULL ? canary_self_where : "(never checked)");
    }
    p = canary_put(p, "\n siglongjmps out of sigusr1_handler so far: ");
    p = canary_dec(p, (uint64_t) atomic_load_explicit(&canary_unwinds_total, memory_order_relaxed));
    p = canary_put(p, ", of which with a live cleanup record: ");
    p = canary_dec(p, (uint64_t) atomic_load_explicit(&canary_unwinds_with_record, memory_order_relaxed));
    p = canary_put(p, "\n image slide=");
    p = canary_hex(p, (uint64_t) _dyld_get_image_vmaddr_slide(0));
    p = canary_put(p, "\n victim words:");
    for (int i = 0; i < 16; i++) {
        p = canary_put(p, i % 8 == 0 ? "\n  +" : " ");
        if (i % 8 == 0) {
            p = canary_dec(p, (uint64_t) (i * 8));
            p = canary_put(p, ":");
        }
        p = canary_hex(p, ((const uint64_t *) self)[i]);
    }
    int covered = canary_watch_covers(self + offset);
    p = canary_put(p, "\n hardware watchpoint on this word: ");
    p = canary_put(p, covered < 0 ? "off (ISH_PTHREAD_WATCH unset)"
                   : covered ? "YES -- so no other thread stored it; the owner did"
                             : "no (this thread was not one of the four watched)");
    p = canary_put(p, "\n registered task threads:");
    for (int i = 0; i < CANARY_SLOTS; i++) {
        uintptr_t s = atomic_load_explicit(&canary_slots[i].self, memory_order_relaxed);
        if (s > 1) {
            p = canary_put(p, " ");
            p = canary_hex(p, s);
        }
    }
    p = canary_put(p, "\n");

    if (kr == KERN_SUCCESS) {
        for (mach_msg_type_number_t i = 0; i < nacts; i++) {
            // Each thread costs about a kilobyte of registers and backtrace,
            // and CANARY_SLOTS allows 256 of them. Stop before the end of the
            // buffer rather than running off it -- a debugging aid that
            // corrupts the process it is debugging is worse than useless.
            if (p > buf + sizeof(buf) - 4096) {
                p = canary_put(p, " ...report truncated, too many threads\n");
                break;
            }
            p = canary_put(p, " thread port=");
            p = canary_dec(p, (uint64_t) acts[i]);
            if (acts[i] == me) {
                p = canary_put(p, " (canary watcher)\n");
                continue;
            }
#if defined(__arm64__) || defined(__aarch64__)
            arm_thread_state64_t st;
            mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(acts[i], ARM_THREAD_STATE64,
                                 (thread_state_t) &st, &count) != KERN_SUCCESS) {
                p = canary_put(p, " <no state>\n");
                continue;
            }
            uint64_t pc = (uint64_t) arm_thread_state64_get_pc(st);
            uint64_t lr = (uint64_t) arm_thread_state64_get_lr(st) & 0x0000ffffffffffffULL;
            uint64_t sp = (uint64_t) arm_thread_state64_get_sp(st);
            uint64_t fp = (uint64_t) arm_thread_state64_get_fp(st);
            // Task stacks are 4 MB with the struct _pthread on top, so an sp
            // just under `self` identifies the victim's own thread.
            if (sp < self && self - sp < TASK_THREAD_STACK_SIZE)
                p = canary_put(p, " (VICTIM)");
            p = canary_put(p, " pc=");
            p = canary_hex(p, pc);
            p = canary_put(p, " lr=");
            p = canary_hex(p, lr);
            p = canary_put(p, " sp=");
            p = canary_hex(p, sp);
            p = canary_put(p, " fp=");
            p = canary_hex(p, fp);
            p = canary_put(p, "\n  x:");
            for (int r = 0; r < 29; r++) {
                p = canary_put(p, " ");
                p = canary_hex(p, (uint64_t) st.__x[r]);
            }
            p = canary_put(p, "\n  bt:");
            p = canary_hex(p, pc);
            p = canary_put(p, " ");
            p = canary_hex(p, lr);
            p = canary_backtrace(p, fp, sp);
            p = canary_put(p, "\n");
#else
            p = canary_put(p, " <not arm64>\n");
#endif
        }
    }
    p = canary_put(p, "*** end ISH_PTHREAD_CANARY report ***\n");
    ssize_t unused = write(2, buf, (size_t) (p - buf));
    (void) unused;
    _exit(66);
}


// ISH_PTHREAD_WATCH=1 (implies the canary above): put an arm64 HARDWARE
// WATCHPOINT on `self + 8` for up to four registered task threads, armed on
// every OTHER thread in the process. The canary tells us the word went bad;
// this tells us which instruction did it, which is the whole question.
//
// Armed on every thread except the word's owner, deliberately: the owner
// writes it constantly and legitimately (libpthread's cleanup push/pop inside
// pthread_cond_wait), so a trap can only be a cross-thread write. If the
// canary keeps firing while this never does, the store is the owner's own --
// which is a result too, and points at the record on its stack rather than at
// the struct.
//
// Four is the hardware's limit, so slots rotate: each newly registered task
// thread takes the next one. With this test's thread churn that samples
// broadly rather than pinning the first four threads for the whole run.
#define CANARY_WATCHPOINTS 4

static _Atomic(uintptr_t) watch_addr[CANARY_WATCHPOINTS];
static _Atomic(uintptr_t) watch_owner[CANARY_WATCHPOINTS];
static _Atomic unsigned watch_mask[CANARY_WATCHPOINTS]; // 0 = one 8-byte word
static _Atomic unsigned watch_claim_counter;
static __thread int canary_my_watch_slot = -1;

// ISH_PTHREAD_WATCH=1     watch `self + 8` alone, eight bytes.
// ISH_PTHREAD_WATCH=stack watch the top 128 KB of the thread's stack as two
//                         masked 64 KB windows, which covers `self + 8` AND
//                         the band where libpthread's pthread_cond_wait
//                         cleanup record lives (measured at self-0x6600 to
//                         self-0x6900 on these call paths). The second mode
//                         exists because a bad `__cleanup_stack` can be
//                         written by the OWNER, out of libpthread's own
//                         cleanup pop, if the record's `__next` field was
//                         corrupted on the stack while the thread was parked
//                         -- a store the narrow watch cannot see. Costs two
//                         of the four hardware slots per thread, so half as
//                         many threads are covered.
#define CANARY_WATCH_OFF 0
#define CANARY_WATCH_WORD 1
#define CANARY_WATCH_STACK 2
#define CANARY_WATCH_RECORD 3
#define CANARY_WATCH_CENSUS 4
#define CANARY_WATCH_WINDOW_BITS 16

static int task_pthread_watch_mode(void) {
    static _Atomic int mode = -1;
    int m = atomic_load_explicit(&mode, memory_order_relaxed);
    if (m < 0) {
        const char *v = getenv("ISH_PTHREAD_WATCH");
        if (v == NULL || *v == '\0' || *v == '0')
            m = CANARY_WATCH_OFF;
        else if (v[0] == 's')
            m = CANARY_WATCH_STACK;
        else if (v[0] == 'r')
            m = CANARY_WATCH_RECORD;
        else if (v[0] == 'c')
            m = CANARY_WATCH_CENSUS;
        else
            m = CANARY_WATCH_WORD;
        atomic_store_explicit(&mode, m, memory_order_relaxed);
    }
    return m;
}

static bool task_pthread_watch_enabled(void) {
    return task_pthread_watch_mode() != CANARY_WATCH_OFF;
}

#if defined(__arm64__) || defined(__aarch64__)
// WCR: BAS = all eight bytes, LSC = store only, PAC = EL0, E = enable.
#define CANARY_WCR_STORE_8 ((0xffULL << 5) | (0x2ULL << 3) | (0x2ULL << 1) | 1ULL)

static void canary_arm_thread(mach_port_t thread, uintptr_t skip_owner) {
    arm_debug_state64_t ds;
    memset(&ds, 0, sizeof(ds));
    for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
        uintptr_t addr = atomic_load_explicit(&watch_addr[i], memory_order_acquire);
        uintptr_t owner = atomic_load_explicit(&watch_owner[i], memory_order_acquire);
        if (addr == 0 || owner == skip_owner)
            continue;
        unsigned mask = atomic_load_explicit(&watch_mask[i], memory_order_acquire);
        ds.__wvr[i] = (uint64_t) (mask != 0 ? (addr & ~((1ULL << mask) - 1)) : (addr & ~7ULL));
        ds.__wcr[i] = CANARY_WCR_STORE_8 | ((uint64_t) mask << 24);
    }
    thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t) &ds,
                     ARM_DEBUG_STATE64_COUNT);
}

// A watchpoint exception on AArch64 reports the address of the instruction
// that made the access, and returning would just re-run it, so this never
// returns.
static void canary_disarm_thread(mach_port_t thread) {
    arm_debug_state64_t ds;
    memset(&ds, 0, sizeof(ds));
    thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t) &ds,
                     ARM_DEBUG_STATE64_COUNT);
}

// In record mode the watched address is `head + 16` as of the last sweep, and
// the owner may have popped that record since -- at which point the bytes are
// ordinary stack again and somebody storing there is doing nothing wrong. The
// first version of this handler exited on any trap and reported ten of those
// as the writer. So: decide, and only stop for a store into a record that is
// STILL the owner's live head. A stale trap disarms this thread and returns,
// letting the store complete; the watcher's next sweep re-arms it.
static bool canary_watch_trap_is_live(uint64_t far) {
    if (task_pthread_watch_mode() != CANARY_WATCH_RECORD)
        return true;
    for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
        uintptr_t owner = atomic_load_explicit(&watch_owner[i], memory_order_relaxed);
        uintptr_t addr = atomic_load_explicit(&watch_addr[i], memory_order_relaxed);
        if (owner == 0 || addr == 0 || (far & ~7ULL) != (addr & ~7ULL))
            continue;
        return ((const volatile uint64_t *) owner)[1] + 16 == addr;
    }
    return false; // not one of ours any more
}

static _Atomic long canary_watch_stale_traps;

// ISH_PTHREAD_WATCH=census: do not stop at the first trap. Record the storing
// pc, disarm this thread, and carry on, so a run ends with a list of every
// distinct instruction that stored into another task thread's host stack. The
// answer is expected to be short -- writes into a sibling's stack are not a
// thing AOK should be doing at all -- and anything on it that is not already
// accounted for is a candidate for the corruption this file is chasing.
#define CANARY_CENSUS_MAX 64
static struct {
    _Atomic(uint64_t) pc;
    _Atomic long count;
} canary_census[CANARY_CENSUS_MAX];

static void canary_census_record(uint64_t pc) {
    for (int i = 0; i < CANARY_CENSUS_MAX; i++) {
        uint64_t seen = atomic_load_explicit(&canary_census[i].pc, memory_order_acquire);
        if (seen == pc) {
            atomic_fetch_add_explicit(&canary_census[i].count, 1, memory_order_relaxed);
            return;
        }
        if (seen == 0) {
            uint64_t expected = 0;
            if (atomic_compare_exchange_strong(&canary_census[i].pc, &expected, pc)) {
                atomic_fetch_add_explicit(&canary_census[i].count, 1, memory_order_relaxed);
                return;
            }
            i--; // someone else took the slot; re-read it
        }
    }
}

static void canary_census_dump(void) {
    if (task_pthread_watch_mode() != CANARY_WATCH_CENSUS)
        return;
    static char buf[8192];
    char *p = buf;
    p = canary_put(p, "\n*** ISH_PTHREAD_WATCH census: stores into another task thread's stack ***\n image slide=");
    p = canary_hex(p, (uint64_t) _dyld_get_image_vmaddr_slide(0));
    p = canary_put(p, "\n");
    for (int i = 0; i < CANARY_CENSUS_MAX; i++) {
        uint64_t pc = atomic_load_explicit(&canary_census[i].pc, memory_order_relaxed);
        if (pc == 0)
            break;
        p = canary_put(p, "  ");
        p = canary_dec(p, (uint64_t) atomic_load_explicit(&canary_census[i].count, memory_order_relaxed));
        p = canary_put(p, " x pc=");
        p = canary_hex(p, pc);
        p = canary_put(p, "\n");
    }
    ssize_t unused = write(2, buf, (size_t) (p - buf));
    (void) unused;
}

static void canary_watch_trap(int UNUSED(sig), siginfo_t *UNUSED(info), void *ucontext) {
    ucontext_t *uc = (ucontext_t *) ucontext;
    if (task_pthread_watch_mode() == CANARY_WATCH_CENSUS) {
        // Filter by ADDRESS, not by window geometry. The masked windows are
        // power-of-two aligned and the struct sits at an arbitrary offset in
        // one, so the pair inevitably reaches some way ABOVE `self` -- into
        // whatever the host mapped next, which with ISH_MEM_QUARANTINE on is
        // often a guest page. Censusing by window put three JIT gadgets on the
        // list, storing to guest memory exactly as they should, and they read
        // like a spectacular finding. Only a store strictly below `self` and
        // within this thread's 4 MB stack is a store into another thread's
        // stack; the struct page above it is libpthread's own thread-list
        // traffic, which is legitimate and would drown everything else.
        uint64_t far = (uint64_t) uc->uc_mcontext->__es.__far;
        bool in_a_stack = false;
        for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
            uintptr_t owner = atomic_load_explicit(&watch_owner[i], memory_order_relaxed);
            if (owner != 0 && far < owner && owner - far <= TASK_THREAD_STACK_SIZE)
                in_a_stack = true;
        }
        if (in_a_stack)
            canary_census_record((uint64_t) uc->uc_mcontext->__ss.__pc);
        canary_disarm_thread(mach_thread_self());
        return;
    }
    if (!canary_watch_trap_is_live((uint64_t) uc->uc_mcontext->__es.__far)) {
        atomic_fetch_add_explicit(&canary_watch_stale_traps, 1, memory_order_relaxed);
        canary_disarm_thread(mach_thread_self());
        return;
    }
    static char buf[64 * 1024];
    char *p = buf;
    p = canary_put(p, "\n*** ISH_PTHREAD_WATCH: store into a LIVE watched word ***\n stale traps skipped so far: ");
    p = canary_dec(p, (uint64_t) atomic_load_explicit(&canary_watch_stale_traps, memory_order_relaxed));
    p = canary_put(p, "\n stored to=");
    p = canary_hex(p, (uint64_t) uc->uc_mcontext->__es.__far);
    p = canary_put(p, " by pc=");
    uint64_t pc = (uint64_t) uc->uc_mcontext->__ss.__pc;
    uint64_t lr = (uint64_t) uc->uc_mcontext->__ss.__lr & 0x0000ffffffffffffULL;
    uint64_t sp = (uint64_t) uc->uc_mcontext->__ss.__sp;
    uint64_t fp = (uint64_t) uc->uc_mcontext->__ss.__fp;
    p = canary_hex(p, pc);
    p = canary_put(p, "\n image slide=");
    p = canary_hex(p, (uint64_t) _dyld_get_image_vmaddr_slide(0));
    p = canary_put(p, "\n watched:");
    for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
        uintptr_t addr = atomic_load_explicit(&watch_addr[i], memory_order_relaxed);
        if (addr == 0)
            continue;
        p = canary_put(p, " ");
        p = canary_hex(p, addr);
    }
    // The one thing that decides whether this trap is the bug or the
    // instrument: in record mode the watched address is `head + 16` as of the
    // last sweep, and the owner may have popped that record since. If its
    // CURRENT head still names the record, the store landed on a live one --
    // the owner is parked in pthread_cond_wait and cannot have made it. If not,
    // the address went stale and this store is somebody's legitimate business.
    uint64_t far = (uint64_t) uc->uc_mcontext->__es.__far;
    for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
        uintptr_t owner = atomic_load_explicit(&watch_owner[i], memory_order_relaxed);
        uintptr_t addr = atomic_load_explicit(&watch_addr[i], memory_order_relaxed);
        if (owner == 0 || addr == 0 || (far & ~7ULL) != (addr & ~7ULL))
            continue;
        uint64_t head = ((const volatile uint64_t *) owner)[1];
        p = canary_put(p, "\n owner=");
        p = canary_hex(p, owner);
        p = canary_put(p, " its __cleanup_stack now=");
        p = canary_hex(p, head);
        p = canary_put(p, head + 16 == addr
                ? " -- STILL THE LIVE RECORD: this store is the corruption"
                : " -- record already popped: the watch address went stale, this store is legitimate");
    }
    p = canary_put(p, "\n storing thread sp=");
    p = canary_hex(p, sp);
    p = canary_put(p, " fp=");
    p = canary_hex(p, fp);
    p = canary_put(p, "\n  x:");
    for (int r = 0; r < 29; r++) {
        p = canary_put(p, " ");
        p = canary_hex(p, (uint64_t) uc->uc_mcontext->__ss.__x[r]);
    }
    p = canary_put(p, "\n  bt:");
    p = canary_hex(p, pc);
    p = canary_put(p, " ");
    p = canary_hex(p, lr);
    p = canary_backtrace(p, fp, sp);
    p = canary_put(p, "\n*** end ISH_PTHREAD_WATCH report ***\n");
    ssize_t unused = write(2, buf, (size_t) (p - buf));
    (void) unused;
    _exit(67);
}

static void canary_watch_install_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = canary_watch_trap;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTRAP, &sa, NULL);
}

// Re-arm the whole process. New threads start with a clean debug state and
// this test creates them constantly, so this has to be periodic rather than
// one-shot. The owner of each watched word is identified by its stack pointer
// landing inside its own 4 MB stack, below the struct.
static void canary_rearm_all(void) {
    thread_act_array_t acts = NULL;
    mach_msg_type_number_t nacts = 0;
    if (task_threads(mach_task_self(), &acts, &nacts) != KERN_SUCCESS)
        return;
    mach_port_t me = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < nacts; i++) {
        if (acts[i] == me)
            continue;
        arm_thread_state64_t st;
        mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
        uintptr_t owner = 0;
        if (thread_get_state(acts[i], ARM_THREAD_STATE64,
                             (thread_state_t) &st, &count) == KERN_SUCCESS) {
            uint64_t sp = (uint64_t) arm_thread_state64_get_sp(st);
            for (int w = 0; w < CANARY_WATCHPOINTS; w++) {
                uintptr_t o = atomic_load_explicit(&watch_owner[w], memory_order_acquire);
                if (o != 0 && sp < o && o - sp < TASK_THREAD_STACK_SIZE) {
                    owner = o;
                    break;
                }
            }
        }
        canary_arm_thread(acts[i], owner);
        mach_port_deallocate(mach_task_self(), acts[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t) acts, nacts * sizeof(*acts));
}

// Positive control for the arming itself: a watchpoint that was never applied
// looks exactly like a watchpoint that was never hit. ISH_PTHREAD_WATCH_SELFTEST=1
// arms this thread too and then stores a watched word's own value back over
// itself -- harmless, and a watchpoint traps on the store whatever the value
// is. Reaching the line after the store means the arming is not working, and
// says so rather than reporting a quiet, meaningless pass.
static bool canary_watch_selftest(void) {
    uintptr_t addr = atomic_load_explicit(&watch_addr[0], memory_order_acquire);
    if (addr == 0)
        return false; // nothing watched yet -- try again on the next sweep
    canary_arm_thread(mach_thread_self(), 0);
    volatile uint64_t *w = (volatile uint64_t *) addr;
    *w = *w;
    static const char msg[] = "ISH_PTHREAD_WATCH selftest: NO TRAP -- the watchpoints are not armed\n";
    ssize_t unused = write(2, msg, sizeof(msg) - 1);
    (void) unused;
    _exit(68);
}

static int canary_watch_covers(uintptr_t addr) {
    if (!task_pthread_watch_enabled())
        return -1;
    for (int i = 0; i < CANARY_WATCHPOINTS; i++) {
        uintptr_t a = atomic_load_explicit(&watch_addr[i], memory_order_relaxed);
        if (a == 0)
            continue;
        unsigned mask = atomic_load_explicit(&watch_mask[i], memory_order_relaxed);
        if (mask == 0 ? a == addr
                      : (a >> mask) == (addr >> mask))
            return 1;
    }
    return 0;
}

// Where the owning thread was when the invariant last held. If the store is
// made by the victim's own thread -- which is what the hardware watchpoint's
// silence points at -- this says which half of the loop it happens in: guest
// execution under the JIT, or AOK's own interrupt handling. Three loads and a
// branch per guest syscall, only when the canary is on.
void task_pthread_canary_note_tlb(const void *tlb, unsigned long size) {
    if (!task_pthread_canary_enabled())
        return; // a plain static, not TLS -- see task_pthread_canary_note_unwind
    struct canary_slot *slot = canary_my_slot;
    if (slot == NULL)
        return;
    atomic_store_explicit(&slot->tlb_base, (uintptr_t) tlb, memory_order_release);
    atomic_store_explicit(&slot->tlb_end, (uintptr_t) tlb + size, memory_order_release);
}

// Called from sigusr1_handler immediately before it siglongjmps. A non-empty
// cleanup list at that moment means the jump is abandoning a record on a frame
// that is about to cease to exist -- libpthread pushes one inside every
// pthread_cond_wait, and nothing pops it on this path. That leaves
// __cleanup_stack aimed at dead stack, which later gets reused by ordinary
// calls, and pthread_exit walks it at the end of the thread's life.
// No longer called from sigusr1_handler, and it must not be again: reading
// canary_my_slot there is a __thread access, and the first one on a thread goes
// through dyld's _tlv_get_addr, which mallocs. A signal that lands while the
// interrupted code holds the malloc lock -- pthread_exit freeing its TSD is the
// case that actually happened -- then aborts the process in
// _os_unfair_lock_recursive_abort. Kept because the counter it feeds is what
// killed the leaked-cleanup-record theory, but it is for ordinary contexts now.
void task_pthread_canary_note_unwind(void) {
    if (!task_pthread_canary_enabled())
        return;
    if (canary_my_slot == NULL)
        return;
    atomic_fetch_add_explicit(&canary_unwinds_total, 1, memory_order_relaxed);
    uintptr_t self = atomic_load_explicit(&canary_my_slot->self, memory_order_relaxed);
    if (self == 0)
        return;
    uint64_t head = ((const volatile uint64_t *) self)[1];
    if (head == 0)
        return;
    atomic_fetch_add_explicit(&canary_unwinds_with_record, 1, memory_order_relaxed);
    canary_report_where = "in sigusr1_handler, about to siglongjmp out of a live cleanup record";
    canary_bad_slot = canary_my_slot;
    canary_bad_record = (uintptr_t) head;
    canary_report(self, 8, 0, head);
}

// `where` names the check site. `must_be_empty` is the strong form: at the top
// of task_run_current's loop this thread is inside no pthread_cond_wait at all,
// so its cleanup list must be EMPTY, not merely "a plausible stack pointer". A
// record still on the list there was leaked by some non-local exit -- its frame
// is gone, ordinary calls are about to reuse those bytes, and pthread_exit will
// walk the corpse at the end of this thread's life. That is the shape the crash
// has, so it is worth catching directly rather than waiting for the value.
void task_pthread_canary_check_self_at(const char *where, bool must_be_empty) {
    if (!task_pthread_canary_enabled())
        return; // knob first: with it off this must not even touch TLS
    if (canary_my_slot == NULL)
        return;
    uintptr_t self = atomic_load_explicit(&canary_my_slot->self, memory_order_relaxed);
    if (self == 0)
        return;
    uint64_t head = ((const volatile uint64_t *) self)[1];
    bool ok = must_be_empty
            ? head == 0
            : (head == 0 || (head < self && self - head <= TASK_THREAD_STACK_SIZE));
    if (ok) {
        canary_self_where = where;
        return;
    }
    canary_report_where = where;
    canary_bad_slot = canary_my_slot;
    if (must_be_empty && head != 0)
        canary_bad_record = (uintptr_t) head;
    canary_report(self, 8, 0, head);
}

void task_pthread_canary_check_self(const char *where) {
    task_pthread_canary_check_self_at(where, false);
}

// ISH_PTHREAD_WATCH=record: watch `__next` of the cleanup record each parked
// thread currently has on its stack, armed on every thread EXCEPT its owner.
// This is the word that was measured going from 0 to 0x100000000 while its
// owner was blocked inside __psynch_cvwait and could not have written it
// itself, and unlike the struct _pthread it carries no legitimate cross-thread
// traffic at all -- so a trap here is the store, with the pc that made it.
// The record moves as threads park and wake, so the addresses are recomputed
// on every re-arm sweep rather than claimed once.
static void canary_watch_refresh_records(void) {
    int w = 0;
    for (int i = 0; i < CANARY_SLOTS && w < CANARY_WATCHPOINTS; i++) {
        uintptr_t self = atomic_load_explicit(&canary_slots[i].self, memory_order_acquire);
        if (self <= 1)
            continue;
        uint64_t head = ((const volatile uint64_t *) self)[1];
        if (head == 0 || head >= self || self - head > TASK_THREAD_STACK_SIZE)
            continue;
        atomic_store_explicit(&watch_owner[w], self, memory_order_release);
        atomic_store_explicit(&watch_mask[w], 0, memory_order_release);
        atomic_store_explicit(&watch_addr[w], (uintptr_t) head + 16, memory_order_release);
        w++;
    }
    for (; w < CANARY_WATCHPOINTS; w++) {
        atomic_store_explicit(&watch_addr[w], 0, memory_order_release);
        atomic_store_explicit(&watch_owner[w], 0, memory_order_release);
    }
}

static void canary_watch_claim(uintptr_t self) {
    if (task_pthread_watch_mode() == CANARY_WATCH_RECORD)
        return; // the sweep picks the addresses; nothing to claim here
    unsigned n = atomic_fetch_add_explicit(&watch_claim_counter, 1, memory_order_relaxed);
    if (task_pthread_watch_mode() == CANARY_WATCH_STACK ||
            task_pthread_watch_mode() == CANARY_WATCH_CENSUS) {
        // Two adjacent 64 KB windows. The lower one is anchored on the window
        // holding self-1, the other sits directly below it, so their union
        // always contains [self - 64 KB, self] whatever self's alignment.
        int slot = (int) (n % 2) * 2;
        canary_my_watch_slot = slot;
        uintptr_t top = (self - 1) & ~((1UL << CANARY_WATCH_WINDOW_BITS) - 1);
        for (int k = 0; k < 2; k++) {
            atomic_store_explicit(&watch_owner[slot + k], self, memory_order_release);
            atomic_store_explicit(&watch_mask[slot + k], CANARY_WATCH_WINDOW_BITS, memory_order_release);
            atomic_store_explicit(&watch_addr[slot + k],
                    top - ((uintptr_t) k << CANARY_WATCH_WINDOW_BITS), memory_order_release);
        }
        canary_arm_thread(mach_thread_self(), self);
        return;
    }
    int slot = (int) (n % CANARY_WATCHPOINTS);
    canary_my_watch_slot = slot;
    atomic_store_explicit(&watch_owner[slot], self, memory_order_release);
    atomic_store_explicit(&watch_mask[slot], 0, memory_order_release);
    atomic_store_explicit(&watch_addr[slot], self + 8, memory_order_release);
    // Arm THIS thread now rather than leaving it to the watcher's next sweep.
    // Guest thread churn is the whole point of this test, so a thread that
    // lives less than one sweep is exactly the kind that would otherwise run
    // its entire life unwatched -- and a writer that is never armed looks
    // identical to no writer at all.
    canary_arm_thread(mach_thread_self(), self);
}

static void canary_watch_release(uintptr_t self) {
    int slot = canary_my_watch_slot;
    canary_my_watch_slot = -1;
    if (slot < 0)
        return;
    if (task_pthread_watch_mode() == CANARY_WATCH_RECORD)
        return;
    int mode_now = task_pthread_watch_mode();
    int slots = (mode_now == CANARY_WATCH_STACK || mode_now == CANARY_WATCH_CENSUS) ? 2 : 1;
    for (int k = 0; k < slots; k++) {
        uintptr_t expected = self;
        // Only clear a slot if it is still ours; a later thread may have taken it.
        if (atomic_compare_exchange_strong(&watch_owner[slot + k], &expected, (uintptr_t) 0))
            atomic_store_explicit(&watch_addr[slot + k], 0, memory_order_release);
    }
}
#else
static void canary_watch_install_handler(void) {}
static void canary_rearm_all(void) {}
static bool canary_watch_selftest(void) { return true; }
static void canary_watch_refresh_records(void) {}
static int canary_watch_covers(uintptr_t UNUSED(addr)) { return -1; }
static void canary_watch_claim(uintptr_t UNUSED(self)) {}
static void canary_watch_release(uintptr_t UNUSED(self)) {}
#endif

static void *canary_watcher(void *arg) {
    (void) arg;
    pthread_setname_np("ish-canary");
    bool watching = task_pthread_watch_enabled();
    bool records = task_pthread_watch_mode() == CANARY_WATCH_RECORD;
    bool census = task_pthread_watch_mode() == CANARY_WATCH_CENSUS;
    bool selftest = watching && getenv("ISH_PTHREAD_WATCH_SELFTEST") != NULL;
    for (;;) {
        for (int i = 0; i < CANARY_SLOTS; i++) {
            uintptr_t self = atomic_load_explicit(&canary_slots[i].self, memory_order_acquire);
            if (self <= 1)
                continue;
            const volatile uint64_t *w = (const volatile uint64_t *) self;
            uint64_t cleanup_stack = w[1];
            uint64_t sig = w[0];
            // A finding only counts if the slot STILL names this thread. The
            // owner clears it in do_exit and then runs on into pthread_exit,
            // where libpthread tears the struct down and hands it to the next
            // thread -- so a check that started before the clear can easily
            // finish on a struct that is no longer the one it was reading.
            // That race is not hypothetical: it produced four "sig changed"
            // reports, every one of them on a thread that had just left the
            // table, and they looked exactly like a real corruption enriched
            // on exiting threads.
            if (atomic_load_explicit(&canary_slots[i].self, memory_order_acquire) != self)
                continue;
            canary_bad_slot = &canary_slots[i];
            if (cleanup_stack != 0 &&
                    (cleanup_stack >= self || self - cleanup_stack > TASK_THREAD_STACK_SIZE))
                canary_report(self, 8, 0, cleanup_stack);
            canary_slots[i].last_cleanup = cleanup_stack;
            canary_slots[i].last_cleanup_pass = canary_pass;
            // `sig` at +0 is snapshotted for the dump but deliberately NOT
            // compared. Every report it ever produced was on a thread already
            // inside its own pthread_exit -- the struct is being torn down and
            // handed on there, so the field legitimately stops matching, and
            // re-checking the slot does not close the window. It is also not
            // the word the crash reads. Watching it bought noise only.
            (void) sig;
            // Walk the cleanup chain the exiting thread will walk. `__next`
            // sits at +16 of each record (the same +0x10 _pthread_exit loads),
            // and a bad value there becomes the bad head one pop later --
            // catching it here says the store landed on the stack instead.
            uintptr_t rec = (uintptr_t) cleanup_stack;
            uint64_t head_next = 0;
            bool have_head_next = false;
            for (int depth = 0; rec != 0 && depth < 8; depth++) {
                uint64_t next = ((const volatile uint64_t *) rec)[2];
                if (depth == 0) {
                    head_next = next;
                    have_head_next = true;
                }
                bool next_ok = next == 0 ||
                        (next < self && self - next <= TASK_THREAD_STACK_SIZE);
                // Re-read the head: if the thread popped while we were looking,
                // `rec` is a dead frame and whatever sits there is not a record
                // at all. Only a value that survives the re-read counts.
                if (!next_ok &&
                        ((const volatile uint64_t *) self)[1] == cleanup_stack) {
                    canary_bad_record = rec;
                    canary_prev_head = canary_slots[i].last_head;
                    canary_prev_next = canary_slots[i].last_next;
                    canary_have_prev_next = canary_slots[i].last_head == (uintptr_t) cleanup_stack;
                    canary_report(self, 8, 0, next);
                }
                if (!next_ok)
                    break;
                rec = (uintptr_t) next;
            }
            canary_slots[i].last_head = (uintptr_t) cleanup_stack;
            canary_slots[i].last_next = have_head_next ? head_next : 0;
        }
        uint64_t pass = atomic_fetch_add_explicit(&canary_epoch, 1, memory_order_release);
        canary_pass = pass;
        // Threads are created constantly here and start with a clean debug
        // state, so the watchpoints have to be re-applied, not just set once.
        if (census && (pass % 2000000) == 0 && pass != 0)
            canary_census_dump();
        if (watching && (pass % (records ? 512 : 8192)) == 0) {
            if (records)
                canary_watch_refresh_records();
            canary_rearm_all();
            if (selftest && canary_watch_selftest())
                selftest = false;
        }
    }
    return NULL;
}

static void canary_start_watcher(void) {
    if (task_pthread_watch_enabled())
        canary_watch_install_handler();
    // No atexit here: the guest's exit path leaves through _exit and never
    // runs handlers, so a census registered that way prints nothing. The
    // watcher dumps it periodically instead, and the last dump of a run is the
    // complete picture.
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    if (pthread_create(&thread, &attr, canary_watcher, NULL) != 0)
        die("ISH_PTHREAD_CANARY: could not start the watcher thread");
    pthread_attr_destroy(&attr);
}

static void task_pthread_canary_register(void) {
    if (!task_pthread_canary_enabled())
        return;
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, canary_start_watcher);

    uintptr_t self = (uintptr_t) pthread_self();
    for (int i = 0; i < CANARY_SLOTS; i++) {
        uintptr_t free_slot = 0;
        if (!atomic_compare_exchange_strong(&canary_slots[i].self, &free_slot, (uintptr_t) 1))
            continue;
        canary_slots[i].sig = ((const uint64_t *) self)[0];
        // A brand new thread must start with an empty cleanup list. If it does
        // not, the bad value was never stored by anything running -- libpthread
        // handed this thread a struct that already had it, and the hunt is for
        // whoever wrote that memory before it was a struct _pthread.
        canary_slots[i].birth_cleanup = ((const uint64_t *) self)[1];
        canary_slots[i].last_cleanup = 0;
        canary_slots[i].last_cleanup_pass = 0;
        atomic_store_explicit(&canary_slots[i].leaving, 0, memory_order_relaxed);
        atomic_store_explicit(&canary_slots[i].self, self, memory_order_release);
        canary_my_slot = &canary_slots[i];
        if (canary_slots[i].birth_cleanup != 0) {
            canary_bad_slot = &canary_slots[i];
            canary_report_where = "at thread registration -- the struct arrived with it";
            canary_report(self, 8, 0, canary_slots[i].birth_cleanup);
        }
        if (task_pthread_watch_enabled())
            canary_watch_claim(self);
        return;
    }
}

// Called from do_exit, immediately before pthread_exit: past this point the
// thread's stack (and the struct on top of it) can go away under the watcher,
// so drop out of the table and wait for two full scan passes to be sure no
// watcher is mid-dereference of our pointer.
void task_pthread_canary_unregister(void) {
    struct canary_slot *slot = canary_my_slot;
    if (slot == NULL)
        return;
    atomic_store_explicit(&slot->leaving, 1, memory_order_release);
    canary_watch_release(atomic_load_explicit(&slot->self, memory_order_relaxed));
    canary_my_slot = NULL;
    atomic_store_explicit(&slot->self, 0, memory_order_release);
    uint64_t start = atomic_load_explicit(&canary_epoch, memory_order_acquire);
    for (int spins = 0; spins < 200000; spins++) {
        if (atomic_load_explicit(&canary_epoch, memory_order_acquire) - start >= 2)
            return;
        sched_yield();
    }
}

#else
// Not Darwin: there is no struct _pthread to watch and no ARM_DEBUG_STATE64 to
// watch it with, so every entry point is a no-op. All of these are called
// unconditionally from task_run_current, do_exit and sigusr1_handler, so they
// have to exist here or the link fails -- which is exactly what the Linux CI
// jobs are for.
static void task_pthread_canary_register(void) {}
void task_pthread_canary_unregister(void) {}
void task_pthread_canary_check_self(const char *UNUSED(where)) {}
void task_pthread_canary_check_self_at(const char *UNUSED(where), bool UNUSED(must_be_empty)) {}
void task_pthread_canary_note_tlb(const void *UNUSED(tlb), unsigned long UNUSED(size)) {}
void task_pthread_canary_note_unwind(void) {}
#endif
