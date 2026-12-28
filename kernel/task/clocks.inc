// Part of kernel/task.c, which #includes it here: the guest's clock, its load average, and CPU time.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- the guest's clock -----------------------------------------------------
//
// Uptime is the time since the GUEST booted -- kernel/init.c's
// become_first_process, which is what sets boot_time -- measured on a
// monotonic host clock.
//
// It used to be `(gettimeofday().tv_sec - boot_time) * 100`: whole seconds of
// WALL clock. /proc/uptime only ever read N.0, it would have jumped had the
// host clock been set, and everything derived from it inherited the
// one-second steps. Most visibly /proc/stat's idle time, which is capacity
// minus busy time: busy time grows continuously, so between two reads inside
// the same second idle SHRANK. A waybar survey measured idle going backward in
// 65 of 74 samples taken 50 ms apart; native Linux, 0 of 80.
//
// The host clock is the one the guest's own CLOCK_BOOTTIME reads
// (clockid_to_real in kernel/time.c): CLOCK_BOOTTIME where the host has one,
// which is Linux, and CLOCK_MONOTONIC on Darwin, which keeps counting through
// sleep there. Measured on macOS, Darwin's CLOCK_MONOTONIC is gettimeofday()
// minus kern.boottime: across 200000 paired reads REALTIME minus MONOTONIC
// never exceeded kern.boottime and stayed within 22 microseconds of it, the
// width of the gap between the two reads. So it is slewed along with the wall
// clock and not stepped by it, which is the relationship Linux's CLOCK_BOOTTIME
// has to CLOCK_REALTIME. CLOCK_MONOTONIC_RAW is NOT that clock: after 14 days
// of host uptime it was 1.7 s behind CLOCK_MONOTONIC, and btime, which
// fs/proc/root.c derives as "realtime minus uptime", would drift with it.
//
// The origin is placed so that the realtime at uptime zero is boot_time
// exactly, a whole second. That is what keeps btime from flickering: root.c
// computes it as floor(realtime - uptime), which comes out as boot_time for
// every fraction of a second the uptime has run into only if the boot instant
// has no fraction of its own.
#ifdef CLOCK_BOOTTIME
#define GUEST_UPTIME_HOST_CLOCK CLOCK_BOOTTIME
#else
#define GUEST_UPTIME_HOST_CLOCK CLOCK_MONOTONIC
#endif
#define NSEC_PER_SEC_U64 1000000000ull
#define NSEC_PER_TICK 10000000ull   // USER_HZ is 100: /proc/stat's unit

// Uptime is not the only thing the guest measures from its own boot. Linux
// guarantees CLOCK_BOOTTIME and CLOCK_MONOTONIC are boot-relative too --
// CLOCK_BOOTTIME *is* uptime (measured on Devuan 6 / Linux 6.12:
// /proc/uptime and CLOCK_BOOTTIME agreed to within the gap between the two
// reads, and floor(CLOCK_REALTIME - uptime) was btime exactly) -- so every
// boot-relative clock the guest can read needs an origin of its own, placed
// the same way and at the same instant.
//
// Handing the guest the HOST's reading instead leaks the host's uptime, and
// not only as a cosmetic wrong number: anything that reconstructs a wall-clock
// instant as "now minus CLOCK_BOOTTIME" lands that far in the past. util-linux
// dmesg does exactly that in get_boot_time_hires, so `dmesg -T` in a Devuan
// guest on a Mac up 14.6 days printed timestamps 14.6 days early -- Sep 3 for
// records logged on Sep 17. Relative measurements were all fine, which is why
// this survived so long.
//
// They cannot share ONE origin, because the host clocks they ride on do not
// advance together: CLOCK_MONOTONIC stops across host suspend and
// CLOCK_BOOTTIME does not, and CLOCK_MONOTONIC_RAW is unslewed (measured
// 2.04 s behind CLOCK_MONOTONIC at 14.6 days of host uptime). Each gets its
// own, all subtracted
// from the same `since_boot`, which keeps the Linux relation
// MONOTONIC <= BOOTTIME: both read `since_boot` at the rebase instant and
// thereafter advance at their own host clock's rate.
//
// The origins belong to the GUEST's clocks, not to the host clocks under them.
// On Darwin, which has no CLOCK_BOOTTIME, the guest's MONOTONIC and BOOTTIME
// both ride the host's CLOCK_MONOTONIC and used to share one origin -- right
// until a checkpoint is restored, which has to move them apart: MONOTONIC goes
// on from where it was, and BOOTTIME also counts the time the machine spent
// stopped. See guest_clock_resume.
enum guest_clock {
    GUEST_CLOCK_MONOTONIC,
    GUEST_CLOCK_BOOTTIME,
    GUEST_CLOCK_RAW,
    GUEST_CLOCK_COUNT,
};

// The host clock under each, which must be the one clockid_to_real in
// kernel/time.c reads for the same guest clock.
static const clockid_t guest_clock_host_id[GUEST_CLOCK_COUNT] = {
    [GUEST_CLOCK_MONOTONIC] = CLOCK_MONOTONIC,
    [GUEST_CLOCK_BOOTTIME] = GUEST_UPTIME_HOST_CLOCK,
#ifdef CLOCK_MONOTONIC_RAW
    [GUEST_CLOCK_RAW] = CLOCK_MONOTONIC_RAW,
#else
    [GUEST_CLOCK_RAW] = CLOCK_MONOTONIC,
#endif
};

// Which origin a guest clockid is measured from, or -1 for a clock with none
// -- CLOCK_REALTIME and its variants, CLOCK_TAI and the CPU-time clocks, which
// the guest reads straight through.
static int guest_clock_index(uint_t clock) {
    switch (clock) {
        case CLOCK_MONOTONIC_:
        case CLOCK_MONOTONIC_COARSE_:
            return GUEST_CLOCK_MONOTONIC;
        case CLOCK_BOOTTIME_:
        case CLOCK_BOOTTIME_ALARM_:
            return GUEST_CLOCK_BOOTTIME;
        case CLOCK_MONOTONIC_RAW_:
            return GUEST_CLOCK_RAW;
        default:
            return -1;
    }
}

static pthread_mutex_t guest_clock_lock = PTHREAD_MUTEX_INITIALIZER;
// The boot_time the origins below were placed for. boot_time changes when the
// guest boots (run_at_boot seeds it earlier, and a guest can be booted again
// in the same process), and the origins move with it. A re-boot therefore
// restarts the guest's monotonic clocks near zero, which is what a reboot
// means -- and in AOK it happens in become_first_process, before any guest
// task exists to see it. A checkpoint restore sets both itself, under
// guest_clock_lock, and a restore is not a boot.
static _Atomic time_t guest_clock_boot = (time_t) -1;
// Each guest clock's origin: the reading of its host clock, in ns, at which
// the guest clock read zero.
static _Atomic int64_t guest_clock_origin_ns[GUEST_CLOCK_COUNT];

static int64_t timespec_to_ns(struct timespec ts) {
    return (int64_t) ts.tv_sec * (int64_t) NSEC_PER_SEC_U64 + ts.tv_nsec;
}

// Place every origin, once per boot. Called with guest_clock_lock held.
static void guest_clock_place_origins(time_t boot) {
    // Realtime first, then the host clocks: the gap between the reads can then
    // only make uptime smaller, so btime never comes out a second EARLY. The
    // extra microsecond covers Darwin, which reports both clocks in whole
    // microseconds.
    int64_t real = timespec_to_ns(timespec_now(CLOCK_REALTIME));
    int64_t since_boot = real - (int64_t) boot * (int64_t) NSEC_PER_SEC_U64;
    for (int i = 0; i < GUEST_CLOCK_COUNT; i++) {
        int64_t host = timespec_to_ns(timespec_now(guest_clock_host_id[i]));
        // Origin before boot, so a reader that sees the new boot sees it.
        atomic_store_explicit(&guest_clock_origin_ns[i], host - since_boot + 1000,
                              memory_order_release);
    }
    atomic_store_explicit(&guest_clock_boot, boot, memory_order_release);
}

// Rebase one host reading onto the guest's origin for that clock: the host's
// reading minus the origin. A pure offset within a boot, so the result never
// runs backward and never changes rate -- which is what lets the timer layer
// go on working entirely in host time, with only the guest-facing conversions
// below moved.
static int64_t guest_clock_rebase_ns(int idx, int64_t host_ns) {
    // boot_time is written by kernel/init.c without a lock, once per boot;
    // every reader of it reads it like this.
    time_t boot = boot_time;
    if (atomic_load_explicit(&guest_clock_boot, memory_order_acquire) != boot) {
        pthread_mutex_lock(&guest_clock_lock);
        // Read again under the lock. The one taken above can be stale by now:
        // a restore that moved the clocks while this thread waited here set
        // boot_time too, and placing the origins for the old value would put
        // every clock back to a fresh boot's.
        boot = boot_time;
        if (atomic_load_explicit(&guest_clock_boot, memory_order_acquire) != boot)
            guest_clock_place_origins(boot);
        pthread_mutex_unlock(&guest_clock_lock);
    }
    int64_t up = host_ns - atomic_load_explicit(&guest_clock_origin_ns[idx],
                                                memory_order_acquire);
    return up > 0 ? up : 0;
}

static struct timespec ns_to_timespec(int64_t ns) {
    return (struct timespec) {
        .tv_sec = (time_t) (ns / (int64_t) NSEC_PER_SEC_U64),
        .tv_nsec = (long) (ns % (int64_t) NSEC_PER_SEC_U64),
    };
}

struct timespec guest_clock_from_host(uint_t clock, struct timespec host) {
    int idx = guest_clock_index(clock);
    if (idx < 0)
        return host;                        // no boot origin: realtime, cpu clocks
    return ns_to_timespec(guest_clock_rebase_ns(idx, timespec_to_ns(host)) + time_ns_offset(clock));
}

struct timespec guest_clock_now(uint_t clock, clockid_t host_clock) {
    int idx = guest_clock_index(clock);
    if (idx < 0)
        return timespec_now(host_clock);
    // The origin's own host clock, which is what host_clock is for every
    // caller that got it from clockid_to_real.
    return ns_to_timespec(guest_clock_rebase_ns(
        idx, timespec_to_ns(timespec_now(guest_clock_host_id[idx]))) + time_ns_offset(clock));
}

struct timespec guest_clock_machine_now(uint_t clock) {
    int idx = guest_clock_index(clock);
    assert(idx >= 0);
    return ns_to_timespec(guest_clock_rebase_ns(
        idx, timespec_to_ns(timespec_now(guest_clock_host_id[idx]))));
}

uint64_t guest_uptime_ns(void) {
    // Deliberately the same origin the guest's own CLOCK_BOOTTIME goes
    // through, on the same host clock, so the two are not merely close but
    // identical -- that identity is what makes "realtime minus
    // CLOCK_BOOTTIME", which is what util-linux's dmesg computes, come out as
    // btime.
    return (uint64_t) guest_clock_rebase_ns(
        GUEST_CLOCK_BOOTTIME,
        timespec_to_ns(timespec_now(guest_clock_host_id[GUEST_CLOCK_BOOTTIME])));
}

void guest_clock_read(struct guest_clock_reading *out) {
    int64_t host[GUEST_CLOCK_COUNT];
    for (int i = 0; i < GUEST_CLOCK_COUNT; i++)
        host[i] = timespec_to_ns(timespec_now(guest_clock_host_id[i]));
    // The wall clock LAST, for the reason guest_clock_place_origins reads it
    // first: realtime minus uptime then comes out no earlier than the boot
    // instant, so btime is still boot_time's second when this is resumed.
    int64_t real = timespec_to_ns(timespec_now(CLOCK_REALTIME));
    int64_t guest[GUEST_CLOCK_COUNT];
    for (int i = 0; i < GUEST_CLOCK_COUNT; i++)
        guest[i] = guest_clock_rebase_ns(i, host[i]);
    // After the rebasing, which places the origins if nothing has yet this
    // boot, so this is the boot they were placed for.
    time_t boot = atomic_load_explicit(&guest_clock_boot, memory_order_acquire);
    *out = (struct guest_clock_reading) {
        .monotonic_ns = guest[GUEST_CLOCK_MONOTONIC],
        .boottime_ns = guest[GUEST_CLOCK_BOOTTIME],
        .raw_ns = guest[GUEST_CLOCK_RAW],
        .realtime_ns = real,
        .boot_time = (int64_t) boot,
    };
}

// A restored machine's clocks have to go on from the image, not from zero.
// Its programs hold ABSOLUTE deadlines on them in their own memory, which the
// image carries verbatim: Python's time.sleep is clock_nanosleep(
// CLOCK_MONOTONIC, TIMER_ABSTIME), and so are glibc's CLOCK_MONOTONIC
// condition variables and every event loop's timer wheel. Restarted at zero,
// every one of those deadlines lay "uptime at the save" in the future -- a
// restored Python daemon on the iPad woke a minute late, and after hours of
// uptime it would have been hours. `uptime` read "up 0 min" after every
// restore.
//
// Linux's answer for a machine that stopped and came back is hibernation's,
// and this copies it: MONOTONIC and MONOTONIC_RAW do not count the time the
// machine was stopped, so they continue from their saved values; BOOTTIME does,
// so it also advances by the host's wall-clock time between the save and now.
// That keeps MONOTONIC <= BOOTTIME, keeps uptime (which IS BOOTTIME) from
// ever going backward, and leaves btime -- realtime minus uptime -- exactly
// where it was, as it is after a resume from hibernation. A wall clock that
// went BACKWARD in between counts as no time at all rather than as negative
// time. boot_time comes back too, so everything dated from it still agrees.
//
// The rebasing sites only ever compute "guest now" from these origins, so
// moving them here, before any restored task runs, is all a deadline needs:
// the task that was frozen inside clock_nanosleep re-executes it after the
// restore, and its deadline is interpreted against the continued clock.
int64_t guest_clock_resume(const struct guest_clock_reading *saved) {
    int64_t value[GUEST_CLOCK_COUNT] = {
        [GUEST_CLOCK_MONOTONIC] = saved->monotonic_ns,
        [GUEST_CLOCK_BOOTTIME] = saved->boottime_ns,
        [GUEST_CLOCK_RAW] = saved->raw_ns,
    };
    pthread_mutex_lock(&guest_clock_lock);
    // Realtime first and the host clocks after it, which is the order that
    // keeps btime on its second (see guest_clock_read).
    int64_t stopped = timespec_to_ns(timespec_now(CLOCK_REALTIME)) - saved->realtime_ns;
    if (stopped < 0)
        stopped = 0;
    value[GUEST_CLOCK_BOOTTIME] += stopped;
    for (int i = 0; i < GUEST_CLOCK_COUNT; i++) {
        if (value[i] < 0)
            value[i] = 0;
        int64_t host = timespec_to_ns(timespec_now(guest_clock_host_id[i]));
        atomic_store_explicit(&guest_clock_origin_ns[i], host - value[i],
                              memory_order_release);
    }
    // The key before boot_time, both after the origins: a reader that sees
    // boot_time match the key sees these origins, and one that sees it not
    // match takes this lock and finds them already placed.
    atomic_store_explicit(&guest_clock_boot, (time_t) saved->boot_time,
                          memory_order_release);
    boot_time = (time_t) saved->boot_time;
    pthread_mutex_unlock(&guest_clock_lock);
    return stopped;
}

void guest_clock_restart(time_t boot) {
    pthread_mutex_lock(&guest_clock_lock);
    guest_clock_place_origins(boot);
    boot_time = boot;
    pthread_mutex_unlock(&guest_clock_lock);
}

uint64_t guest_uptime_ticks(void) {
    // USER_HZ ticks, Linux's 100 Hz. (It was rounded to tenths while
    // /proc/uptime printed its hundredths without zero-padding.)
    return guest_uptime_ns() / NSEC_PER_TICK;
}

// ---- the guest's load average ---------------------------------------------
//
// Linux's calc_load over the guest's OWN runnable tasks, so /proc/loadavg and
// sysinfo(2) describe the guest rather than the host.
//
// It read 0.00 under load: after 65 s of one busy loop, still 0.00, where Linux
// reads 0.66. The count was "alive minus io-blocked minus one", the one being
// the reader -- but a task reading /proc/loadavg is inside read(2), and
// TASK_MAY_BLOCK has already marked it io-blocked, so it was subtracted twice
// and one busy task counted as none. sysinfo(2) arrived with its caller NOT
// blocked, so there the same "- 1" was right. guest_count_runnable() now
// leaves out `current` by identity, which is right for both, whether or not
// the caller happens to be marked blocked when it counts.
//
// The average also used to advance only when somebody read it, applying the
// reader's instantaneous count to every 5-second step it had missed. For a
// steady load and a frequent poller that is the same answer, but a load that
// ended just before a read was never seen at all (15 s of a busy loop, then a
// read 2 s after it stopped: 0.00 with the count fixed, where Linux reads the
// decaying average), and a reader that polls every 10 s samples at half
// Linux's rate, and only ever at the instant it wakes. So, as on Linux, a timer
// takes the samples: a detached thread that wakes every 5 s, the same shape as
// the netlink link watcher (fs/sock/rtnetlink.c), started when the first process is
// created. A reader still applies an overdue sample itself, so if that thread
// cannot be created, or has not been scheduled yet, the average degrades to
// the old read-driven behaviour rather than freezing.
#define GUEST_LOAD_FSHIFT 11
#define GUEST_LOAD_FIXED_1 (1u << GUEST_LOAD_FSHIFT)
#define GUEST_LOAD_PERIOD_NS (5 * NSEC_PER_SEC_U64)  // Linux's LOAD_FREQ
#define GUEST_LOAD_MAX_STEPS 64

static lock_t guest_load_lock = LOCK_INITIALIZER;
static uint64_t guest_load[3];       // FIXED_1-scaled; under guest_load_lock
static uint64_t guest_load_due_ns;   // uptime of the next sample; 0 = not started
// guest_load_due_ns, readable without the lock by the fast path.
static _Atomic uint64_t guest_load_due_hint;

// Runnable in Linux's sense, as near as AOK can tell: alive, not parked in a
// blocking call, and not the caller. A task sampling the average is running at
// that instant only BECAUSE it is sampling, so counting it would put a floor
// of 1.00 under an idle guest; the timer thread has no `current` and excludes
// nothing. Zombies and exiting tasks stay on alive_pids_list until they are
// reaped, and do not run. Nor does a task parked by a checkpoint freeze
// (checkpoint_park_if_frozen), which waits on a condition variable of its own
// with io_block clear: counted, a guest frozen for a save would have added
// every one of its tasks to the average once the timer took samples on its
// own.
static long guest_count_runnable(void) {
    long count = 0;
    complex_lockt(&pids_lock, 0);
    struct pid *pid_entry;
    list_for_each_entry(&alive_pids_list, pid_entry, alive) {
        struct task *task = pid_entry->task;
        if (task == NULL || task == current || task->io_block ||
                task->zombie || task->exiting ||
                atomic_load_explicit(&task->ckpt_frozen, memory_order_relaxed))
            continue;
        count++;
    }
    unlock(&pids_lock);
    return count;
}

// Linux's calc_load, including the round-up that lets a rising average
// actually reach the count instead of stalling a fraction below it.
static uint64_t guest_calc_load(uint64_t load, uint64_t exp, uint64_t active) {
    uint64_t newload = load * exp + active * (GUEST_LOAD_FIXED_1 - exp);
    if (active >= load)
        newload += GUEST_LOAD_FIXED_1 - 1;
    return newload / GUEST_LOAD_FIXED_1;
}

// Take whatever samples are due. Cheap when none is: one clock read and one
// atomic load, no lock.
static void guest_loadavg_sample(void) {
    static const uint64_t exp[3] = {1884, 2014, 2037}; // exp(-5s/{1,5,15}min) in FIXED_1
    uint64_t now = guest_uptime_ns();
    uint64_t due = atomic_load_explicit(&guest_load_due_hint, memory_order_acquire);
    if (due != 0 && now < due && due - now <= GUEST_LOAD_PERIOD_NS)
        return;

    // Counted before guest_load_lock, which therefore never nests pids_lock.
    uint64_t active = (uint64_t) guest_count_runnable() * GUEST_LOAD_FIXED_1;
    lock(&guest_load_lock, 0);
    // The clock again, under the lock. A `now` read before it could predate a
    // catch-up another caller has just applied, and a schedule that moved past
    // a stale `now` by more than a period looks exactly like a new boot below
    // -- which would zero the average.
    now = guest_uptime_ns();
    if (guest_load_due_ns == 0 || guest_load_due_ns > now + GUEST_LOAD_PERIOD_NS) {
        // The first sample of this boot -- or uptime restarted under a new
        // one, and the old machine's average is not this one's.
        memset(guest_load, 0, sizeof(guest_load));
        guest_load_due_ns = (now / GUEST_LOAD_PERIOD_NS + 1) * GUEST_LOAD_PERIOD_NS;
    } else if (now >= guest_load_due_ns) {
        // Several due at once means the sampler was not running (an app that
        // was suspended, or no sampler at all); like Linux catching up after a
        // tickless idle, apply the present count to each, up to a limit.
        uint64_t steps = 1 + (now - guest_load_due_ns) / GUEST_LOAD_PERIOD_NS;
        uint64_t apply = steps < GUEST_LOAD_MAX_STEPS ? steps : GUEST_LOAD_MAX_STEPS;
        for (uint64_t s = 0; s < apply; s++)
            for (int i = 0; i < 3; i++)
                guest_load[i] = guest_calc_load(guest_load[i], exp[i], active);
        guest_load_due_ns += steps * GUEST_LOAD_PERIOD_NS;
    }
    atomic_store_explicit(&guest_load_due_hint, guest_load_due_ns, memory_order_release);
    unlock(&guest_load_lock);
}

static void *guest_loadavg_thread(void *unused) {
    (void) unused;
    // Darwin names the calling thread and takes only the name; see
    // update_thread_name and kernel/swap.c's kswapd.
#if __APPLE__
    pthread_setname_np("loadavg");
#else
    pthread_setname_np(pthread_self(), "loadavg");
#endif
    for (;;) {
        guest_loadavg_sample();
        jit_idle_tick();
        uint64_t now = guest_uptime_ns();
        uint64_t due = atomic_load_explicit(&guest_load_due_hint, memory_order_acquire);
        uint64_t wait = due > now ? due - now : 0;
        if (wait > GUEST_LOAD_PERIOD_NS)
            wait = GUEST_LOAD_PERIOD_NS;
        // A millisecond past the boundary, so the sample is due when it looks.
        wait += 1000000;
        struct timespec nap = {
            .tv_sec = (time_t) (wait / NSEC_PER_SEC_U64),
            .tv_nsec = (long) (wait % NSEC_PER_SEC_U64),
        };
        nanosleep(&nap, NULL);
    }
    return NULL;
}

static void guest_loadavg_start(void) {
    static atomic_bool started;
    if (atomic_exchange_explicit(&started, true, memory_order_acq_rel))
        return;
    guest_loadavg_sample();   // starts the schedule at this boot
    pthread_t thread;
    if (pthread_create(&thread, NULL, guest_loadavg_thread, NULL) == 0)
        pthread_detach(thread);
    else
        printk("WARNING: no load average sampler thread; the average advances only when read\n");
}

void get_guest_loadavg(uint64_t out[3]) {
    guest_loadavg_sample();   // nothing to do unless a sample is overdue
    lock(&guest_load_lock, 0);
    for (int i = 0; i < 3; i++)
        out[i] = guest_load[i] << (16 - GUEST_LOAD_FSHIFT);
    unlock(&guest_load_lock);
}

// ---- CPU time counters that never run backward ------------------------------
//
// /proc/stat's user/system/idle must only ever grow, and each line's total
// should grow with the clock. AOK measures busy time (host thread or process
// CPU time) and has no scheduler to measure idle with, so idle is capacity
// minus busy. Two things make that subtraction go negative, and both are
// normal:
//
//  - Sampling skew. A thread's CPU time as another thread reads it advances
//    in steps. Measured on macOS, a busy thread's CPU time grew up to 3.1 ms
//    MORE than the wall clock over the same 50 ms interval (and up to 5.5 ms
//    less).
//  - More work than capacity. A slot here is pid % ncpu, not a real CPU, so
//    two busy tasks can share one; and the aggregate line is process CPU time,
//    which can span more host cores than the guest is told it has.
//
// So each line keeps a ledger. Idle only takes what capacity is left after
// busy, and never gives any back. Busy may run ahead of the capacity left for
// it by CPU_TIME_SLACK_NS -- the skew, which the next read repays -- and
// anything beyond that is DISCARDED, not owed: a slot at 200% for ten seconds
// reads 100% busy, and when it goes idle it reads idle, rather than reading
// 100% busy for ten more seconds while idle waited out the debt.
#define CPU_TIME_SLACK_NS (2 * NSEC_PER_TICK)

struct cpu_time_ledger {
    uint64_t capacity;                     // at the last update
    uint64_t user, system, idle;           // reported; each only grows
    uint64_t dropped_user, dropped_system; // busy time discarded as over capacity
};

static void cpu_time_ledger_update(struct cpu_time_ledger *l, uint64_t capacity,
                                   uint64_t slack, uint64_t raw_user, uint64_t raw_system) {
    // Capacity only goes backward when uptime restarted under a new boot.
    if (capacity < l->capacity)
        *l = (struct cpu_time_ledger) {0};
    l->capacity = capacity;

    uint64_t user = raw_user > l->dropped_user ? raw_user - l->dropped_user : 0;
    uint64_t system = raw_system > l->dropped_system ? raw_system - l->dropped_system : 0;
    // A sample can dip (a thread whose times the host would not report this
    // once); what was already reported stands.
    if (user < l->user)
        user = l->user;
    if (system < l->system)
        system = l->system;

    uint64_t room = (capacity > l->idle ? capacity - l->idle : 0) + slack;
    if (user + system > room) {
        // Only this update's growth is cut, in proportion. What was reported
        // before always fits, because every update leaves
        // user + system + idle <= capacity + slack.
        uint64_t excess = user + system - room;
        uint64_t grew_user = user - l->user, grew_system = system - l->system;
        uint64_t grew = grew_user + grew_system;
        uint64_t cut_user = grew == 0 ? 0 :
            (uint64_t) ((double) excess * ((double) grew_user / (double) grew));
        if (cut_user > grew_user)
            cut_user = grew_user;
        uint64_t cut_system = excess - cut_user;
        if (cut_system > grew_system) {
            cut_user += cut_system - grew_system;
            cut_system = grew_system;
            if (cut_user > grew_user)
                cut_user = grew_user;
        }
        user -= cut_user;
        system -= cut_system;
        l->dropped_user += cut_user;
        l->dropped_system += cut_system;
    }

    uint64_t idle = capacity > user + system ? capacity - user - system : 0;
    if (idle < l->idle)
        idle = l->idle;
    l->user = user;
    l->system = system;
    l->idle = idle;
}

// How much more busy time cpu_time_ledger_update would take with these totals
// before it cut any: 0 for a full ledger. The slack counts: sampled thread
// time arrives in bursts, and a ledger that takes overflow needs the same
// room to run ahead as one whose own tasks burst, or a burst read a moment
// after the last is discarded.
static uint64_t cpu_time_ledger_free(const struct cpu_time_ledger *l, uint64_t capacity,
                                     uint64_t slack, uint64_t raw_user, uint64_t raw_system) {
    static const struct cpu_time_ledger fresh;
    if (capacity < l->capacity)
        l = &fresh;   // the update will start it over
    uint64_t user = raw_user > l->dropped_user ? raw_user - l->dropped_user : 0;
    uint64_t system = raw_system > l->dropped_system ? raw_system - l->dropped_system : 0;
    if (user < l->user)
        user = l->user;
    if (system < l->system)
        system = l->system;
    uint64_t limit = (capacity > l->idle ? capacity - l->idle : 0) + slack;
    return limit > user + system ? limit - user - system : 0;
}

static void cpu_time_ledger_ticks(const struct cpu_time_ledger *l, struct cpu_usage *out) {
    out->user_ticks = l->user / NSEC_PER_TICK;
    out->system_ticks = l->system / NSEC_PER_TICK;
    out->idle_ticks = l->idle / NSEC_PER_TICK;
    out->nice_ticks = 0;
}

static lock_t cpu_total_lock = LOCK_INITIALIZER;
static struct cpu_time_ledger cpu_total_ledger;   // under cpu_total_lock
// What the machine had used before the image it was restored from. Under
// cpu_total_lock, and what is of one slot under cpu_slots_lock.
static struct guest_cpu_usage_saved cpu_usage_before;

void guest_cpu_usage_total(uint64_t user_ns, uint64_t system_ns, struct cpu_usage *out) {
    int ncpu = get_cpu_count();
    if (ncpu < 1)
        ncpu = 1;
    uint64_t capacity = (uint64_t) ncpu * guest_uptime_ns();
    lock(&cpu_total_lock, 0);
    cpu_time_ledger_update(&cpu_total_ledger, capacity, (uint64_t) ncpu * CPU_TIME_SLACK_NS,
                           user_ns + cpu_usage_before.user, system_ns + cpu_usage_before.system);
    cpu_time_ledger_ticks(&cpu_total_ledger, out);
    unlock(&cpu_total_lock);
}

// ---- per-emulated-CPU time accounting (for /proc/stat's cpuN lines) --------
//
// iSH has no real CPU affinity: every guest task is a host pthread that the
// host kernel schedules wherever it likes, so "which emulated CPU did the
// work" has no ground truth. Define it here instead: each task is bucketed
// into virtual-CPU slot pid % ncpu and its REAL thread CPU time is charged to
// that slot -- live tasks are sampled on each /proc/stat read, and do_exit
// banks a task's final time so short-lived processes (compilers!) stay
// visible in the counters. This replaces the old even split of the process
// total, which made every cpuN line identical and diluted a busy task's usage
// by 1/ncpu.
//
// The slots are the affinity mask's CPUs, so the CPUs outside it (iOS keeps a
// third back for the UI) are charged nothing directly. But the mask is only
// advice: the host runs every guest thread somewhere, and a guest that runs
// more busy threads than the mask names really does keep more cores busy. So
// what a slot's tasks run beyond its capacity -- two busy tasks in one slot,
// or more busy tasks than slots -- is moved onto slots with room, the mask's
// first and then the rest, and only what no slot has room for is discarded.
// `stress-ng --cpu 6` on a 6-core iPhone with 4 in the mask showed cpu4 and
// cpu5 at 0% while the "cpu" line said 86%; the cpuN lines now add up to it.
// The sums still won't match exactly: the "cpu" line is the whole process,
// non-task host threads included.

#define CPU_SLOTS_MAX GUEST_CPU_SLOTS_MAX
// Nanoseconds, like everything the ledgers above work in. They were ticks, and
// every exiting task gave up the fraction of a tick it had run past its last
// whole one -- up to 10 ms each, which a compile's thousands of short-lived
// processes turn into seconds of busy time that never appeared.
static _Atomic uint64_t cpu_slot_dead_user[CPU_SLOTS_MAX];
static _Atomic uint64_t cpu_slot_dead_system[CPU_SLOTS_MAX];
static struct cpu_time_ledger cpu_slot_ledger[CPU_SLOTS_MAX];   // under cpu_slots_lock
// The overflow each slot has received from slots that were full; it only
// grows, until a new boot starts the ledgers over. Under cpu_slots_lock.
static uint64_t cpu_slot_spill_user[CPU_SLOTS_MAX], cpu_slot_spill_system[CPU_SLOTS_MAX];
static uint64_t cpu_slot_spill_capacity;

// Serializes banking against the /proc/stat reader. Without this, a task
// exiting mid-read could be counted twice in one snapshot: sampled live
// during the reader's task-list walk, then ALSO included via the dead-slot
// totals it banked before the reader loaded them. That read reports an
// inflated cpuN value and the next read drops back down -- a backward-moving
// /proc/stat counter, which real kernels never produce and which top-style
// tools turn into a huge unsigned delta (ktop crashed on exactly this).
// Lock order: pids_lock -> cpu_slots_lock (the reader); do_exit's banking
// takes only cpu_slots_lock.
static lock_t cpu_slots_lock = LOCK_INITIALIZER;

static int task_cpu_slot(struct task *task, int ncpu) {
    if (ncpu > CPU_SLOTS_MAX)
        ncpu = CPU_SLOTS_MAX;
    if (ncpu < 1)
        ncpu = 1;
    return (int) (task->pid % (dword_t) ncpu);
}

// The calling host thread's CPU time by its own clock, the one a guest's
// CLOCK_THREAD_CPUTIME_ID reads.
//
// thread_info is the only way to another thread's time, and to the split
// between user and system. But asked by a thread about ITSELF, older Darwin
// kernels leave out the run on the CPU it is in the middle of: on an A10X
// (iPadOS 17) a thread that had spun 9ms since it last slept read 6.9ms less
// from thread_info than from its clock; an M4 on iPadOS 26 and macOS read the
// same from both. A thread CPU timer takes "now" on its own thread when it is
// armed, so there a 5ms timer was anchored that far back and fired with 1.2 to
// 3.7ms used (tests/manual/timer_thread_cpu_early, 27-30 rounds of 30, and the
// same on an A9). So a thread's reading of itself is topped up to this.
uint64_t host_thread_cpu_ns_self(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0)
        return 0;
    return (uint64_t) ts.tv_sec * NSEC_PER_SEC_U64 + (uint64_t) ts.tv_nsec;
}

// What the task's host thread has used, which is all of it but for what a
// restored task had used before.
static void task_host_thread_cpu_ns(struct task *task, uint64_t *user_ns, uint64_t *system_ns) {
    *user_ns = 0;
    *system_ns = 0;
#ifdef __APPLE__
    mach_port_t mach_thread = pthread_mach_thread_np(task->thread);
    if (mach_thread != MACH_PORT_NULL) {
        thread_basic_info_data_t info;
        mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
        if (thread_info(mach_thread, THREAD_BASIC_INFO,
                        (thread_info_t) &info, &count) == KERN_SUCCESS) {
            *user_ns = (uint64_t) info.user_time.seconds * NSEC_PER_SEC_U64
                       + (uint64_t) info.user_time.microseconds * 1000;
            *system_ns = (uint64_t) info.system_time.seconds * NSEC_PER_SEC_U64
                         + (uint64_t) info.system_time.microseconds * 1000;
        }
    }
    if (pthread_equal(task->thread, pthread_self())) {
        uint64_t own = host_thread_cpu_ns_self();
        if (own > *user_ns + *system_ns)
            *user_ns = own - *system_ns;
    }
#else
    clockid_t clkid;
    if (pthread_getcpuclockid(task->thread, &clkid) == 0) {
        struct timespec ts;
        if (clock_gettime(clkid, &ts) == 0)
            *user_ns = (uint64_t) ts.tv_sec * NSEC_PER_SEC_U64 + (uint64_t) ts.tv_nsec;
    }
#endif
}

void task_thread_cpu_time_ns(struct task *task, uint64_t *user_ns, uint64_t *system_ns) {
    task_host_thread_cpu_ns(task, user_ns, system_ns);
    // And what it had used before the image it was restored from.
    *user_ns += (uint64_t) task->cpu_before_utime.sec * NSEC_PER_SEC_U64
                + (uint64_t) task->cpu_before_utime.usec * 1000;
    *system_ns += (uint64_t) task->cpu_before_stime.sec * NSEC_PER_SEC_U64
                  + (uint64_t) task->cpu_before_stime.usec * 1000;
}

// ---- a thread's CPU clock, for a timer on it -------------------------------
//
// The timer's own thread reads it with the timer's lock held, and
// timer_gettime with the process's as well. It used to look the thread up by
// number each time, which takes pids_lock -- and pids_lock comes BEFORE
// group->lock everywhere else, so a program that made threads while others
// asked a timer for its time could stop for good, and the whole machine with
// it (tests/manual/timer_thread_cpu_early.c's new threads: within a second).
// This lock is taken last, and nothing is taken under it.
//
// The thread lets go of its clock as it ends and before its host thread does,
// under the lock, so whoever finds a task here reads a thread that is running.
struct thread_cpu_clock {
    unsigned refs; // the thread's own, and one for each timer
    struct task *task; // NULL once it has ended
};
static lock_t thread_cpu_clock_lock = LOCK_INITIALIZER;

struct thread_cpu_clock *thread_cpu_clock_get(struct task *task) {
    lock(&thread_cpu_clock_lock, 0);
    struct thread_cpu_clock *clock = task->cpu_clock;
    if (clock == NULL && !task->cpu_clock_ended) {
        clock = malloc(sizeof(*clock));
        if (clock != NULL) {
            *clock = (struct thread_cpu_clock) {.refs = 1, .task = task};
            task->cpu_clock = clock;
        }
    }
    if (clock != NULL)
        clock->refs++;
    unlock(&thread_cpu_clock_lock);
    return clock;
}

void thread_cpu_clock_put(struct thread_cpu_clock *clock) {
    if (clock == NULL)
        return;
    lock(&thread_cpu_clock_lock, 0);
    bool last = --clock->refs == 0;
    unlock(&thread_cpu_clock_lock);
    if (last)
        free(clock);
}

bool thread_cpu_clock_read(struct thread_cpu_clock *clock, struct timespec *now) {
    uint64_t user_ns = 0, system_ns = 0;
    lock(&thread_cpu_clock_lock, 0);
    bool running = clock != NULL && clock->task != NULL;
    if (running)
        task_thread_cpu_time_ns(clock->task, &user_ns, &system_ns);
    unlock(&thread_cpu_clock_lock);
    if (!running)
        return false;
    uint64_t ns = user_ns + system_ns;
    *now = (struct timespec) {
        .tv_sec = (time_t) (ns / NSEC_PER_SEC_U64),
        .tv_nsec = (long) (ns % NSEC_PER_SEC_U64),
    };
    return true;
}

void thread_cpu_clock_end(struct task *task) {
    lock(&thread_cpu_clock_lock, 0);
    struct thread_cpu_clock *clock = task->cpu_clock;
    task->cpu_clock = NULL;
    task->cpu_clock_ended = true;
    if (clock != NULL)
        clock->task = NULL;
    unlock(&thread_cpu_clock_lock);
    thread_cpu_clock_put(clock);
}

void task_bank_cpu_time(struct task *task) {
    lock(&cpu_slots_lock, 0);
    if (!task->cpu_time_banked) {
        uint64_t user_ns, system_ns;
        task_host_thread_cpu_ns(task, &user_ns, &system_ns);
        int slot = task_cpu_slot(task, get_cpu_count_allowed());
        atomic_fetch_add(&cpu_slot_dead_user[slot], user_ns);
        atomic_fetch_add(&cpu_slot_dead_system[slot], system_ns);
        task->cpu_time_banked = true;
    }
    unlock(&cpu_slots_lock);
}

int get_emulated_per_cpu_usage(struct cpu_usage **cpus_usage) {
    int ncpu = get_cpu_count();
    if (ncpu < 1)
        ncpu = 1;
    struct cpu_usage *cpus = calloc((size_t) ncpu, sizeof(*cpus));
    if (cpus == NULL)
        return _ENOMEM;
    uint64_t busy_user[CPU_SLOTS_MAX] = {0}, busy_system[CPU_SLOTS_MAX] = {0};

    complex_lockt(&pids_lock, 0);
    // Hold cpu_slots_lock across BOTH the live walk and the dead-slot loads:
    // an exiting task then either banked before this snapshot (skipped live,
    // counted dead) or banks after it (counted live now, dead next time) --
    // never both in one read, so the reported counters stay monotonic.
    lock(&cpu_slots_lock, 0);
    struct pid *pid_entry;
    list_for_each_entry(&alive_pids_list, pid_entry, alive) {
        struct task *task = pid_entry->task;
        // A banked task's time is already in the dead-slot totals; its host
        // thread may be gone, so don't sample it (and don't double-count).
        // A task whose own host thread hasn't started yet still carries its
        // PARENT's pthread from the task_create_ struct copy -- sampling it
        // would charge the parent's whole CPU time to this task's slot, then
        // retract it on the next read (backward counters).
        if (task == NULL || task->cpu_time_banked || !task->host_thread_started)
            continue;
        // (What it had used before a restore is in the slots' own totals from
        // then, like that of every task there was.)
        uint64_t user_ns, system_ns;
        task_host_thread_cpu_ns(task, &user_ns, &system_ns);
        int slot = task_cpu_slot(task, get_cpu_count_allowed());
        busy_user[slot] += user_ns;
        busy_system[slot] += system_ns;
    }

    // Each virtual CPU has the guest's uptime of capacity; whatever its tasks
    // did not use was idle. Read after the walk, so it covers every sample the
    // walk took. The ledgers keep each field from ever running backward.
    uint64_t capacity = guest_uptime_ns();
    int nslots = ncpu < CPU_SLOTS_MAX ? ncpu : CPU_SLOTS_MAX;
    if (capacity < cpu_slot_spill_capacity) {
        // A new boot: the ledgers start over, and what they received with them.
        memset(cpu_slot_spill_user, 0, sizeof(cpu_slot_spill_user));
        memset(cpu_slot_spill_system, 0, sizeof(cpu_slot_spill_system));
    }
    cpu_slot_spill_capacity = capacity;

    // The full slots first: what their ledgers cut is the overflow.
    uint64_t free_ns[CPU_SLOTS_MAX] = {0};
    uint64_t over_user = 0, over_system = 0;
    for (int i = 0; i < nslots; i++) {
        busy_user[i] += atomic_load(&cpu_slot_dead_user[i]) + cpu_slot_spill_user[i] +
            cpu_usage_before.slot_user[i];
        busy_system[i] += atomic_load(&cpu_slot_dead_system[i]) + cpu_slot_spill_system[i] +
            cpu_usage_before.slot_system[i];
        struct cpu_time_ledger *l = &cpu_slot_ledger[i];
        free_ns[i] = cpu_time_ledger_free(l, capacity, CPU_TIME_SLACK_NS,
                                          busy_user[i], busy_system[i]);
        if (free_ns[i] != 0)
            continue;
        uint64_t dropped_user = l->dropped_user, dropped_system = l->dropped_system;
        if (capacity < l->capacity)
            dropped_user = dropped_system = 0;   // the update starts it over
        cpu_time_ledger_update(l, capacity, CPU_TIME_SLACK_NS, busy_user[i], busy_system[i]);
        over_user += l->dropped_user - dropped_user;
        over_system += l->dropped_system - dropped_system;
    }
    // Then the slots with room, lowest first: the mask's CPUs are 0..N-1, so
    // the ones outside it take only what the mask's could not.
    for (int i = 0; i < nslots; i++) {
        if (free_ns[i] == 0)
            continue;
        uint64_t over = over_user + over_system;
        if (over != 0) {
            uint64_t take = over < free_ns[i] ? over : free_ns[i];
            uint64_t take_user = (uint64_t) ((double) take * ((double) over_user / (double) over));
            if (take_user > over_user)
                take_user = over_user;
            if (take_user > take)
                take_user = take;
            uint64_t take_system = take - take_user;
            if (take_system > over_system) {
                take_system = over_system;
                take_user = take - take_system;
            }
            over_user -= take_user;
            over_system -= take_system;
            cpu_slot_spill_user[i] += take_user;
            cpu_slot_spill_system[i] += take_system;
            busy_user[i] += take_user;
            busy_system[i] += take_system;
        }
        cpu_time_ledger_update(&cpu_slot_ledger[i], capacity, CPU_TIME_SLACK_NS,
                               busy_user[i], busy_system[i]);
    }
    // What is left found no slot with room: discarded, as the ledgers do.
    for (int i = 0; i < ncpu; i++) {
        if (i >= CPU_SLOTS_MAX) {
            // task_cpu_slot never charges a task here, and no spill reaches it:
            // idle all along.
            cpus[i].idle_ticks = capacity / NSEC_PER_TICK;
            continue;
        }
        cpu_time_ledger_ticks(&cpu_slot_ledger[i], &cpus[i]);
    }
    unlock(&cpu_slots_lock);
    unlock(&pids_lock);
    *cpus_usage = cpus;
    return 0;
}

// For a saved session: both lines as they read now, and as they are to go on
// from.
void guest_cpu_usage_save(struct guest_cpu_usage_saved *out) {
    memset(out, 0, sizeof(*out));
    get_total_cpu_usage();
    struct cpu_usage *cpus = NULL;
    if (get_emulated_per_cpu_usage(&cpus) == 0)
        free(cpus);
    lock(&cpu_total_lock, 0);
    out->user = cpu_total_ledger.user;
    out->system = cpu_total_ledger.system;
    unlock(&cpu_total_lock);
    lock(&cpu_slots_lock, 0);
    for (int i = 0; i < CPU_SLOTS_MAX; i++) {
        out->slot_user[i] = cpu_slot_ledger[i].user;
        out->slot_system[i] = cpu_slot_ledger[i].system;
    }
    unlock(&cpu_slots_lock);
}

void guest_cpu_usage_resume(const struct guest_cpu_usage_saved *saved) {
    int ncpu = get_cpu_count();
    if (ncpu < 1)
        ncpu = 1;
    if (ncpu > CPU_SLOTS_MAX)
        ncpu = CPU_SLOTS_MAX;
    lock(&cpu_total_lock, 0);
    cpu_usage_before.user = saved->user;
    cpu_usage_before.system = saved->system;
    unlock(&cpu_total_lock);
    lock(&cpu_slots_lock, 0);
    memset(cpu_usage_before.slot_user, 0, sizeof(cpu_usage_before.slot_user));
    memset(cpu_usage_before.slot_system, 0, sizeof(cpu_usage_before.slot_system));
    // A CPU this machine does not have did what one that it has is said to.
    for (int i = 0; i < CPU_SLOTS_MAX; i++) {
        cpu_usage_before.slot_user[i % ncpu] += saved->slot_user[i];
        cpu_usage_before.slot_system[i % ncpu] += saved->slot_system[i];
    }
    unlock(&cpu_slots_lock);
}
