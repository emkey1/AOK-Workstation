// The small files of /proc/<pid> that say how a process is limited, charged and
// chosen: limits, schedstat, oom_score, oom_adj, timerslack_ns, personality,
// syscall, wchan and mountstats. Included by fs/proc/pid.c.

static int proc_pid_limits_show(struct proc_entry *entry, struct proc_data *buf) {
    static const struct {
        const char *name, *unit;
    } names[RLIMIT_NLIMITS_] = {
        [RLIMIT_CPU_] = {"Max cpu time", "seconds"},
        [RLIMIT_FSIZE_] = {"Max file size", "bytes"},
        [RLIMIT_DATA_] = {"Max data size", "bytes"},
        [RLIMIT_STACK_] = {"Max stack size", "bytes"},
        [RLIMIT_CORE_] = {"Max core file size", "bytes"},
        [RLIMIT_RSS_] = {"Max resident set", "bytes"},
        [RLIMIT_NPROC_] = {"Max processes", "processes"},
        [RLIMIT_NOFILE_] = {"Max open files", "files"},
        [RLIMIT_MEMLOCK_] = {"Max locked memory", "bytes"},
        [RLIMIT_AS_] = {"Max address space", "bytes"},
        [RLIMIT_LOCKS_] = {"Max file locks", "locks"},
        [RLIMIT_SIGPENDING_] = {"Max pending signals", "signals"},
        [RLIMIT_MSGQUEUE_] = {"Max msgqueue size", "bytes"},
        [RLIMIT_NICE_] = {"Max nice priority", NULL},
        [RLIMIT_RTPRIO_] = {"Max realtime priority", NULL},
        [RLIMIT_RTTIME_] = {"Max realtime timeout", "us"},
    };
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    struct rlimit_ limits[RLIMIT_NLIMITS_];
    lock(&task->group->lock, 0);
    memcpy(limits, task->group->limits, sizeof(limits));
    unlock(&task->group->lock);
    proc_put_task(task);

    // Linux pads the last column too, where there is one.
    proc_printf(buf, "%-25s %-20s %-20s %-10s\n", "Limit", "Soft Limit", "Hard Limit", "Units");
    for (int i = 0; i < RLIMIT_NLIMITS_; i++) {
        proc_printf(buf, "%-25s ", names[i].name);
        for (int hard = 0; hard < 2; hard++) {
            rlim_t_ value = hard ? limits[i].max : limits[i].cur;
            if (value == RLIM_INFINITY_)
                proc_printf(buf, "%-20s ", "unlimited");
            else
                proc_printf(buf, "%-20llu ", (unsigned long long) value);
        }
        if (names[i].unit != NULL)
            proc_printf(buf, "%-10s", names[i].unit);
        proc_printf(buf, "\n");
    }
    return 0;
}

// CPU time, time spent runnable and waiting for a CPU, and turns on one. Darwin
// tells nobody the second, and nothing counts the third.
static int proc_pid_schedstat_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    uint64_t user = 0, system = 0;
    if (!task->zombie && !task->exiting)
        task_thread_cpu_time_ns(task, &user, &system);
    proc_put_task(task);
    proc_printf(buf, "%llu 0 0\n", (unsigned long long) (user + system));
    return 0;
}

// Linux's oom_badness, as proc_oom_score scales it: thousandths of the memory
// there is, moved by oom_score_adj, between 0 and 1333. One that is never to
// be killed is 0.
static int proc_pid_oom_score_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    int adj = task->oom_score_adj;
    struct mm *mm = proc_task_mm_retain(task);
    long score = 0;
    if (mm != NULL && adj != -1000) {
        struct proc_mem_usage usage = proc_mem_usage(&mm->mem);
        uint64_t total = get_mem_usage().total / PAGE_SIZE;
        long used = total != 0 ? (long) ((uint64_t) usage.rss * 1000 / total) : 0;
        score = (1000 + used + adj) * 2 / 3;
        if (score < 0)
            score = 0;
    }
    if (mm != NULL)
        mm_release(mm);
    proc_put_task(task);
    proc_printf(buf, "%ld\n", score);
    return 0;
}

// oom_score_adj as it was before 2.6.36, -17 to 15.
static int proc_pid_oom_adj_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    int adj = task->oom_score_adj;
    proc_put_task(task);
    proc_printf(buf, "%d\n", adj == 1000 ? 15 : adj * 17 / 1000);
    return 0;
}

static int proc_pid_parse_long(struct proc_data *data, long long *value) {
    char text[32], *end;
    size_t n = data->size;
    while (n > 0 && isspace((unsigned char) data->data[n - 1]))
        n--;
    if (n == 0 || n >= sizeof(text))
        return _EINVAL;
    memcpy(text, data->data, n);
    text[n] = '\0';
    errno = 0;
    *value = strtoll(text, &end, 0);
    return *end != '\0' || errno != 0 ? _EINVAL : 0;
}

static int proc_pid_oom_adj_update(struct proc_entry *entry, struct proc_data *data) {
    long long value;
    int err = proc_pid_parse_long(data, &value);
    if (err < 0)
        return err;
    if (value < -17 || value > 15)
        return _EINVAL;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    task->oom_score_adj = value == 15 ? 1000 : (int) value * 1000 / 17;
    proc_put_task(task);
    return 0;
}

// PR_SET_TIMERSLACK's, for a process with the right to change another's
// scheduling. Anybody may open it, and only then is told.
static int proc_pid_timerslack_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    int err = task == current || current_capable(CAP_SYS_NICE_) ? 0 : _EPERM;
    if (err == 0)
        proc_printf(buf, "%llu\n", (unsigned long long) task_timer_slack(task));
    proc_put_task(task);
    return err;
}
static int proc_pid_timerslack_update(struct proc_entry *entry, struct proc_data *data) {
    long long value;
    int err = proc_pid_parse_long(data, &value);
    if (err < 0)
        return err;
    if (value < 0)
        return _EINVAL;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    if (task != current && !current_capable(CAP_SYS_NICE_))
        err = _EPERM;
    else
        task_set_timer_slack(task, (uint64_t) value);
    proc_put_task(task);
    return err;
}

static int proc_pid_personality_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    proc_printf(buf, "%08x\n", task->group->personality);
    proc_put_task(task);
    return 0;
}

// The system call a task is waiting in: its number, its six arguments, and the
// stack and program counters. "running" for one that is not waiting, and for a
// native program, which makes none.
static int proc_pid_syscall_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    if (task->zombie || task->exiting) {
        proc_printf(buf, "-1 0x0 0x0\n");
    } else if (task->native_running != NULL || (task != current && !task->io_block)) {
        proc_printf(buf, "running\n");
    } else {
        qword_t args[6], ip, sp;
        qword_t nr = ptrace_syscall_now(task, args, &ip, &sp);
        proc_printf(buf, "%lld", (long long) nr);
        for (int i = 0; i < 6; i++)
            proc_printf(buf, " 0x%llx", (unsigned long long) args[i]);
        proc_printf(buf, " 0x%llx 0x%llx\n", (unsigned long long) sp, (unsigned long long) ip);
    }
    proc_put_task(task);
    return 0;
}

// The kernel function a task sleeps in, by name. AOK has none to name, and "0"
// is what Linux says of one that is not asleep or not the reader's to ask of.
static int proc_pid_wchan_show(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "0");
    return 0;
}

// What is behind each page of the address space, in 64 bits apiece: whether it is
// there (63) or swapped out (62), whether it is a file's or shared (61), and whether
// nobody else has it (56). Where in the memory it is, Linux says only to root, and
// there is no such place here. Soft-dirty (55) is never set, as on a Linux built
// without it, which every arm64 one is.
#define PAGEMAP_PRESENT (UINT64_C(1) << 63)
#define PAGEMAP_SWAPPED (UINT64_C(1) << 62)
#define PAGEMAP_FILE (UINT64_C(1) << 61)
#define PAGEMAP_ALONE (UINT64_C(1) << 56)
#define PAGEMAP_UNWRITTEN (UINT64_C(1) << 57)     // (kernel/userfaultfd.c)

static uint64_t pagemap_entry(struct mem *mem, page_t page, bool swaps) {
    struct pt_entry *pt = mem_pt(mem, page);
    if (pt == NULL)
        return 0;
    const bool anon = ((pt->flags & P_ANONYMOUS) || pt->data->copied) && !(pt->flags & P_SHARED);
    const uint64_t file = anon ? 0 : PAGEMAP_FILE;
    const uint64_t unwritten = pt->flags & P_UNWRITTEN ? PAGEMAP_UNWRITTEN : 0;
    if (swaps && mem_page_is_swapped(pt))
        return PAGEMAP_SWAPPED | file | unwritten;
    // One that is watched and not there yet has its mark where a swapped one has
    // its place, and Linux shows it as that.
    if (!mem_page_is_touched(pt))
        return unwritten ? PAGEMAP_SWAPPED | unwritten : 0;
    // (Known of the memory that was mapped at once, not of each page in it: after a fork
    // one that the other process has copied since is still said to be shared.)
    const bool alone = atomic_load_explicit(&pt->data->refcount, memory_order_relaxed) <= data_owner_entries(pt->data, mem) &&
        mmap_cache_count(pt->data->cache_entry) <= 1;
    return PAGEMAP_PRESENT | file | unwritten | (alone ? PAGEMAP_ALONE : 0);
}

static ssize_t proc_pid_pagemap_pread(struct proc_entry *entry, struct proc_data *buf, off_t offset, int UNUSED(flags)) {
    if (offset < 0 || offset % 8 != 0 || buf->size % 8 != 0)
        return _EINVAL;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return 0;       // (It was opened while there was one.)
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    proc_put_task(task);
    if (mm == NULL)
        return 0;
    struct mem *mem = &mm->mem;
    const bool swaps = swap_enabled();
    const uint64_t first = (uint64_t) offset / 8;
    size_t n = 0;
    mem_read_lock_quiesce_aware(mem);
    for (; n < buf->size / 8 && first + n < mem->page_limit; n++) {
        const uint64_t is = pagemap_entry(mem, (page_t) (first + n), swaps);
        memcpy(buf->data + n * 8, &is, 8);
    }
    mem_read_unlock_quiesce_aware(mem);
    mm_release(mm);
    return (ssize_t) (n * 8);
}

// PAGEMAP_SCAN: the stretches of pages that are of the kinds asked for, and, if that
// is asked for, protected in the same step so that the next write to them shows
// (kernel/userfaultfd.c). Checked against Linux 6.12 (tests/manual/userfaultfd_writes.c).
#define PM_SCAN_WP_MATCHING_ 1
#define PM_SCAN_CHECK_WPASYNC_ 2
#define PAGE_IS_WPALLOWED_ (UINT64_C(1) << 0)
#define PAGE_IS_WRITTEN_ (UINT64_C(1) << 1)
#define PAGE_IS_FILE_ (UINT64_C(1) << 2)
#define PAGE_IS_PRESENT_ (UINT64_C(1) << 3)
#define PAGE_IS_SWAPPED_ (UINT64_C(1) << 4)
// ...and the zero page, huge pages and soft-dirty ones, which there are none of.
#define PAGE_IS_ALL_ UINT64_C(0xff)

struct pm_scan_arg_ {
    uint64_t size, flags, start, end, walk_end, vec, vec_len, max_pages;
    uint64_t category_inverted, category_mask, category_anyof_mask, return_mask;
};
struct pm_region_ { uint64_t start, end, categories; };

static uint64_t pagemap_scan_categories(struct mem *mem, page_t page, const struct mem_lazy_map *lazy, bool swaps) {
    if (lazy != NULL) {
        // Nothing of it is there. Linux calls that written only where it has a page
        // table, and has none for such a stretch.
        return (lazy->flags & P_WATCHED ? PAGE_IS_WPALLOWED_ : 0) |
                ((lazy->flags & P_WATCH_MARKS) == P_WATCHED ? PAGE_IS_WRITTEN_ : 0);
    }
    const unsigned flags = mem_pt(mem, page)->flags;
    const uint64_t is = pagemap_entry(mem, page, swaps);
    return (flags & P_WATCHED ? PAGE_IS_WPALLOWED_ : 0) | (flags & P_UNWRITTEN ? 0 : PAGE_IS_WRITTEN_) |
            (is & PAGEMAP_PRESENT ? PAGE_IS_PRESENT_ | (is & PAGEMAP_FILE ? PAGE_IS_FILE_ : 0) : 0) |
            (is & PAGEMAP_SWAPPED ? PAGE_IS_SWAPPED_ : 0);
}

// How many stretches are gathered before the lock is let go to hand them over.
#define PAGEMAP_SCAN_AT_ONCE 64

struct pagemap_scan {
    struct pm_scan_arg_ arg;
    page_t page, end;
    uint64_t found;                 // pages
    uint64_t handed;                // stretches the program has
    struct pm_region_ regions[PAGEMAP_SCAN_AT_ONCE];
    unsigned count;
};

// Goes on from s->page, under the lock: to the end, to where no more is wanted (1),
// or to where the regions have to be handed over first (0). EPERM at a page that is
// not watched and had to be.
static int pagemap_scan_some(struct pagemap_scan *s, struct mem *mem, bool *writing) {
    const struct pm_scan_arg_ *arg = &s->arg;
    const bool swaps = swap_enabled();
    struct mem_lazy_map *lazy;
    page_t next;
    for (; (next = mem_next_occupied(mem, s->page, &lazy)) < s->end; s->page = next) {
        const page_t page = s->page = next;
        next = lazy == NULL ? page + 1 : lazy->end < s->end ? lazy->end : s->end;
        const uint64_t is = pagemap_scan_categories(mem, page, lazy, swaps);
        if (!(is & PAGE_IS_WPALLOWED_)) {
            if (arg->flags & PM_SCAN_CHECK_WPASYNC_)
                return _EPERM;
            if (arg->flags & PM_SCAN_WP_MATCHING_)
                continue;
        }
        const uint64_t asked = is ^ arg->category_inverted;
        if ((asked & arg->category_mask) != arg->category_mask ||
                (arg->category_anyof_mask != 0 && !(asked & arg->category_anyof_mask)))
            continue;
        if (arg->max_pages != 0) {
            if (s->found == arg->max_pages)
                return 1;
            if (next - page > arg->max_pages - s->found)
                next = page + (page_t) (arg->max_pages - s->found);
        }

        const bool protect = (arg->flags & PM_SCAN_WP_MATCHING_) && (is & PAGE_IS_WRITTEN_);
        if (protect && !*writing) {
            // What it takes to protect one is to stop every thread of the program.
            // When nothing was written, which is most of the time, that is not needed.
            mem_read_unlock_quiesce_aware(mem);
            mem_write_lock_pokes_external(mem);
            *writing = true;
            next = page;            // once more: it was anybody's in between
            continue;
        }
        if (arg->vec_len != 0) {
            struct pm_region_ *last = s->count == 0 ? NULL : &s->regions[s->count - 1];
            const uint64_t from = (uint64_t) page << PAGE_BITS, to = (uint64_t) next << PAGE_BITS;
            if (last != NULL && last->end == from && last->categories == (is & arg->return_mask)) {
                last->end = to;
            } else if (s->handed + s->count == arg->vec_len) {
                return 1;           // no room for it, so it is not protected either
            } else if (s->count == PAGEMAP_SCAN_AT_ONCE) {
                return 0;
            } else {
                s->regions[s->count++] = (struct pm_region_) {from, to, is & arg->return_mask};
            }
        }
        if (protect)
            mem_watch_change(mem, page, next, 0, P_UNWRITTEN);
        s->found += next - page;
    }
    s->page = s->end;
    return 1;
}

static int proc_pid_pagemap_ioctl(struct proc_entry *entry, dword_t cmd, guest_addr_t addr) {
    if (cmd != PAGEMAP_SCAN_)
        return _EINVAL;
    struct pagemap_scan s = {};
    struct pm_scan_arg_ *arg = &s.arg;
    if (user_get(addr, *arg))
        return _EFAULT;
    if (arg->size != sizeof(*arg) ||
            (arg->flags & ~(uint64_t) (PM_SCAN_WP_MATCHING_ | PM_SCAN_CHECK_WPASYNC_)) ||
            ((arg->category_inverted | arg->category_mask | arg->category_anyof_mask | arg->return_mask) &
                    ~PAGE_IS_ALL_) ||
            arg->start % PAGE_SIZE != 0 || (arg->vec == 0 && arg->vec_len != 0))
        return _EINVAL;

    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    if (!current_may_access_task_mem(task)) {
        proc_put_task(task);
        return _EACCES;
    }
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    proc_put_task(task);
    if (mm == NULL)
        return _ESRCH;
    struct mem *mem = &mm->mem;
    const uint64_t limit = (uint64_t) mem->page_limit << PAGE_BITS;
    if (arg->end < arg->start || arg->start > limit || arg->end > limit) {
        mm_release(mm);
        return _EFAULT;
    }
    s.page = (page_t) (arg->start >> PAGE_BITS);
    s.end = (page_t) ((arg->end + PAGE_SIZE - 1) >> PAGE_BITS);

    int res = 0;
    while (res == 0) {
        bool writing = false;
        mem_read_lock_quiesce_aware(mem);
        res = pagemap_scan_some(&s, mem, &writing);
        if (writing)
            mem_write_unlock_pokes_external(mem);
        else
            mem_read_unlock_quiesce_aware(mem);
        // The last may go on in the next lot.
        const unsigned whole = res == 0 ? s.count - 1 : s.count;
        if (whole != 0 && user_write(arg->vec + s.handed * sizeof(s.regions[0]), s.regions,
                    whole * sizeof(s.regions[0])))
            res = _EFAULT;
        s.handed += whole;
        s.regions[0] = s.regions[s.count == 0 ? 0 : s.count - 1];
        s.count -= whole;
    }
    mm_release(mm);
    arg->walk_end = (uint64_t) (res < 0 ? s.end : s.page) << PAGE_BITS;
    if (user_put(addr + offsetof(struct pm_scan_arg_, walk_end), arg->walk_end))
        return _EFAULT;
    return res < 0 ? res : (int) s.handed;
}

// 5 puts VmHWM back to what there is now, and 4 would clear the soft-dirty bits that
// pagemap has not got. 1 to 3 would begin anew to count which pages are used, for
// smaps' Referenced, which nothing here does: they are refused.
static int proc_pid_clear_refs_update(struct proc_entry *entry, struct proc_data *data) {
    long long value;
    int err = proc_pid_parse_long(data, &value);
    if (err < 0)
        return err;
    if (value != 4 && value != 5)
        return _EINVAL;
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    bool stale;
    struct mm *mm = proc_entry_mm_retain(entry, task, &stale);
    proc_put_task(task);
    if (mm == NULL)
        return 0;
    if (value == 5)
        mem_rss_pages_peak_reset(&mm->mem);
    mm_release(mm);
    return 0;
}

// The POSIX timers of the process, newest first. (Linux has them in the order they
// were made; here it is that of their numbers, of which each takes the first free one.)
static int proc_pid_timers_show(struct proc_entry *entry, struct proc_data *buf) {
    struct task *task = proc_get_task(entry);
    if (task == NULL)
        return _ESRCH;
    struct tgroup *group = task->group;
    lock(&group->lock, 0);
    for (int i = TIMERS_MAX - 1; i >= 0; i--) {
        const struct posix_timer *pt = &group->posix_timers[i];
        if (pt->timer == NULL || pt->going)
            continue;
        // The C libraries' name for a clock of the caller's own, whichever was used.
        const int clock = pt->clock == CLOCK_PROCESS_CPUTIME_ID_ ? -6 : pt->clock == CLOCK_THREAD_CPUTIME_ID_ ? -2 : (int) pt->clock;
        proc_printf(buf, "ID: %d\nsignal: %d/%016llx\nnotify: %s/%s.%d\nClockID: %d\n", pt->timer_id, pt->signal,
                (unsigned long long) pt->sig_value.sv_ptr, pt->tgroup == NULL ? "none" : "signal",
                pt->thread_pid != 0 ? "tid" : "pid",
                current_pid_shown(pt->thread_pid != 0 ? pt->thread_pid : task->tgid), clock);
    }
    unlock(&group->lock);
    proc_put_task(task);
    return 0;
}
