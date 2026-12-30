// Part of kernel/cgroup.c, which #includes it here: CPU time, and cpu.max.
// Not compiled on its own: it shares the file's static state and helpers.
//
// What a cgroup has used is what its tasks' host threads have, added up as it is
// asked for and as each one leaves or ends (cpu_charge_locked). So cpu.stat costs
// a running program nothing.
//
// A quota is kept by a thread of its own, which is there only while some cgroup
// has one. It looks as often as the quota could run out, and holds the cgroup's
// tasks, where they would take a signal, until the next period. It finds out
// after the fact, so a cgroup may use a little more than its quota; the next
// periods pay for that, and what it gets over any few of them is right.

#define CPU_NO_LIMIT UINT64_MAX
#define CPU_PERIOD_DEFAULT_US 100000
#define CPU_MIN_US 1000
#define CPU_MAX_PERIOD_US 1000000
#define CPU_MAX_QUOTA_US ((UINT64_C(1) << 44) - 1)

static _Atomic int cpu_limits;          // cgroups with a cpu.max
static bool cpu_keeper_on;              // pids_lock
static pthread_mutex_t hold_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t hold_cond = PTHREAD_COND_INITIALIZER;

static uint64_t rusage_usec(const struct timeval_ *t) {
    return (uint64_t) t->sec * 1000000 + (uint64_t) t->usec;
}

// What `task` has used since it was last asked goes to its cgroup and to those
// above. pids_lock held.
static void cpu_charge_locked(struct task *task) {
    if (task->group == NULL)
        return;
    struct rusage_ now = rusage_get_thread_cpu(task);
    uint64_t user = rusage_usec(&now.utime), system = rusage_usec(&now.stime);
    uint64_t more_user = user > task->cgroup_cpu_user ? user - task->cgroup_cpu_user : 0;
    uint64_t more_system = system > task->cgroup_cpu_system ? system - task->cgroup_cpu_system : 0;
    if (more_user == 0 && more_system == 0)
        return;
    task->cgroup_cpu_user += more_user;
    task->cgroup_cpu_system += more_system;
    for (struct cgroup *cg = task_cgroup(task); cg != NULL; cg = cg->parent) {
        cg->cpu.user += more_user;
        cg->cpu.system += more_system;
    }
}

static void cpu_charge_below_locked(struct cgroup *cg) {
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive)
        if (entry->task != NULL && entry->task->group != NULL &&
                cgroup_within(task_cgroup(entry->task), cg))
            cpu_charge_locked(entry->task);
}

static bool cpu_held(const struct cgroup *cg) {
    for (; cg != NULL; cg = cg->parent)
        if (cg->cpu.held)
            return true;
    return false;
}

// ---- the task's side

void cgroup_cpu_hold(void) {
    if (current == NULL || !atomic_load_explicit(&current->cgroup_held, memory_order_relaxed))
        return;
    // Whatever wants the task elsewhere is looked for every so often: a save, a
    // freeze, or the SIGKILL a held task still answers.
    pthread_mutex_lock(&hold_lock);
    while (atomic_load_explicit(&current->cgroup_held, memory_order_acquire) && !killed() &&
            !current->group->doing_group_exit && !checkpoint_freeze_pending()) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 5000000;
        if (until.tv_nsec >= 1000000000) {
            until.tv_nsec -= 1000000000;
            until.tv_sec++;
        }
        pthread_cond_timedwait(&hold_cond, &hold_lock, &until);
    }
    pthread_mutex_unlock(&hold_lock);
}

// ---- the keeper

static void cpu_follow_locked(struct cgroup *cg) {
    struct pid *entry;
    bool released = false;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct task *task = entry->task;
        if (task == NULL || task->group == NULL || !cgroup_within(task_cgroup(task), cg))
            continue;
        bool held = cpu_held(task_cgroup(task));
        released |= atomic_exchange(&task->cgroup_held, held) && !held;
    }
    if (released) {
        pthread_mutex_lock(&hold_lock);
        pthread_cond_broadcast(&hold_cond);
        pthread_mutex_unlock(&hold_lock);
    }
}

static void cpu_let_go_locked(struct cgroup *cg, uint64_t now) {
    if (!cg->cpu.held)
        return;
    cg->cpu.held = false;
    cg->cpu.held_usec += (now - cg->cpu.held_since) / 1000;
    cpu_follow_locked(cg);
}

// One limited cgroup, at `now`. The nanoseconds until it wants another look.
static uint64_t cpu_look_locked(struct cgroup *cg, uint64_t now, unsigned busy) {
    struct cgroup_cpu *c = &cg->cpu;
    uint64_t total = c->user + c->system, used = total - c->seen;
    c->seen = total;
    c->used += used;
    c->left -= (int64_t) used;
    uint64_t period = c->period * 1000;
    if (now >= c->period_end) {
        // Linux's timer stops when nothing runs, so an idle period is none.
        if (c->used != 0 || c->held) {
            c->nr_periods++;
            if (c->burst != 0 && c->used > c->quota) {
                uint64_t over = c->used - c->quota;
                c->nr_bursts++;
                c->burst_usec += over < c->burst ? over : c->burst;
            }
        }
        uint64_t passed = (now - c->period_end) / period + 1;
        int64_t most = (int64_t) (c->quota + c->burst);
        // The first of them is paid for; many more at once are the app having
        // been suspended.
        for (uint64_t i = 0; i < passed && c->left < most; i++)
            c->left += (int64_t) c->quota;
        if (c->left > most)
            c->left = most;
        c->used = 0;
        c->period_end += passed * period;
        if (c->left > 0)
            cpu_let_go_locked(cg, now);
    }
    if (c->left <= 0 && !c->held) {
        c->held = true;
        c->held_since = now;
        c->nr_held++;
        cpu_follow_locked(cg);
    }
    uint64_t wait = c->period_end - now;
    if (!c->held) {
        uint64_t out = (uint64_t) c->left * 1000 / (busy != 0 ? busy : 1);
        if (out < 1000000)
            out = 1000000;
        if (busy != 0 && out < wait)
            wait = out;
    } else if (wait > 5000000) {
        wait = 5000000;   // some may not have stopped yet
    }
    return wait;
}

static uint64_t cpu_look_below_locked(struct cgroup *top, uint64_t now, struct task_list *poke) {
    uint64_t wait = UINT64_MAX;
    struct cgroup *child;
    if (top->cpu.quota != CPU_NO_LIMIT) {
        cpu_charge_below_locked(top);
        unsigned busy = 0;
        struct pid *entry;
        list_for_each_entry(&alive_pids_list, entry, alive) {
            struct task *task = entry->task;
            if (task != NULL && task->group != NULL && !task->io_block &&
                    cgroup_within(task_cgroup(task), top))
                busy++;
        }
        wait = cpu_look_locked(top, now, busy);
        if (top->cpu.held)
            list_for_each_entry(&alive_pids_list, entry, alive)
                if (entry->task != NULL && entry->task->group != NULL && !entry->task->io_block &&
                        !entry->task->zombie && cgroup_within(task_cgroup(entry->task), top))
                    task_list_add_locked(poke, entry->task);
    }
    list_for_each_entry(&top->children, child, siblings) {
        uint64_t theirs = cpu_look_below_locked(child, now, poke);
        if (theirs < wait)
            wait = theirs;
    }
    return wait;
}

static void *cpu_keeper(void *UNUSED(arg)) {
#ifdef __APPLE__
    pthread_setname_np("cgroup cpu.max");
#endif
    for (;;) {
        struct task_list poke = {};
        complex_lockt(&pids_lock, 0);
        if (atomic_load(&cpu_limits) == 0) {
            cpu_keeper_on = false;
            unlock(&pids_lock);
            return NULL;
        }
        uint64_t wait = cpu_look_below_locked(cgroup_root, now_ns(), &poke);
        unlock(&pids_lock);
        // Not the wake a freeze gives: a system call goes on.
        for (unsigned i = 0; i < poke.count; i++)
            cpu_poke(&poke.tasks[i]->cpu);
        task_list_release(&poke);
        if (wait > 100000000)
            wait = 100000000;
        nanosleep(&(struct timespec) {.tv_nsec = (long) wait}, NULL);
    }
}

// The quota, and what goes with a new one: a full period from now. pids_lock held.
static void cpu_max_set_locked(struct cgroup *cg, uint64_t quota, uint64_t period, uint64_t burst) {
    struct cgroup_cpu *c = &cg->cpu;
    if ((c->quota == CPU_NO_LIMIT) != (quota == CPU_NO_LIMIT))
        atomic_fetch_add(&cpu_limits, quota == CPU_NO_LIMIT ? -1 : 1);
    c->quota = quota;
    c->period = period;
    c->burst = burst;
    uint64_t now = now_ns();
    cpu_let_go_locked(cg, now);
    if (quota == CPU_NO_LIMIT)
        return;
    cpu_charge_below_locked(cg);
    c->seen = c->user + c->system;
    c->used = 0;
    c->left = (int64_t) quota;
    c->period_end = now + period * 1000;
    if (!cpu_keeper_on) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, cpu_keeper, NULL) == 0) {
            pthread_detach(thread);
            cpu_keeper_on = true;
        } else {
            printk("WARNING: cgroup: no thread to keep cpu.max; %s runs without a limit\n", cg->path);
        }
    }
}

static void cpu_reset_locked(struct cgroup *cg) {
    cpu_max_set_locked(cg, CPU_NO_LIMIT, CPU_PERIOD_DEFAULT_US, 0);
    cg->cpu.shares = 1024;
    cg->cpu.nr_periods = cg->cpu.nr_held = cg->cpu.held_usec = cg->cpu.nr_bursts = cg->cpu.burst_usec = 0;
}

// ---- the files

// Linux's sscanf("%20s %llu"): the quota or "max", and the period if it is there
// and a number.
static int write_cpu_max(struct cgroup *cg, char *text) {
    char quota_text[21];
    unsigned long long period = 0, quota = CPU_NO_LIMIT;
    int fields = sscanf(text, "%20s %llu", quota_text, &period);
    if (fields < 1)
        return _EINVAL;
    if (strcmp(quota_text, "max") != 0) {
        if (!isdigit((unsigned char) quota_text[0]))
            return _EINVAL;
        errno = 0;
        quota = strtoull(quota_text, NULL, 10);
        if (errno == ERANGE)
            return _EINVAL;
    }
    if (quota != CPU_NO_LIMIT && (quota < CPU_MIN_US || quota > CPU_MAX_QUOTA_US))
        return _EINVAL;
    if (fields == 2 && (period < CPU_MIN_US || period > CPU_MAX_PERIOD_US))
        return _EINVAL;
    int err = 0;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else if (quota != CPU_NO_LIMIT && (cg->cpu.burst > quota || cg->cpu.burst + quota > CPU_MAX_QUOTA_US))
        err = _EINVAL;
    else
        cpu_max_set_locked(cg, quota, fields == 2 ? period : cg->cpu.period, cg->cpu.burst);
    unlock(&pids_lock);
    return err;
}

static int write_cpu_burst(struct cgroup *cg, char *text) {
    char *s = strip(text), *end;
    if (!isdigit((unsigned char) *s))
        return _EINVAL;
    errno = 0;
    unsigned long long burst = strtoull(s, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    if (errno == ERANGE)
        return _ERANGE;
    int err = 0;
    complex_lockt(&pids_lock, 0);
    uint64_t quota = cg->cpu.quota;
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else if (burst > CPU_MAX_QUOTA_US || (quota != CPU_NO_LIMIT && (burst > quota || burst + quota > CPU_MAX_QUOTA_US)))
        err = _EINVAL;
    else
        cpu_max_set_locked(cg, quota, cg->cpu.period, burst);
    unlock(&pids_lock);
    return err;
}

static void show_cpu_max(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    uint64_t quota = cg->cpu.quota, period = cg->cpu.period;
    unlock(&pids_lock);
    if (quota == CPU_NO_LIMIT)
        text_add(t, "max %llu\n", (unsigned long long) period);
    else
        text_add(t, "%llu %llu\n", (unsigned long long) quota, (unsigned long long) period);
}

static void show_cpu_burst(struct cgroup *cg, struct text *t) {
    text_add(t, "%lld\n", (long long) pids_figure((int64_t *) &cg->cpu.burst));
}

// cpu.weight, and cpu.weight.nice, which is the same said as a niceness. Which
// thread runs is for the host to say, so this is kept and reported and changes
// nothing, as a niceness is (sys_setpriority). It is here because a container
// runtime writes it whether or not anybody asked for shares: without the file
// CRI-O starts no pod, and `--cpu-shares` stops a container of Podman's or Docker's.
//
// It is kept as Linux keeps it, 1024 to 100 of cpu.weight, or a niceness set
// would not read back the same.
static const uint32_t nice_shares[40] = {
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916,
    9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277,
    1024, 820, 655, 526, 423, 335, 272, 215, 172, 137,
    110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
};

static int cpu_shares_set(struct cgroup *cg, uint32_t shares) {
    int err = 0;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else
        cg->cpu.shares = shares;
    unlock(&pids_lock);
    return err;
}
static uint32_t cpu_shares(struct cgroup *cg) {
    complex_lockt(&pids_lock, 0);
    uint32_t shares = cg->cpu.shares;
    unlock(&pids_lock);
    return shares;
}

static int write_cpu_weight(struct cgroup *cg, char *text) {
    char *s = strip(text), *end;
    if (!isdigit((unsigned char) *s))
        return _EINVAL;
    errno = 0;
    unsigned long long weight = strtoull(s, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    if (errno == ERANGE || weight < 1 || weight > 10000)
        return _ERANGE;
    return cpu_shares_set(cg, (uint32_t) ((weight * 1024 + 50) / 100));
}
static void show_cpu_weight(struct cgroup *cg, struct text *t) {
    unsigned weight = (cpu_shares(cg) * 100 + 512) / 1024;
    text_add(t, "%u\n", weight < 1 ? 1 : weight > 10000 ? 10000 : weight);
}

static int write_cpu_weight_nice(struct cgroup *cg, char *text) {
    char *s = strip(text), *end;
    if (!isdigit((unsigned char) s[*s == '-']))
        return _EINVAL;
    errno = 0;
    long long nice = strtoll(s, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    if (errno == ERANGE || nice < -20 || nice > 19)
        return _ERANGE;
    return cpu_shares_set(cg, nice_shares[nice + 20]);
}
// The nearest there is.
static void show_cpu_weight_nice(struct cgroup *cg, struct text *t) {
    const int shares = (int) cpu_shares(cg);
    int at = 0;
    while (at + 1 < 40 && abs((int) nice_shares[at + 1] - shares) < abs((int) nice_shares[at] - shares))
        at++;
    text_add(t, "%d\n", at - 20);
}

static void show_cpu_stat(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    cpu_charge_below_locked(cg);
    struct cgroup_cpu c = cg->cpu;
    if (c.held)
        c.held_usec += (now_ns() - c.held_since) / 1000;
    bool more = cg->parent == NULL || has_cpu(cg);
    unlock(&pids_lock);
    text_add(t, "usage_usec %llu\nuser_usec %llu\nsystem_usec %llu\nnice_usec 0\n",
             (unsigned long long) (c.user + c.system), (unsigned long long) c.user, (unsigned long long) c.system);
    if (more)
        text_add(t, "nr_periods %llu\nnr_throttled %llu\nthrottled_usec %llu\n",
                 (unsigned long long) c.nr_periods, (unsigned long long) c.nr_held, (unsigned long long) c.held_usec);
    if (more)
        text_add(t, "nr_bursts %llu\nburst_usec %llu\n",
                 (unsigned long long) c.nr_bursts, (unsigned long long) c.burst_usec);
}
