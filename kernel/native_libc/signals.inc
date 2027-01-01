// Part of kernel/native_libc.c, which #includes it here: signals, sessions and the environment.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ------------------------------------------------------------------- signals
//
// A native program's handler is HOST code, and the kernel delivers a signal by
// building a sigcontext and jumping the guest CPU to the handler's address --
// which for host code is not a thing that can be done, there being no guest
// instruction stream to jump into. So dispositions split two ways:
//
//  - SIG_DFL and SIG_IGN go straight to the kernel. Those are dispositions it
//    implements itself, and they have to reach it: nohup's SIG_IGN on SIGHUP
//    and the SIG_IGN on SIGPIPE that keeps a broken pipe from killing an
//    applet are only meaningful there.
//  - A real handler is recorded here and the signal BLOCKED, so the kernel
//    holds it pending instead of taking the default action. Every syscall
//    drains the pending set (native_checkpoint -> nlibc_deliver_signals) and
//    calls the handler on the program's own thread.
//
// A handler therefore runs between syscalls rather than at an arbitrary
// instruction. For the programs this serves -- SIGWINCH redraws, ^C in an
// interactive applet -- that is where they would have run anyway. What it does
// not give: interruption of a compute loop that makes no syscalls at all, and
// no SA_SIGINFO or sigaltstack.

typedef void (*nlibc_sighandler)(int);

// Indexed by HOST signal number, and PER TASK.
//
// This was a plain static, with a note saying that two native programs running
// at once share other things too. It stopped being defensible when a native
// shell started spawning native children: zsh ignores SIGQUIT for itself at
// startup and then asks `sigaction(SIGQUIT, NULL, &act)` whether it was ALREADY
// ignored, to decide whether to record an inherited `trap -- '' QUIT`. Shared,
// the answer it got was its own parent's, so every subshell reported a trap
// that a real forked subshell does not have -- and, less visibly, one shell's
// SIG_IGN was another's disposition for every signal.
//
// __thread rather than per-task-struct because a native program IS a host
// thread here, and everything else the shim keeps for it (the delivery
// re-entry guard, the held set) is reached the same way.
// SA_SIGINFO handlers, which take (sig, siginfo_t *, void *). Kept beside the
// one-argument table rather than replacing it so that every "is something
// installed here" test in this file keeps working unchanged: a three-argument
// handler puts a marker in the one-argument table and the real function here.
typedef void (*nlibc_sigaction_handler)(int, siginfo_t *, void *);

struct nlibc_sigtable {
    nlibc_sighandler h[NSIG];
    nlibc_sigaction_handler h3[NSIG];
    // The sa_flags the program asked for, kept because nothing else can hold
    // them: the kernel's sighand->action for a signal the shim handles is a
    // placeholder (nlibc_set_disposition), so SA_RESTART would otherwise be
    // discarded at the door -- and it is exactly the flag the kernel needs
    // back, to decide whether an interrupted syscall restarts. Also what
    // sigaction()'s oact must report, so a get/modify/set caller does not
    // silently drop its own flags.
    int flags[NSIG];
};

// PER TASK, not per thread, and that distinction is the whole point.
//
// It was __thread, on the reasoning that a native program IS a host thread.
// True of the shells; false of anything with a runtime. A native program can
// create threads -- nlibc_pthread_create hands each one the creator's task --
// and then the thread that INSTALLS a handler is not the thread that reaches
// a checkpoint and delivers it. With the table per thread the deliverer sees
// an empty one, decides no signal here is interesting, and takes nothing: the
// signal stays pending forever.
//
// Measured: tokio registers its SIGCHLD handler from one thread and waits in
// the I/O driver on another, so a native Rust program that spawned a child
// never learned it had exited. It hung rather than failing, which is the
// worse half.
//
// Per task is also what the shells wanted all along -- two of them are two
// TASKS, so they still cannot see each other's dispositions.
static pthread_mutex_t nlibc_sigtable_lock = PTHREAD_MUTEX_INITIALIZER;

static struct nlibc_sigtable *nlibc_sigtable(void) {
    // The fallback for code reached with no task at all. Per thread because
    // there is nothing else to hang it on, and unreachable from a native
    // program, which always has one.
    static __thread struct nlibc_sigtable no_task;
    if (current == NULL)
        return &no_task;
    struct nlibc_sigtable *t = __atomic_load_n(&current->native_sigtable,
                                               __ATOMIC_ACQUIRE);
    if (t != NULL)
        return t;
    // The lock covers creation only. Entries are plain aligned pointer stores
    // afterwards: a thread installing a handler while a sibling delivers reads
    // either the old function or the new one, never a torn value, and a
    // program that needs those two ordered has to order them itself -- which
    // is exactly as true on a real kernel.
    pthread_mutex_lock(&nlibc_sigtable_lock);
    t = current->native_sigtable;
    if (t == NULL) {
        t = calloc(1, sizeof(*t));
        __atomic_store_n(&current->native_sigtable, t, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&nlibc_sigtable_lock);
    return t != NULL ? t : &no_task;
}

#define nlibc_handlers      (nlibc_sigtable()->h)
#define nlibc_handler_flags (nlibc_sigtable()->flags)
#define nlibc_info_handlers (nlibc_sigtable()->h3)

// Never called. Its address is the marker, and taking one keeps the compiler
// from folding it onto something else.
static void nlibc_siginfo_marker_fn(int sig) { (void) sig; }
#define NLIBC_SIGINFO_MARKER (&nlibc_siginfo_marker_fn)

// how values: Linux 0/1/2, Darwin 1/2/3.
static int nlibc_sigmask_how(int host_how) {
    switch (host_how) {
        case SIG_BLOCK:   return SIG_BLOCK_;
        case SIG_UNBLOCK: return SIG_UNBLOCK_;
        case SIG_SETMASK: return SIG_SETMASK_;
        default:          return -1;
    }
}

static sigset_t_ nlibc_sigset_to_guest(const sigset_t *host) {
    sigset_t_ out = 0;
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_signals); i++)
        if (sigismember(host, nlibc_signals[i].host) == 1)
            out |= (sigset_t_) 1 << (nlibc_signals[i].guest - 1);
    return out;
}

static void nlibc_sigset_from_guest(sigset_t_ guest, sigset_t *host) {
    sigemptyset(host);
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_signals); i++)
        if (guest & ((sigset_t_) 1 << (nlibc_signals[i].guest - 1)))
            sigaddset(host, nlibc_signals[i].host);
}

static void nlibc_update_held_signals(void);
static sigset_t_ nlibc_shim_held_signals(void);

static int nlibc_rt_sigprocmask(int guest_how, sigset_t_ set, sigset_t_ *old_out) {
    NATIVE_FRAME;
    guest_addr_t guest_set = native_scratch_put(&set, sizeof(set));
    guest_addr_t guest_old = old_out != NULL ? native_scratch_alloc(sizeof(set)) : 0;
    if (guest_set == 0 || (old_out != NULL && guest_old == 0))
        return _ENOMEM;
    sqword_t res = native_syscall(NATIVE_SYS_rt_sigprocmask, guest_how, guest_set,
            guest_old, sizeof(sigset_t_));
    if (res < 0)
        return (int) res;
    if (old_out != NULL && native_scratch_get(old_out, guest_old, sizeof(*old_out)) < 0)
        return _EFAULT;
    return 0;
}

// Sets the kernel's disposition and the block bit that goes with it.
static int nlibc_set_disposition(int guest_sig, nlibc_sighandler handler) {
    NATIVE_FRAME;
    // The kernel only ever sees SIG_DFL or SIG_IGN from a native program; a
    // real handler is ours to run, and the kernel's default action for it must
    // not fire in the meantime, which is what the block below is for.
    struct sigaction_ act = {
        .handler = handler == SIG_IGN ? SIG_IGN_ : SIG_DFL_,
    };
    guest_addr_t guest_act = native_scratch_put(&act, sizeof(act));
    if (guest_act == 0)
        return _ENOMEM;
    sqword_t res = native_syscall(NATIVE_SYS_rt_sigaction, guest_sig, guest_act, 0,
            sizeof(sigset_t_));
    if (res < 0)
        return (int) res;

    bool ours = handler != SIG_DFL && handler != SIG_IGN;
    int err = nlibc_rt_sigprocmask(ours ? SIG_BLOCK_ : SIG_UNBLOCK_,
            (sigset_t_) 1 << (guest_sig - 1), NULL);
    // The held set just changed; the kernel needs to know, or a wait would go
    // on ignoring a signal this program now handles.
    nlibc_update_held_signals();
    return err;
}

// What the kernel has for a signal this program never set. The table starts
// all SIG_DFL, but SIG_IGN survives exec: a shell that ran `trap "" INT`
// hands its children an ignored SIGINT, and they must be able to see it --
// dash and bash refuse to trap a signal ignored on entry, nohup-style code
// leaves it alone, env --list-signal-handling lists it. Until this, every
// native program read SIG_DFL back.
static nlibc_sighandler nlibc_inherited_disposition(int guest_sig) {
    NATIVE_FRAME;
    guest_addr_t guest_old = native_scratch_alloc(sizeof(struct sigaction_));
    if (guest_old == 0)
        return SIG_DFL;
    if (native_syscall(NATIVE_SYS_rt_sigaction, guest_sig, 0, guest_old, sizeof(sigset_t_)) < 0)
        return SIG_DFL;
    struct sigaction_ old;
    if (native_scratch_get(&old, guest_old, sizeof(old)) < 0)
        return SIG_DFL;
    return old.handler == SIG_IGN_ ? SIG_IGN : SIG_DFL;
}

int nlibc_sigaction(int host_sig, const struct sigaction *act, struct sigaction *oact) {
    if (host_sig <= 0 || host_sig >= NSIG)
        return nlibc_fail(_EINVAL);
    int guest_sig = nlibc_signal_to_guest(host_sig);
    if (guest_sig == 0)
        return nlibc_fail(_EINVAL);

    if (oact != NULL) {
        memset(oact, 0, sizeof(*oact));
        // The recorded flags, not just SA_SIGINFO. A get/modify/set caller --
        // bash's nojobs.c does exactly that -- read back sa_flags==0 and wrote
        // it straight out again, so the very first such round trip erased the
        // program's own SA_RESTART.
        oact->sa_flags = nlibc_handler_flags[host_sig];
        if (nlibc_handlers[host_sig] == NLIBC_SIGINFO_MARKER) {
            oact->sa_sigaction = nlibc_info_handlers[host_sig];
            oact->sa_flags |= SA_SIGINFO;
        } else {
            oact->sa_handler = nlibc_handlers[host_sig];
            if (oact->sa_handler == SIG_DFL)
                oact->sa_handler = nlibc_inherited_disposition(guest_sig);
        }
    }
    if (act == NULL)
        return 0;

    // SA_SIGINFO used to be refused, on the grounds that there was no siginfo
    // to hand host code. There was: rt_sigtimedwait writes one, and this file
    // was passing NULL for it. Refusing it stopped anything built on
    // signal_hook -- which is to say tokio's process and signal drivers, and
    // so every async Rust program that spawns a child.
    bool want_info = (act->sa_flags & SA_SIGINFO) != 0;
    nlibc_sighandler entry = want_info
            ? (act->sa_sigaction != NULL ? NLIBC_SIGINFO_MARKER : SIG_DFL)
            : act->sa_handler;
    // SIG_DFL and SIG_IGN are spelled in sa_handler even when SA_SIGINFO is
    // set, and they are not function pointers to call.
    if (want_info && (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN))
        entry = act->sa_handler;

    int err = nlibc_set_disposition(guest_sig, entry);
    if (err < 0)
        return nlibc_fail(err);
    nlibc_handler_flags[host_sig] = act->sa_flags;
    nlibc_handlers[host_sig] = entry;
    // AFTER the table is written, not before. nlibc_set_disposition also
    // updates the held set, but it runs first and computes it from a table
    // that does not yet contain this handler -- so the held set was always one
    // registration behind. Invisible in a shell, which installs several and
    // has the next one paper over the last, and fatal for a program with only
    // one: tokio installs a single SIGCHLD handler, the held set stayed empty,
    // and so a blocking poll in the guest was never interrupted for it. It
    // waited for a child that had already exited.
    nlibc_update_held_signals();
    nlibc_info_handlers[host_sig] = entry == NLIBC_SIGINFO_MARKER
            ? act->sa_sigaction : NULL;
    return 0;
}

nlibc_sighandler nlibc_signal(int host_sig, nlibc_sighandler handler) {
    if (host_sig <= 0 || host_sig >= NSIG) {
        nlibc_fail(_EINVAL);
        return SIG_ERR;
    }
    int guest_sig = nlibc_signal_to_guest(host_sig);
    if (guest_sig == 0) {
        nlibc_fail(_EINVAL);
        return SIG_ERR;
    }
    nlibc_sighandler previous = nlibc_handlers[host_sig];
    if (previous == SIG_DFL)
        previous = nlibc_inherited_disposition(guest_sig);
    int err = nlibc_set_disposition(guest_sig, handler);
    if (err < 0) {
        nlibc_fail(err);
        return SIG_ERR;
    }
    // signal(2) is the BSD flavour on both of this shim's worlds -- glibc's is
    // bsd_signal, Darwin's has always restarted -- so a handler installed this
    // way carries SA_RESTART even though the caller never spelled it. Clearing
    // it for SIG_DFL/SIG_IGN keeps nlibc_exec_reset_handlers from leaving a
    // restart flag behind on a disposition that no longer has a handler.
    nlibc_handler_flags[host_sig] =
            (handler != SIG_DFL && handler != SIG_IGN) ? SA_RESTART : 0;
    nlibc_handlers[host_sig] = handler;
    nlibc_update_held_signals();   // same ordering fix as nlibc_sigaction
    return previous;
}

// exec, for the stand-in that has to imitate one (see nlibc_exec_standin).
// A real exec resets every CAUGHT signal to its default and preserves the
// ignored ones, and the stand-in has to do it by hand because the C handlers
// it is still carrying belong to the program that is supposed to be gone.
//
// Not cosmetic. A shell's SIGCHLD handler is a reaper: leave it installed and
// the checkpoint in that wait loop can call it, it reaps the exec'd program
// with its own wait3, and the stand-in's wait comes back ECHILD with the
// status gone -- the same "reaped out from under the bookkeeping that needed
// it" the loop exists to prevent, one layer down. SIG_IGN survives, which is
// what makes `nohup cmd` still mean what it says.
static void nlibc_exec_reset_handlers(void) {
    for (int host_sig = 1; host_sig < NSIG; host_sig++) {
        nlibc_sighandler h = nlibc_handlers[host_sig];
        if (h != NULL && h != SIG_DFL && h != SIG_IGN)
            nlibc_signal(host_sig, SIG_DFL);
    }
}

// pthread_sigmask is the same request for one thread, and a native program's
// thread is its task, so it is the task's guest mask -- never the host's, which
// AOK holds as it does on purpose (the wake signal; see native_libc.h on
// longjmp). Returns the error number rather than setting errno, as pthreads do.
// libgit2's process spawner blocks SIGPIPE through it.
int nlibc_pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset) {
    int saved = errno;
    int r = nlibc_sigprocmask(how, set, oldset);
    int err = r < 0 ? errno : 0;
    errno = saved;
    return err;
}

// getloadavg(3): the guest's load, from its /proc/loadavg, rather than the
// host's. libgit2 seeds its random state with it.
int nlibc_getloadavg(double loadavg[], int nelem) {
    int fd = nlibc_open("/proc/loadavg", O_RDONLY);
    if (fd < 0)
        return -1;
    char buf[128];
    ssize_t n = nlibc_read(fd, buf, sizeof(buf) - 1);
    nlibc_close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    int got = 0;
    char *p = buf;
    while (got < nelem && got < 3) {
        char *end = NULL;
        double v = strtod(p, &end);
        if (end == p)
            break;
        loadavg[got++] = v;
        p = end;
    }
    return got > 0 ? got : -1;
}

int nlibc_sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    int guest_how = nlibc_sigmask_how(how);
    if (guest_how < 0)
        return nlibc_fail(_EINVAL);
    // A signal this shim handles must stay blocked whatever the program asks:
    // unblocking it would let the kernel take the default action for something
    // the program believes it has a handler for.
    sigset_t_ guest_set = set != NULL ? nlibc_sigset_to_guest(set) : 0;
    if (set != NULL && (guest_how == SIG_UNBLOCK_ || guest_how == SIG_SETMASK_)) {
        for (int sig = 1; sig < NSIG; sig++) {
            nlibc_sighandler h = nlibc_handlers[sig];
            if (h == NULL || h == SIG_DFL || h == SIG_IGN)
                continue;
            int guest_sig = nlibc_signal_to_guest(sig);
            if (guest_sig == 0)
                continue;
            sigset_t_ bit = (sigset_t_) 1 << (guest_sig - 1);
            if (guest_how == SIG_UNBLOCK_)
                guest_set &= ~bit;
            else
                guest_set |= bit;
        }
    }
    sigset_t_ prev_prog = current != NULL ? current->native_prog_blocked : 0;
    // Often nothing for the kernel to change: a signal with a handler is blocked there
    // all along, and zsh blocks and unblocks SIGCHLD around every pipeline. The call is
    // then only the stopping place that any system call is, and a loop with no other
    // needs that one: ^C ends it here. (With threads, which share the mask, it is the
    // kernel's to say, under its lock.)
    bool same = false;
    if (current != NULL && __atomic_load_n(&current->native_helper_threads, __ATOMIC_ACQUIRE) == 0) {
        const sigset_t_ blocked = current->blocked;
        same = set == NULL || (guest_how == SIG_BLOCK_ ? (guest_set & ~blocked) == 0 :
                guest_how == SIG_UNBLOCK_ ? (guest_set & blocked) == 0 : guest_set == blocked);
    }
    if (same) {
        native_checkpoint();
    } else {
        int err = nlibc_rt_sigprocmask(guest_how, guest_set, NULL);
        if (err < 0)
            return nlibc_fail(err);
    }

    // What the PROGRAM believes its mask is, which is the requested set before
    // the forcing above -- the kernel's own mask has the shim's blocking mixed
    // into it. Tracked so a signal the program deliberately blocked goes on not
    // interrupting its waits, while one the shim blocked behind its back still
    // does (struct task's native_held).
    if (current != NULL && set != NULL) {
        sigset_t_ want = nlibc_sigset_to_guest(set);
        if (guest_how == SIG_BLOCK_)
            current->native_prog_blocked |= want;
        else if (guest_how == SIG_UNBLOCK_)
            current->native_prog_blocked &= ~want;
        else
            current->native_prog_blocked = want;
        nlibc_update_held_signals();
    }

    // OLDSET is the program's own mask, NOT the kernel's, and that distinction
    // is the whole point rather than a nicety. Handing back the kernel's mask
    // told the program it had blocked every signal the shim was holding -- and
    // bash, which saves a mask and restores it (`sigprocmask(SIG_BLOCK, &set,
    // &oset)` then SIG_SETMASK of oset), thereby adopted the shim's blocking as
    // its own. From then on nothing could interrupt it: the held set was empty,
    // ^C at a prompt did not end the read it was waiting in, and the shell only
    // noticed at the next keystroke, which the interrupted read then ate.
    if (oldset != NULL)
        nlibc_sigset_from_guest(prev_prog, oldset);

    // A signal this call unblocked is delivered before it returns, which is
    // when Linux delivers it. The call's own syscall checkpointed BEFORE the
    // change, while the signal was still blocked, so without this it would
    // wait for whatever syscall the program happens to make next -- and a
    // program that unblocks and then tests a flag its handler sets would act
    // on state the handler had not updated yet.
    if (current != NULL && (prev_prog & ~current->native_prog_blocked) != 0)
        native_checkpoint();
    return 0;
}

// ------------------------------------------------- BSD sigsetmask/sigblock
//
// 4.2BSD's signal mask as an int, one bit per signal at (sig - 1). Everything
// they do goes through nlibc_sigprocmask, so the program's own mask
// (native_prog_blocked) and the shim's forced blocking stay in step -- which
// is the entire reason these exist rather than being left to the host. See the
// note in native_libc.h for what an unrouted sigsetmask did to dash's `wait`.
//
// Signals above 31 have no bit and are left alone: that is BSD's own
// limitation, not a shortcut, and a caller wanting more must use sigprocmask.
static void nlibc_intmask_to_sigset(int mask, sigset_t *set) {
    sigemptyset(set);
    for (int sig = 1; sig < 32; sig++)
        if (mask & (1 << (sig - 1)))
            sigaddset(set, sig);
}

static int nlibc_sigset_to_intmask(const sigset_t *set) {
    int mask = 0;
    for (int sig = 1; sig < 32; sig++)
        if (sigismember(set, sig) == 1)
            mask |= 1 << (sig - 1);
    return mask;
}

static int nlibc_sigmask_change(int how, int mask) {
    sigset_t set, old;
    nlibc_intmask_to_sigset(mask, &set);
    sigemptyset(&old);
    if (nlibc_sigprocmask(how, &set, &old) < 0)
        return -1;
    return nlibc_sigset_to_intmask(&old);
}

int nlibc_sigsetmask(int mask) {
    return nlibc_sigmask_change(SIG_SETMASK, mask);
}

int nlibc_sigblock(int mask) {
    return nlibc_sigmask_change(SIG_BLOCK, mask);
}

int nlibc_siggetmask(void) {
    // SIG_BLOCK of nothing: the mask is unchanged and the old one comes back.
    return nlibc_sigmask_change(SIG_BLOCK, 0);
}

int nlibc_sigpending(sigset_t *set) {
    NATIVE_FRAME;
    if (set == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_set = native_scratch_alloc(sizeof(sigset_t_));
    if (guest_set == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_rt_sigpending, guest_set);
    if (res < 0)
        return nlibc_fail((int) res);
    sigset_t_ pending = 0;
    if (native_scratch_get(&pending, guest_set, sizeof(pending)) < 0)
        return nlibc_fail(_EFAULT);
    nlibc_sigset_from_guest(pending, set);
    return 0;
}

// Dequeues one signal from `set`, waiting if `wait` is true. Returns the guest
// signal number, or a negative errno.
// The guest's siginfo as rt_sigtimedwait writes it. Two shapes, because it
// follows the TASK's ABI -- the same split the timespec below has. Only the
// fields a handler can act on are mirrored; the rest is padding this side
// never reads, which is why each is followed by the size the kernel asserts.
struct nlibc_guest_siginfo64 {
    sdword_t sig, sig_errno, code, _pad0;
    sdword_t pid;
    dword_t  uid;
    sdword_t status;
} __attribute__((packed));

struct nlibc_guest_siginfo32 {
    sdword_t sig, sig_errno, code;
    sdword_t pid;
    dword_t  uid;
    sdword_t status;
} __attribute__((packed));

// What a handler is actually given. Filled from whichever shape the task uses.
struct nlibc_taken_signal {
    int sig, sig_errno, code, status;
    int pid;
    unsigned uid;
    bool have_info;
};

// rt_sigtimedwait's second argument is the siginfo out-pointer, and it used to
// be passed as NULL here -- which is why SA_SIGINFO could only be refused. The
// information was always available; nothing was asking for it.
static int nlibc_sigtake_info(sigset_t_ set, bool wait,
                              struct nlibc_taken_signal *info) {
    NATIVE_FRAME;
    if (info != NULL)
        memset(info, 0, sizeof(*info));
    guest_addr_t guest_set = native_scratch_put(&set, sizeof(set));
    if (guest_set == 0)
        return _ENOMEM;

    bool abi64 = current != NULL && guest_abi_is_64bit(current->abi);
    size_t info_size = abi64 ? sizeof(struct nlibc_guest_siginfo64)
                             : sizeof(struct nlibc_guest_siginfo32);
    // The kernel writes the FULL siginfo, not just the prefix mirrored above,
    // so the scratch has to be the size it expects or the write runs off the
    // end of the allocation.
    guest_addr_t guest_info = 0;
    if (info != NULL) {
        guest_info = native_scratch_alloc(abi64 ? 128 : 128);
        if (guest_info == 0)
            return _ENOMEM;
    }

    guest_addr_t guest_timeout = 0;
    if (!wait) {
        if (guest_abi_is_64bit(current->abi)) {
            struct { sqword_t sec, nsec; } zero = {0, 0};
            guest_timeout = native_scratch_put(&zero, sizeof(zero));
        } else {
            struct { sdword_t sec, nsec; } zero = {0, 0};
            guest_timeout = native_scratch_put(&zero, sizeof(zero));
        }
        if (guest_timeout == 0)
            return _ENOMEM;
    }
    int res = (int) native_syscall(NATIVE_SYS_rt_sigtimedwait, guest_set, guest_info,
            guest_timeout, sizeof(sigset_t_));
    if (res > 0 && info != NULL) {
        union {
            struct nlibc_guest_siginfo64 a;
            struct nlibc_guest_siginfo32 b;
        } raw;
        memset(&raw, 0, sizeof(raw));
        if (native_scratch_get(&raw, guest_info, info_size) == 0) {
            if (abi64) {
                info->sig = raw.a.sig; info->sig_errno = raw.a.sig_errno;
                info->code = raw.a.code; info->pid = raw.a.pid;
                info->uid = raw.a.uid;  info->status = raw.a.status;
            } else {
                info->sig = raw.b.sig; info->sig_errno = raw.b.sig_errno;
                info->code = raw.b.code; info->pid = raw.b.pid;
                info->uid = raw.b.uid;  info->status = raw.b.status;
            }
            info->have_info = true;
        }
    }
    return res;
}

// The plain form, for callers with nothing to do with the detail. Note the
// timeout above is the only timespec in this file whose width follows the
// TASK's ABI rather than being fixed at 64-bit: sys_rt_sigtimedwait_common
// reads it through guest_abi_is_64bit(current->abi), where utimensat, ppoll
// and pselect all take the 64-bit shape whatever the task is.
static int nlibc_sigtake(sigset_t_ set, bool wait) {
    return nlibc_sigtake_info(set, wait, NULL);
}

int nlibc_sigwait(const sigset_t *set, int *sig) {
    if (set == NULL || sig == NULL)
        return EINVAL;   // sigwait reports through its return value, not errno
    int res = nlibc_sigtake(nlibc_sigset_to_guest(set), true);
    if (res < 0)
        return nlibc_host_errno(res);
    *sig = nlibc_signal_to_host(res);
    return 0;
}

// Called from native_checkpoint, which every syscall goes through: this is
// where a shim-held handler actually runs.
void nlibc_deliver_signals(void) {
    (void) nlibc_deliver_signals_count();
}

// How many handlers ran. The count is what nlibc_sigsuspend needs: "a signal
// arrived while you were waiting" is exactly the thing sigsuspend reports, and
// a caller that goes straight back to sleep without being told would never see
// the state the handler changed.
// A handler makes syscalls of its own, each of which checkpoints again.
// __thread because two native programs can be live at once: a process-wide
// flag meant one shell delivering suppressed the other's delivery entirely.
// At file scope so that nlibc_program_state_reset can clear it: a handler may
// exec, and one that execs in place never returns to clear it itself.
static __thread bool nlibc_delivering;

// Counted when a handler RETURNS, per thread and never reset: see
// native_syscall_wait for the one reader. A handler that execs or longjmps
// away is not counted, and has no wait to come back to.
static __thread unsigned long nlibc_handlers_run_count;

unsigned long nlibc_handlers_run(void) {
    return nlibc_handlers_run_count;
}

int nlibc_deliver_signals_count(void) {
    int ran = 0;
    if (nlibc_delivering)
        return 0;

    // Which of ours are pending. Cheap enough not to matter next to the
    // syscall it precedes, but skipped entirely when nothing is installed.
    sigset_t_ ours = 0;
    for (int host_sig = 1; host_sig < NSIG; host_sig++) {
        nlibc_sighandler h = nlibc_handlers[host_sig];
        if (h == NULL || h == SIG_DFL || h == SIG_IGN)
            continue;
        int guest_sig = nlibc_signal_to_guest(host_sig);
        if (guest_sig != 0)
            ours |= (sigset_t_) 1 << (guest_sig - 1);
    }
    // ...and not blocked by the PROGRAM. The kernel's mask cannot say this --
    // every signal with a handler here is blocked there, so that it waits for
    // a checkpoint -- so the program's own mask is native_prog_blocked, and a
    // signal in it stays pending until the program unblocks it, as on Linux.
    //
    // Taking it anyway ran zsh's SIGCHLD handler inside the very section zsh
    // had blocked SIGCHLD to protect. zwaitjob blocks it, then walks the job's
    // descriptor list closing each one; a child that exited during the walk
    // had its SIGCHLD delivered at that close's checkpoint, the handler found
    // the job done and deleted it -- list and nodes freed -- and the walk went
    // on through the freed nodes: a host bad access in pipecleanfilelist, and
    // the whole app aborted (build 557, iPhone17,5, three times in an hour).
    if (current != NULL)
        ours &= ~current->native_prog_blocked;
    if (ours == 0)
        return 0;

    // Almost always none of them is. This is asked before every system call of a
    // program with any handler, and taking one is a system call itself, so look
    // first: without the lock, as native_checkpoint does for the others. One that
    // comes right after is there at the next checkpoint, or ends the wait
    // (native_held). The whole of the process's set, told to take it or not,
    // which is what rt_sigtimedwait takes from.
    if (current != NULL && ((__atomic_load_n(&current->pending, __ATOMIC_ACQUIRE) |
                    __atomic_load_n(&current->sighand->pending, __ATOMIC_ACQUIRE)) & ours) == 0)
        return 0;

    // And one thread of the program at a time (task.h's native_delivering).
    // A thread that finds another already collecting leaves it to that one:
    // the handler runs once either way, and which of a program's threads
    // runs it was never promised.
    if (current != NULL && __atomic_exchange_n(&current->native_delivering, 1, __ATOMIC_ACQ_REL) != 0)
        return 0;
    struct task *delivering_for = current;

    nlibc_delivering = true;
    for (;;) {
        struct nlibc_taken_signal taken;
        int guest_sig = nlibc_sigtake_info(ours, false, &taken);
        if (guest_sig <= 0)
            break;
        int host_sig = nlibc_signal_to_host(guest_sig);
        nlibc_sighandler handler = host_sig > 0 && host_sig < NSIG ?
                nlibc_handlers[host_sig] : NULL;
        if (handler != NULL && handler != SIG_DFL && handler != SIG_IGN) {
            // The mask a handler is entered with is the mask it comes back
            // with, because on Linux a handler runs on a signal FRAME and
            // sigreturn reinstalls the mask saved in it -- so a sigprocmask
            // the handler makes does not outlive the handler. Here the
            // handler is a plain C call with no frame and no sigreturn, so
            // nothing undid it, and one very ordinary handler leaked a
            // permanently wrong mask:
            //
            //   zsh's zhandler (Src/signals.c) blocks everything on entry,
            //   remembers the old mask, and calls signal_setmask(oldmask) on
            //   the way out. When it runs during nlibc_sigsuspend the "old
            //   mask" it reads is sigsuspend's TEMPORARY mask -- for a shell
            //   waiting on a job that is {SIGINT}, added by zsh's
            //   signal_suspend so a ^C reaches the foreground command first.
            //   The setmask then wrote SIGINT into the task's real blocked
            //   set, sigsuspend restored only its own bookkeeping, and SIGINT
            //   stayed blocked for the rest of the shell's life. Masks are
            //   inherited across spawn AND exec, so every child from the
            //   second external command onwards ignored ^C: `sh -c 'kill -INT
            //   $$'` returned 0 instead of 130, and the process survived.
            //
            // Restoring here rather than in sigsuspend closes the class: any
            // wait that installs a temporary mask (pselect, ppoll,
            // epoll_pwait, sigtimedwait) had the same hole, and so did any
            // handler that changes the mask deliberately.
            sigset_t_ entry_mask = 0;
            bool have_mask = nlibc_rt_sigprocmask(SIG_BLOCK_, 0, &entry_mask) == 0;
            sigset_t_ entry_prog = current != NULL ? current->native_prog_blocked : 0;
            if (handler == NLIBC_SIGINFO_MARKER) {
                // The three-argument form. si_code travels as the guest wrote
                // it: the SI_* values agree between the two on every code a
                // handler tests (SI_USER 0, SI_QUEUE -1, and CLD_* 1..6).
                //
                // The context argument is NULL, and that is the one thing
                // this cannot supply: a ucontext_t describes the interrupted
                // machine state, and a native program's handler is a plain
                // call at a checkpoint rather than a frame the kernel built.
                // Nothing that runs here reads it -- signal_hook and tokio
                // ignore it -- and a fabricated one would be worse than none.
                siginfo_t info;
                memset(&info, 0, sizeof(info));
                info.si_signo = host_sig;
                if (taken.have_info) {
                    info.si_errno = taken.sig_errno;
                    info.si_code = taken.code;
                    info.si_pid = (pid_t) taken.pid;
                    info.si_uid = (uid_t) current_uid_shown(taken.uid);
                    info.si_status = taken.status;
                }
                nlibc_sigaction_handler h3 = nlibc_info_handlers[host_sig];
                if (h3 != NULL)
                    h3(host_sig, &info, NULL);
            } else {
                handler(host_sig);
            }
            if (have_mask)
                nlibc_rt_sigprocmask(SIG_SETMASK_, entry_mask, NULL);
            if (current != NULL) {
                current->native_prog_blocked = entry_prog;
                nlibc_update_held_signals();
            }
            ran++;
            nlibc_handlers_run_count++;
        }
    }
    nlibc_delivering = false;
    if (delivering_for != NULL && delivering_for == current)
        __atomic_store_n(&delivering_for->native_delivering, 0, __ATOMIC_RELEASE);
    return ran;
}

// -------------------------------------------------------------------- session
//
// setsid/setpgid change what the KERNEL records for the task, so there is
// nothing to translate -- these are the plainest possible case for routing
// through the dispatcher, and they were unreachable before it.

pid_t nlibc_setsid(void) {
    return (pid_t) nlibc_ret(native_syscall(NATIVE_SYS_setsid));
}
int nlibc_setpgid(pid_t pid, pid_t pgid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setpgid, pid, pgid));
}
pid_t nlibc_getpgid(pid_t pid) {
    return (pid_t) nlibc_ret(native_syscall(NATIVE_SYS_getpgid, pid));
}
pid_t nlibc_getsid(pid_t pid) {
    return (pid_t) nlibc_ret(native_syscall(NATIVE_SYS_getsid, pid));
}
// getpgrp() is getpgid(0) with the argument spelled out; POSIX gives it no
// parameter, so there is nothing else it could mean.
pid_t nlibc_getpgrp(void) {
    return (pid_t) nlibc_ret(native_syscall(NATIVE_SYS_getpgid, 0));
}

// The foreground process group of a terminal. Two ioctls in AOK (fs/tty.c),
// which is also how glibc and musl implement these -- they are not syscalls of
// their own on Linux. Left to the host libc they would have asked the Mac's
// terminal about a guest fd number, which is a different terminal or none.
pid_t nlibc_tcgetpgrp(int fd_no) {
    dword_t pgrp = 0;
    if (nlibc_tty_ioctl(fd_no, TIOCGPGRP_, &pgrp, sizeof(pgrp), true) < 0)
        return -1;
    return (pid_t) pgrp;
}
int nlibc_tcsetpgrp(int fd_no, pid_t pgrp) {
    dword_t value = (dword_t) pgrp;
    return nlibc_tty_ioctl(fd_no, TIOCSPGRP_, &value, sizeof(value), false);
}

// --------------------------------------------------------------- environment
//
// getenv() in host code answers about the HOST process -- the developer's
// shell on the macOS build, the app's on iOS. `env` printed the Mac's
// environment, and every PATH search a native program made walked the Mac's
// directories. The storage lives on the task (kernel/native.h); these are the
// libc shapes over it.

char **nlibc_environ(void) { return native_env_vector(); }
char ***nlibc_environp(void) { return native_env_slot(); }

// Darwin has no `environ` symbol to link against in a library: <crt_externs.h>
// hands out _NSGetEnviron(), and that is what a runtime built for Apple calls.
// It answers about the host process, so it is the same bug as getenv() wearing
// a different name, and gets the same slot. Likewise _NSGetArgv/_NSGetArgc,
// which is how Rust's std::env::args() reads its arguments -- unrouted, a
// native program saw the iSH app's command line instead of its own.
char ***nlibc_NSGetEnviron(void) { return native_env_slot(); }
char ***nlibc_NSGetArgv(void) { return native_argv_slot(); }
int *nlibc_NSGetArgc(void) { return native_argc_slot(); }

char *nlibc_getenv(const char *name) {
    // getenv's contract is that the pointer stays valid until the environment
    // is next changed, which is exactly the lifetime of the entry it points
    // into -- so this hands back the storage rather than a copy.
    return (char *) native_env_get(name);
}

int nlibc_setenv(const char *name, const char *value, int overwrite) {
    int err = native_env_set(name, value, overwrite != 0);
    return err < 0 ? nlibc_fail(err) : 0;
}

int nlibc_unsetenv(const char *name) {
    int err = native_env_unset(name);
    return err < 0 ? nlibc_fail(err) : 0;
}

int nlibc_putenv(char *entry) {
    // putenv's contract is that the caller's string BECOMES the environment
    // entry. Copying instead is the safe divergence: the alternative is
    // holding a pointer into a caller's buffer that may be a local.
    if (entry == NULL)
        return nlibc_fail(_EINVAL);
    const char *eq = strchr(entry, '=');
    if (eq == NULL)
        return nlibc_unsetenv(entry);
    char name[256];
    size_t len = (size_t) (eq - entry);
    if (len >= sizeof(name))
        return nlibc_fail(_EINVAL);
    memcpy(name, entry, len);
    name[len] = '\0';
    return nlibc_setenv(name, eq + 1, 1);
}
