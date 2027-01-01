// Part of kernel/native_libc.c, which #includes it here: execve, sigsuspend, pselect, locale, the service and protocol databases, logging, mapping, in-place exec.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ------------------------------------------------------------------ execve
//
// execv with the environment given explicitly rather than taken from the task.
// Same spawn-then-exit shape, and the same caveat: the pid changes.
int nlibc_execve(const char *path, char *const argv[], char *const envp[]) {
    if (path == NULL || argv == NULL)
        return nlibc_fail(_EFAULT);
    nlibc_flush_stdout_for_child();
    if (native_exec_in_place_wanted())
        return nlibc_fail(nlibc_exec_in_place(path, argv,
                envp != NULL ? envp : native_env_vector()));
    // native_spawn_opts, not native_spawn, and ONLY for the signal mask -- the
    // same reason nlibc_exec_common does it, and this function was the one
    // place that did not. Measured in the guest before the fix:
    //
    //   /bin/sh          -c 'exec grep SigBlk /proc/self/status' -> 00000000
    //   /AOK/native/zsh  -c 'exec grep SigBlk /proc/self/status' -> 08010001
    //
    // 0x08010001 is SIGHUP, SIGCHLD and SIGWINCH blocked in a program that
    // never asked -- the shim's own "block it and drain at a checkpoint"
    // holding, inherited by whatever the caller exec'd. zsh's zexecve goes
    // through execve rather than execv, so every external command a native zsh
    // ran started life with those three blocked.
    struct native_spawn_opts opts = { .pgid = NATIVE_SPAWN_PGID_INHERIT };
    nlibc_spawn_default_sigmask(&opts);
    dword_t pid = 0;
    int err = native_spawn_opts(path, argv,
            envp != NULL ? envp : native_env_vector(), &opts, &pid);
    if (err < 0)
        return nlibc_fail(err);
    nlibc_exec_standin(pid);
}

// --------------------------------------------------------------- sigsuspend
//
// Wait until a signal is delivered, with MASK installed for the duration.
//
// Expressed as pselect with no descriptors and no timeout, which is exactly
// what sigsuspend is -- and which means it inherits nlibc_pselect's handling of
// the shim's own held signals rather than needing a second copy of it.
//
// Unrouted, this reached the HOST's sigsuspend and parked the task's pthread on
// a mask no guest signal can break. zsh's signal_suspend (Src/signals.c) is
// what waitforpid spins in, so `x=$(cmd)` would have hung after the child
// exited rather than collecting its status.
int nlibc_sigsuspend(const sigset_t *mask) {
    struct timespec *forever = NULL;
    // MASK is the program's blocked set FOR THE DURATION, and nlibc_pselect
    // says so to the shim as well as to the kernel. Both halves of that were
    // found here first, as hangs:
    //
    // zsh waits for a child inside child_block(), which blocks SIGCHLD, and
    // then calls sigsuspend with an (almost) empty mask -- "unblock SIGCHLD
    // while I sleep". With native_prog_blocked still saying SIGCHLD was the
    // program's own choice, native_held did not include it, and the pselect6
    // the wait rides on was never interrupted by the child's exit. The shell
    // hung after its first external command, forever, with a zombie sitting
    // there.
    //
    // And a SIGCHLD already pending has to run BEFORE the wait, which then
    // does not start: handlers run at a syscall checkpoint, and one taken by
    // the checkpoint in front of the wait (reaping the child, marking the job
    // done) was followed by a wait on a condition that had just stopped being
    // true and would never be signalled again. nlibc_pselect reports that as
    // EINTR, which gives the caller its chance to re-test.
    sigset_t none;
    sigemptyset(&none);
    nlibc_pselect(0, NULL, NULL, NULL, forever, mask != NULL ? mask : &none);
    // What the restored mask lets through, and the wait's own did not.
    if (!nlibc_delivery_deferred())
        nlibc_deliver_signals_count();
    // sigsuspend has no success return: it comes back only when a handler has
    // run, and always as -1/EINTR.
    errno = EINTR;
    return -1;
}

// ------------------------------------------------------------------ pselect
//
// select with a timespec and a signal mask. nlibc_select already goes through
// pselect6 because that is the only one the guest has; this is the same call
// with the two arguments select cannot express.
static int nlibc_pselect_wait(int nfds, void *readfds, void *writefds,
        void *errorfds, const struct timespec *timeout, const sigset_t *sigmask);

// SIGMASK is the program's blocked set FOR THE DURATION, and the shim has to
// be told so, not just the kernel: a handled signal is delivered only when the
// program's own mask (native_prog_blocked) lets it through, and struct task's
// native_held -- what ends the wait -- is computed from the same mask. The
// pattern this is for is "block X; loop { pselect(..., mask without X) }":
// zsh's sigsuspend and OpenSSH's ppoll both have it, and X has to interrupt the
// wait and run its handler there, not wait for the program to unblock it.
//
// A signal the mask lets through that is ALREADY pending runs first, and the
// wait does not start: that is what the kernel would do with it, and handlers
// run only at checkpoints, so one taken by the checkpoint in front of the wait
// would otherwise be followed by a wait for a condition the handler had just
// ended.
int nlibc_pselect(int nfds, void *readfds, void *writefds, void *errorfds,
        const struct timespec *timeout, const sigset_t *sigmask) {
    if (sigmask == NULL || current == NULL)
        return nlibc_pselect_wait(nfds, readfds, writefds, errorfds, timeout, sigmask);
    sigset_t_ saved = current->native_prog_blocked;
    current->native_prog_blocked = nlibc_sigset_to_guest(sigmask);
    nlibc_update_held_signals();
    int res;
    if (!nlibc_delivery_deferred() && nlibc_deliver_signals_count() > 0)
        res = nlibc_fail(_EINTR);
    else
        res = nlibc_pselect_wait(nfds, readfds, writefds, errorfds, timeout, sigmask);
    int saved_errno = errno;
    current->native_prog_blocked = saved;
    nlibc_update_held_signals();
    errno = saved_errno;
    return res;
}

static int nlibc_pselect_wait(int nfds, void *readfds, void *writefds,
        void *errorfds, const struct timespec *timeout, const sigset_t *sigmask) {
    NATIVE_FRAME;
    if (nfds < 0)
        return nlibc_fail(_EINVAL);
    size_t size = ((size_t) nfds + 7) / 8;
    size = (size + 7) & ~(size_t) 7;

    guest_addr_t guest_sets[3] = {0, 0, 0};
    void *host_sets[3] = { readfds, writefds, errorfds };
    for (int i = 0; i < 3; i++) {
        if (host_sets[i] == NULL)
            continue;
        guest_sets[i] = native_scratch_put(host_sets[i], size);
        if (guest_sets[i] == 0)
            return nlibc_fail(_ENOMEM);
    }

    guest_addr_t guest_ts = 0;
    if (timeout != NULL) {
        struct nlibc_guest_timespec ts = {
            .sec = timeout->tv_sec, .nsec = timeout->tv_nsec,
        };
        guest_ts = native_scratch_put(&ts, sizeof(ts));
        if (guest_ts == 0)
            return nlibc_fail(_ENOMEM);
    }

    // pselect6's sixth argument is not the mask but a {mask pointer, size}
    // pair -- the syscall ran out of registers, and getting this wrong means
    // the kernel reads a pointer out of a length.
    struct { qword_t mask; qword_t size; } sigarg = { 0, sizeof(sigset_t_) };
    guest_addr_t guest_sig = 0;
    if (sigmask != NULL) {
        // The shim's own blocking goes in too, for the same reason
        // nlibc_sigprocmask forces it: a signal this shim handles must stay
        // blocked whatever the program asks, or the kernel takes the default
        // action for something the program believes it has a handler for. This
        // mask is installed for the duration of the wait, so leaving the bits
        // out meant ^C at a bash prompt killed the shell outright instead of
        // running readline's handler -- the shell simply vanished, with no
        // message, exactly where a fresh prompt belonged.
        sigset_t_ guest_mask = nlibc_sigset_to_guest(sigmask) | nlibc_shim_held_signals();
        guest_addr_t guest_maskp = native_scratch_put(&guest_mask, sizeof(guest_mask));
        if (guest_maskp == 0)
            return nlibc_fail(_ENOMEM);
        sigarg.mask = guest_maskp;
        guest_sig = native_scratch_put(&sigarg, sizeof(sigarg));
        if (guest_sig == 0)
            return nlibc_fail(_ENOMEM);
    }

    // With a mask, armed: a handler the mask let through, run by the
    // checkpoint in front of the call, ends the wait before it starts. Without
    // one the program has no way to have closed that window either, on Linux
    // or here, and the call is issued whatever ran before it.
    sqword_t res = sigmask != NULL
        ? native_syscall_wait(NATIVE_SYS_pselect6, nfds, guest_sets[0],
            guest_sets[1], guest_sets[2], guest_ts, guest_sig)
        : native_syscall(NATIVE_SYS_pselect6, nfds, guest_sets[0],
            guest_sets[1], guest_sets[2], guest_ts, guest_sig);
    if (res < 0)
        return nlibc_fail((int) res);
    for (int i = 0; i < 3; i++)
        if (guest_sets[i] != 0 && native_scratch_get(host_sets[i], guest_sets[i], size) < 0)
            return nlibc_fail(_EFAULT);
    return (int) res;
}

// ============================================================== posix_spawn
//
// The general answer to "a native program cannot fork". Everything written
// since about 2005 that wants to start a child can say so with posix_spawn,
// and a program that does needs NO patch to run inside AOK -- which is the
// point. SmallCLUE carries a spawn seam and Nextvi had one added upstream
// precisely because they call fork() directly; anything using posix_spawn is
// spared both.
//
// This can be a translation rather than an interpretation because
// native_spawn_opts takes the same ordered action list posix_spawn does.
//
// The file-actions and attributes objects are OURS. Darwin declares both as
// `void *` (spawn.h), so redirecting the whole family means the caller's
// posix_spawn_file_actions_t holds a pointer to the struct below and never to
// anything the host libc would recognise -- which is what makes this safe.
// Mixing them would not be: a host posix_spawn handed one of these would
// dereference it as its own.

// The whole scheme rests on Darwin declaring these as plain pointers, so that
// what the caller holds is ours to define. If that ever stopped being true, the
// silent failure would be a host posix_spawn dereferencing one of our structs
// as its own -- so it is asserted rather than trusted.
#if !defined(__linux__)
_Static_assert(sizeof(posix_spawn_file_actions_t) == sizeof(void *),
        "posix_spawn_file_actions_t is not a plain pointer on this platform");
_Static_assert(sizeof(posix_spawnattr_t) == sizeof(void *),
        "posix_spawnattr_t is not a plain pointer on this platform");
#else
// glibc declares both as STRUCTS, so the scheme above genuinely does not hold
// here and the assert is right to say so. Native-program spawn is therefore
// not supported on Linux; that build exists to compile-check the emulator, and
// nothing in it launches a native program. Stated rather than asserted away, so
// the next person does not read the silence as "it works".
#endif
// native_libc.h spells this flag for callers that cannot include <spawn.h>.
_Static_assert(NLIBC_SPAWN_SETPGROUP == POSIX_SPAWN_SETPGROUP,
        "NLIBC_SPAWN_SETPGROUP has drifted from the platform's value");
_Static_assert(NLIBC_SPAWN_SETSIGDEF == POSIX_SPAWN_SETSIGDEF,
        "NLIBC_SPAWN_SETSIGDEF has drifted from the platform's value");
_Static_assert(NLIBC_SPAWN_SETSIGMASK == POSIX_SPAWN_SETSIGMASK,
        "NLIBC_SPAWN_SETSIGMASK has drifted from the platform's value");

struct nlibc_spawn_actions {
    struct native_spawn_action *actions;
    size_t count, cap;
    char **paths;          // OPEN copies the path; freed with the object
    size_t path_count, path_cap;
};

struct nlibc_spawn_attr {
    short flags;
    pid_t pgroup;
    sigset_t_ sigmask;     // guest bits; meaningful with POSIX_SPAWN_SETSIGMASK
    sigset_t_ sigdefault;  // guest bits; meaningful with POSIX_SPAWN_SETSIGDEF
    unsigned limits_set;
    struct rlimit_ limits[RLIMIT_NLIMITS_];
};

// The signals this shim is holding a handler for, as guest mask bits.
//
// Every one of them is BLOCKED in the kernel whether the program asked for that
// or not -- a native program cannot give the kernel a handler, so the shim
// blocks the signal and drains it at syscall checkpoints instead. The blocking
// is the shim's, not the program's, and a spawned child must not inherit it:
// exec preserves the mask, so `sleep 30` under a native bash ran with SIGINT
// blocked and ^C did nothing whatsoever. A forked child clears this by calling
// sigprocmask itself, which is the moment a spawn does not have.
static sigset_t_ nlibc_shim_held_signals(void) {
    sigset_t_ held = 0;
    for (int sig = 1; sig < NSIG; sig++) {
        nlibc_sighandler h = nlibc_handlers[sig];
        if (h == NULL || h == SIG_DFL || h == SIG_IGN)
            continue;
        int guest_sig = nlibc_signal_to_guest(sig);
        if (guest_sig != 0)
            held |= (sigset_t_) 1 << (guest_sig - 1);
    }
    return held;
}

// Which of the held signals restart the syscall they interrupt. The kernel
// asks this (through struct task's native_restart) and cannot answer it for
// itself, because the disposition it holds for these is the shim's SIG_DFL
// stand-in rather than the program's real sigaction.
static sigset_t_ nlibc_shim_restart_signals(void) {
    sigset_t_ restart = 0;
    for (int sig = 1; sig < NSIG; sig++) {
        nlibc_sighandler h = nlibc_handlers[sig];
        if (h == NULL || h == SIG_DFL || h == SIG_IGN)
            continue;
        if (!(nlibc_handler_flags[sig] & SA_RESTART))
            continue;
        int guest_sig = nlibc_signal_to_guest(sig);
        if (guest_sig != 0)
            restart |= (sigset_t_) 1 << (guest_sig - 1);
    }
    return restart;
}

// The mask a child must start with, and it is not an attribute a caller has to
// ask for -- it is a correction. What the kernel holds for this task includes
// whatever the shim blocked in order to hold a handler
// (nlibc_shim_held_signals), and a child inheriting that gets a set of signals
// it can never receive and never asked to block. Taking those bits back out
// leaves what the program believes its own mask to be, which is what fork would
// have given it.
//
// Applies to exec as much as to spawn: exec here is spawn-then-exit, so the
// same leak reaches the same place. That is how a native bash handing over to
// the guest's /bin/bash produced a shell with SIGINT and SIGCHLD blocked.
static void nlibc_spawn_default_sigmask(struct native_spawn_opts *opts) {
    sigset_t_ mask = 0;
    if (nlibc_rt_sigprocmask(SIG_BLOCK_, 0, &mask) != 0)
        return;
    opts->set_sigmask = true;
    opts->sigmask = mask & ~nlibc_shim_held_signals();
}

// Tell the kernel which of this task's blocked signals are blocked by the shim
// rather than by the program, so a wait can still be interrupted by one. See
// the field comment on struct task's native_held.
//
// Called from both places that can change the answer: installing a handler
// (which adds to the held set) and the program's own sigprocmask (which
// decides which of those the program ALSO wants blocked, and so must not be
// woken for).
static void nlibc_update_held_signals(void) {
    if (current == NULL)
        return;
    __atomic_store_n(&current->native_held,
            nlibc_shim_held_signals() & ~current->native_prog_blocked,
            __ATOMIC_RELEASE);
    __atomic_store_n(&current->native_restart, nlibc_shim_restart_signals(),
            __ATOMIC_RELEASE);
}

int nlibc_posix_spawn_file_actions_init(void **fa) {
    if (fa == NULL)
        return EINVAL;
    struct nlibc_spawn_actions *a = calloc(1, sizeof(*a));
    if (a == NULL)
        return ENOMEM;
    *fa = a;
    return 0;
}

int nlibc_posix_spawn_file_actions_destroy(void **fa) {
    if (fa == NULL || *fa == NULL)
        return EINVAL;
    struct nlibc_spawn_actions *a = *fa;
    for (size_t i = 0; i < a->path_count; i++)
        free(a->paths[i]);
    free(a->paths);
    free(a->actions);
    free(a);
    *fa = NULL;
    return 0;
}

static int nlibc_spawn_actions_push(void **fa,
        struct native_spawn_action action) {
    if (fa == NULL || *fa == NULL)
        return EINVAL;
    struct nlibc_spawn_actions *a = *fa;
    if (a->count == a->cap) {
        size_t cap = a->cap == 0 ? 8 : a->cap * 2;
        struct native_spawn_action *grown = realloc(a->actions, cap * sizeof(*grown));
        if (grown == NULL)
            return ENOMEM;
        a->actions = grown;
        a->cap = cap;
    }
    a->actions[a->count++] = action;
    return 0;
}

int nlibc_posix_spawn_file_actions_adddup2(void **fa,
        int from, int to) {
    if (from < 0 || to < 0)
        return EBADF;
    return nlibc_spawn_actions_push(fa, (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_DUP2, .fd = to, .from = from });
}

int nlibc_posix_spawn_file_actions_addclose(void **fa, int fd) {
    if (fd < 0)
        return EBADF;
    return nlibc_spawn_actions_push(fa, (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_CLOSE, .fd = fd });
}

// glibc's extension, which Darwin has not got: the child's process group becomes
// the one in front on the terminal at tcfd.
int nlibc_posix_spawn_file_actions_addtcsetpgrp_np(void **fa, int tcfd) {
    if (tcfd < 0)
        return EBADF;
    return nlibc_spawn_actions_push(fa, (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_TTY, .fd = tcfd });
}

int nlibc_posix_spawn_file_actions_addopen(void **fa,
        int fd, const char *path, int flags, mode_t mode) {
    if (fd < 0)
        return EBADF;
    if (fa == NULL || *fa == NULL || path == NULL)
        return EINVAL;
    // The caller may free the path the moment this returns, and the action is
    // not applied until the spawn, so it has to be copied.
    struct nlibc_spawn_actions *a = *fa;
    if (a->path_count == a->path_cap) {
        size_t cap = a->path_cap == 0 ? 4 : a->path_cap * 2;
        char **grown = realloc(a->paths, cap * sizeof(*grown));
        if (grown == NULL)
            return ENOMEM;
        a->paths = grown;
        a->path_cap = cap;
    }
    char *copy = strdup(path);
    if (copy == NULL)
        return ENOMEM;
    a->paths[a->path_count++] = copy;
    // The fs layer's own O_* values: the action goes to generic_openat itself.
    return nlibc_spawn_actions_push(fa, (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_OPEN, .fd = fd, .path = copy,
        .flags = (int) nlibc_open_flags_internal(flags), .mode = (int) mode });
}

int nlibc_posix_spawnattr_init(void **attr) {
    if (attr == NULL)
        return EINVAL;
    struct nlibc_spawn_attr *a = calloc(1, sizeof(*a));
    if (a == NULL)
        return ENOMEM;
    *attr = a;
    return 0;
}

int nlibc_posix_spawnattr_destroy(void **attr) {
    if (attr == NULL || *attr == NULL)
        return EINVAL;
    free(*attr);
    *attr = NULL;
    return 0;
}

int nlibc_posix_spawnattr_setflags(void **attr, short flags) {
    if (attr == NULL || *attr == NULL)
        return EINVAL;
    ((struct nlibc_spawn_attr *) *attr)->flags = flags;
    return 0;
}

int nlibc_posix_spawnattr_getflags(void **attr, short *out) {
    if (attr == NULL || *attr == NULL || out == NULL)
        return EINVAL;
    *out = ((struct nlibc_spawn_attr *) *attr)->flags;
    return 0;
}

int nlibc_posix_spawnattr_setpgroup(void **attr, pid_t pgroup) {
    if (attr == NULL || *attr == NULL)
        return EINVAL;
    ((struct nlibc_spawn_attr *) *attr)->pgroup = pgroup;
    return 0;
}

int nlibc_posix_spawnattr_getpgroup(void **attr, pid_t *out) {
    if (attr == NULL || *attr == NULL || out == NULL)
        return EINVAL;
    *out = ((struct nlibc_spawn_attr *) *attr)->pgroup;
    return 0;
}

// The signal attributes are accepted and ignored, deliberately and narrowly:
// a native program's signal dispositions live in the shim rather than in the
// kernel (see the block comment above nlibc_sigaction), so there is nothing in
// the CHILD for them to reset -- the child is a fresh task with default
// dispositions already, which is what POSIX_SPAWN_SETSIGDEF asks for. Refusing
// would break callers that set them as a matter of routine and would gain
// nothing.
int nlibc_posix_spawnattr_setsigdefault(void **attr, const sigset_t *set) {
    if (attr == NULL || *attr == NULL)
        return EINVAL;
    struct nlibc_spawn_attr *a = *attr;
    a->sigdefault = set != NULL ? nlibc_sigset_to_guest(set) : 0;
    return 0;
}
int nlibc_posix_spawnattr_setsigmask(void **attr, const sigset_t *set) {
    if (attr == NULL || *attr == NULL)
        return EINVAL;
    struct nlibc_spawn_attr *a = *attr;
    a->sigmask = set != NULL ? nlibc_sigset_to_guest(set) : 0;
    return 0;
}

int nlibc_posix_spawnattr_setrlimit_np(void **attr, int resource, const struct rlimit *limit) {
    if (attr == NULL || *attr == NULL || limit == NULL ||
            resource < 0 || resource >= RLIMIT_NLIMITS_)
        return EINVAL;
    struct nlibc_spawn_attr *a = *attr;
    a->limits_set |= 1u << resource;
    a->limits[resource] = (struct rlimit_) {
        .cur = nlibc_rlim_to_guest(limit->rlim_cur),
        .max = nlibc_rlim_to_guest(limit->rlim_max),
    };
    return 0;
}

static int nlibc_posix_spawn_common(pid_t *pid_out, const char *file,
        void **fa, void **attr,
        char *const argv[], char *const envp[], bool search_path) {
    if (file == NULL || argv == NULL)
        return EINVAL;
    nlibc_flush_stdout_for_child();

    struct native_spawn_opts opts = { .pgid = NATIVE_SPAWN_PGID_INHERIT };
    nlibc_spawn_default_sigmask(&opts);

    if (attr != NULL && *attr != NULL) {
        const struct nlibc_spawn_attr *a = *attr;
        // SETPGROUP and SETSIGMASK change what the child IS; the rest are
        // either already true of a fresh task or have no meaning here.
        if (a->flags & POSIX_SPAWN_SETPGROUP)
            opts.pgid = a->pgroup;
        if (a->flags & POSIX_SPAWN_SETSIGMASK) {
            opts.set_sigmask = true;
            opts.sigmask = a->sigmask;
        }
        if (a->flags & POSIX_SPAWN_SETSIGDEF) {
            opts.set_sigdefault = true;
            opts.sigdefault = a->sigdefault;
        }
        opts.limits_set = a->limits_set;
        opts.limits = a->limits;
    }
    if (fa != NULL && *fa != NULL) {
        const struct nlibc_spawn_actions *a = *fa;
        opts.actions = a->actions;
        opts.action_count = a->count;
    }

    char resolved[MAX_PATH];
    const char *path = file;
    if (search_path && strchr(path, '/') == NULL) {
        // The GUEST's PATH, as with execvp.
        if (native_path_search(path, resolved, sizeof(resolved)) < 0)
            return ENOENT;
        path = resolved;
    }

    dword_t pid = 0;
    char *const *env = envp != NULL ? envp : native_env_vector();
    int err = native_spawn_opts(path, argv, env, &opts, &pid);
    // scp and sftp run /usr/bin/ssh by that path. Where the distribution's own client is not
    // installed there is still the native one, which goes by the name in argv[0].
    if (err == _ENOENT && strcmp(path, "/usr/bin/ssh") == 0)
        err = native_spawn_opts("/AOK/native/smallclue", argv, env, &opts, &pid);
    if (err < 0)
        return nlibc_host_errno(err);   // posix_spawn RETURNS the error; it
                                        // does not set errno
    if (pid_out != NULL)
        *pid_out = (pid_t) pid;
    return 0;
}

int nlibc_posix_spawn(pid_t *pid, const char *path,
        void **fa, void **attr,
        char *const argv[], char *const envp[]) {
    return nlibc_posix_spawn_common(pid, path, fa, attr, argv, envp, false);
}

int nlibc_posix_spawnp(pid_t *pid, const char *file,
        void **fa, void **attr,
        char *const argv[], char *const envp[]) {
    return nlibc_posix_spawn_common(pid, file, fa, attr, argv, envp, true);
}

// ------------------------------------------------------------------ locale
//
// The guest's locale NAMES are Linux's; the host's locale database is Darwin's,
// and the two do not hold the same set. C.UTF-8 is the one that bites: it is
// the default on most modern Linux userlands, macOS happens to have it, and iOS
// does not -- so a shell that starts fine on the CLI greets you on a device
// with
//
//     setlocale: LC_ALL: cannot change locale (C.UTF-8): Bad file descriptor
//
// (the errno being unrelated leftovers, which is its own story).
//
// What a program wants from a locale is overwhelmingly the character encoding,
// and the encoding it is asking for is right there in the name. So a request
// the host cannot honour falls back to a host locale with the SAME encoding
// rather than failing: C.UTF-8 becomes en_US.UTF-8, which is UTF-8 either way.
// Collation differs between them in ways almost nothing observes; a warning on
// every shell start is observed by everyone.
//
// setlocale(cat, NULL) is a QUERY and must never fall back -- it would answer a
// question by changing the thing it was asked about.
// The environment variable a single category answers to, or NULL for LC_ALL
// and anything this platform has that POSIX does not name.
static const char *nlibc_locale_env_for(int category) {
    switch (category) {
    case LC_CTYPE:    return "LC_CTYPE";
    case LC_NUMERIC:  return "LC_NUMERIC";
    case LC_TIME:     return "LC_TIME";
    case LC_COLLATE:  return "LC_COLLATE";
    case LC_MONETARY: return "LC_MONETARY";
#ifdef LC_MESSAGES
    case LC_MESSAGES: return "LC_MESSAGES";
#endif
    default:          return NULL;
    }
}

char *nlibc_setlocale(int category, const char *name) {
    // setlocale(cat, "") means "take it from the environment" -- and the host's
    // environment is the wrong one. A native program is a function call inside
    // the app, so the C library resolves "" against the HOST process's LANG,
    // which on a device is whatever iOS is set to and has nothing to do with the
    // guest. The guest's own shells read the guest's environment and answer
    // differently, which is the whole test this shim exists to apply.
    //
    // Measured with the host at en_US.UTF-8 and the guest's LANG unset, which is
    // exactly the device shape: a two-byte UTF-8 character measured
    //     ${#e}  ->  1  in native bash and native zsh
    //     ${#e}  ->  2  in the guest's own bash and zsh
    // so every native program silently disagreed with the guest about what a
    // character is -- string length, case, collation and pattern matching all
    // follow from it.
    //
    // Resolved here, from the GUEST environment, in POSIX's order: LC_ALL wins,
    // then the category's own variable, then LANG, then "C". Simplification
    // worth knowing: for LC_ALL this picks ONE name rather than resolving each
    // category separately, which differs from POSIX only when the guest sets
    // some but not all of the per-category variables without LC_ALL. Both shells
    // set the individual categories themselves afterwards, so that case does not
    // arise in practice -- but it is a simplification, not an equivalence.
    char resolved[128];
    if (name != NULL && name[0] == '\0') {
        const char *env = nlibc_getenv("LC_ALL");
        if (env == NULL || *env == '\0') {
            const char *catname = nlibc_locale_env_for(category);
            if (catname != NULL)
                env = nlibc_getenv(catname);
            if (env == NULL || *env == '\0')
                env = nlibc_getenv("LANG");
        }
        if (env == NULL || *env == '\0')
            env = "C";
        snprintf(resolved, sizeof(resolved), "%s", env);
        name = resolved;
    }

    char *res = setlocale(category, name);
    if (res != NULL || name == NULL)
        return res;

    // Same encoding first. Anything ending .UTF-8 or .utf8 is UTF-8 whatever
    // the territory in front of it.
    size_t len = strlen(name);
    bool utf8 = (len >= 6 && strcasecmp(name + len - 6, ".UTF-8") == 0) ||
                (len >= 5 && strcasecmp(name + len - 5, ".utf8") == 0);
    if (utf8) {
        // Darwin spells the charset-only UTF-8 locale "UTF-8", and on iOS that
        // is the ONLY one there is. Measured on an iPad running this build:
        //
        //     LANG=C.UTF-8      native len=2   guest len=1
        //     LANG=en_US.UTF-8  native len=2
        //     LANG=UTF-8        native len=1
        //
        // so trying en_US.UTF-8 alone -- which works on macOS and made this
        // look fixed there -- fell through to "C" on the device, and every
        // native program went single-byte while the guest was UTF-8. C.UTF-8
        // is what modern guests actually set, and "UTF-8" is also its closest
        // match: the C locale's collation and messages with a UTF-8 charset,
        // where en_US.UTF-8 would additionally change collation.
        res = setlocale(category, "UTF-8");
        if (res != NULL)
            return res;
        res = setlocale(category, "en_US.UTF-8");
        if (res != NULL)
            return res;

        // Both of those can fail for ONE category and still be available for
        // another, because Darwin's "UTF-8" is a CHARSET, not a locale: it names
        // an encoding with no territory, so LC_CTYPE takes it and a whole-locale
        // request refuses it. Probed on the host:
        //
        //     setlocale(LC_ALL,   "UTF-8") = NULL         MB_CUR_MAX=1
        //     setlocale(LC_CTYPE, "UTF-8") = UTF-8        MB_CUR_MAX=4
        //
        // which is the whole of why this was still broken on a device after the
        // fallback above was added. A shell asks for LC_ALL. On macOS that never
        // gets here -- macOS HAS C.UTF-8, so the first call succeeds and the bug
        // is invisible on the CLI build. On iOS C.UTF-8 does not exist, "UTF-8"
        // is rejected as an LC_ALL, en_US.UTF-8 does not exist either, and the
        // request fell all the way to "C". Measured on an iPad, build 548, with
        // the guest at LC_ALL=C.UTF-8, counting the characters in a 2-byte "e"
        // with an acute accent:
        //
        //     /usr/bin/bash     (guest)   1     <- the oracle
        //     /AOK/native/bash            2
        //     /AOK/native/zsh             2
        //
        // So put the charset where the charset lives: take "C" as the base for
        // everything and give LC_CTYPE the UTF-8 it will accept. Encoding is what
        // the caller was asking for -- every other category differs between
        // C.UTF-8 and C only in collation and messages, which is the same trade
        // the fallback above already makes.
        if (category == LC_ALL) {
            char *base = setlocale(LC_ALL, "C");
            if (setlocale(LC_CTYPE, "UTF-8") != NULL ||
                    setlocale(LC_CTYPE, "en_US.UTF-8") != NULL)
                // The composite name, which is now genuinely mixed. Callers that
                // print it get the truth rather than a name nothing is set to.
                return setlocale(LC_ALL, NULL);
            return base;
        }
    }
    // Then the one locale every C library is required to have.
    return setlocale(category, "C");
}

// -------------------------------------------------------- the service database
//
// readline's completion offers service names, which it takes from /etc/services
// -- and left to the host that is the MAC's list, not the guest's. Same shape as
// the passwd and group walkers above: an index-keyed scan, so the enumeration
// sees the file as it is now and there is one parser rather than two.
//
// /etc/services is whitespace-separated rather than colon-separated
// ("ssh 22/tcp SSH"), so it cannot reuse nlibc_scan_db, which splits on colons
// for passwd and group.
static __thread char nlibc_se_line[512];
static __thread struct servent nlibc_se;
static __thread char *nlibc_se_aliases[1];
static __thread char nlibc_se_proto[16];
static __thread size_t nlibc_se_pos;

void nlibc_setservent(int stayopen) { (void) stayopen; nlibc_se_pos = 0; }
void nlibc_endservent(void) { nlibc_se_pos = 0; }

struct servent *nlibc_getservent(void) {
    struct fd *fd = NULL;
    if (native_open("/etc/services", O_RDONLY_, &fd) < 0)
        return NULL;

    char buf[4096];
    size_t held = 0, seen = 0;
    struct servent *found = NULL;
    for (;;) {
        ssize_t n = native_read(fd, buf + held, sizeof(buf) - held - 1);
        if (n < 0)
            break;
        size_t avail = held + (size_t) n;
        buf[avail] = '\0';
        char *line = buf, *nl;
        while ((nl = strchr(line, '\n')) != NULL) {
            *nl = '\0';
            char *hash = strchr(line, '#');
            if (hash != NULL)
                *hash = '\0';
            // name, then port/proto. Anything after is an alias, which is not
            // reported: readline completes on the NAME.
            char name[128], portproto[64];
            if (sscanf(line, "%127s %63s", name, portproto) == 2) {
                char *slash = strchr(portproto, '/');
                if (slash != NULL && seen++ == nlibc_se_pos) {
                    *slash = '\0';
                    snprintf(nlibc_se_line, sizeof(nlibc_se_line), "%s", name);
                    snprintf(nlibc_se_proto, sizeof(nlibc_se_proto), "%s", slash + 1);
                    nlibc_se_aliases[0] = NULL;
                    nlibc_se.s_name = nlibc_se_line;
                    nlibc_se.s_aliases = nlibc_se_aliases;
                    // s_port is network order, as getservent's contract says.
                    nlibc_se.s_port = htons((uint16_t) atoi(portproto));
                    nlibc_se.s_proto = nlibc_se_proto;
                    found = &nlibc_se;
                    goto done;
                }
            }
            line = nl + 1;
        }
        if (n == 0)
            break;
        held = strlen(line);
        memmove(buf, line, held);
    }
done:
    native_close(fd);
    if (found != NULL)
        nlibc_se_pos++;
    return found;
}

// The LOOKUPS over that same guest database, which is where the misses were.
// setservent/getservent/endservent were routed for readline's completion and
// getservbyname was not -- the entry point ssh actually uses. readconf.c's
// default_ssh_port() is getservbyname("ssh", "tcp"), and ssh.c calls it at six
// places whenever no Port is configured, which is the common case; misc.c's
// a2port() is the other caller, behind `-p ssh`.
//
// Usually harmless, because the Mac's /etc/services and the guest's both say
// ssh 22 -- and "usually harmless" is precisely the class of bug this file
// exists to remove. A guest that moves the port, or one with no /etc/services
// at all, silently got the Mac's answer instead of its own.
//
// Built on the walker above rather than a second parser, so there is one
// /etc/services reader. The enumeration position is saved and restored: a
// lookup in the middle of somebody's getservent walk must not move it, which is
// what setservent(1) buys on a real libc.
static struct servent *nlibc_serv_lookup(const char *name, int port,
        const char *proto) {
    size_t saved = nlibc_se_pos;
    struct servent *found = NULL;
    nlibc_se_pos = 0;
    for (;;) {
        struct servent *se = nlibc_getservent();
        if (se == NULL)
            break;
        if (proto != NULL && se->s_proto != NULL && strcmp(se->s_proto, proto) != 0)
            continue;
        if (name != NULL ? strcmp(se->s_name, name) == 0 : se->s_port == port) {
            found = se;
            break;
        }
    }
    nlibc_se_pos = saved;
    return found;
}

// Aliases are not matched, because nlibc_getservent does not parse them -- it
// reports the canonical name, which is what readline's completion wanted. A
// lookup by alias therefore misses where a real libc would hit; that is a
// smaller wrong than answering from the Mac's file, and it is written down here
// rather than left to be discovered.
struct servent *nlibc_getservbyname(const char *name, const char *proto) {
    if (name == NULL)
        return NULL;
    return nlibc_serv_lookup(name, 0, proto);
}

// port is in network order, as getservbyport's contract says.
struct servent *nlibc_getservbyport(int port, const char *proto) {
    return nlibc_serv_lookup(NULL, port, proto);
}

// ------------------------------------------------------ the protocol database
//
// /etc/protocols, the neighbour of the file above, and the pair produced the
// clearest single line of split brain in this whole file. On a rootfs with
// NEITHER file, zftp's getprotobyname("tcp") SUCCEEDED -- out of the Mac's
// /etc/protocols -- and the very next statement, the already-routed
// getservbyname("ftp", "tcp"), failed because the guest has no /etc/services.
// Protocols from the device and services from the guest, in adjacent calls.
//
// Same walker shape as getservent above, over "tcp 6 TCP" instead of
// "ssh 22/tcp SSH".
static __thread char nlibc_pe_line[512];
static __thread struct protoent nlibc_pe;
static __thread char *nlibc_pe_aliases[1];
static __thread size_t nlibc_pe_pos;

void nlibc_setprotoent(int stayopen) { (void) stayopen; nlibc_pe_pos = 0; }
void nlibc_endprotoent(void) { nlibc_pe_pos = 0; }

struct protoent *nlibc_getprotoent(void) {
    struct fd *fd = NULL;
    if (native_open("/etc/protocols", O_RDONLY_, &fd) < 0)
        return NULL;

    char buf[4096];
    size_t held = 0, seen = 0;
    struct protoent *found = NULL;
    for (;;) {
        ssize_t n = native_read(fd, buf + held, sizeof(buf) - held - 1);
        if (n < 0)
            break;
        size_t avail = held + (size_t) n;
        buf[avail] = '\0';
        char *line = buf, *nl;
        while ((nl = strchr(line, '\n')) != NULL) {
            *nl = '\0';
            char *hash = strchr(line, '#');
            if (hash != NULL)
                *hash = '\0';
            // name, then number. Aliases follow and are not reported, on the
            // same terms as the service walker: the canonical name is what a
            // lookup asks by.
            char name[128], number[32];
            if (sscanf(line, "%127s %31s", name, number) == 2 &&
                    number[strspn(number, "0123456789")] == '\0' &&
                    seen++ == nlibc_pe_pos) {
                snprintf(nlibc_pe_line, sizeof(nlibc_pe_line), "%s", name);
                nlibc_pe_aliases[0] = NULL;
                nlibc_pe.p_name = nlibc_pe_line;
                nlibc_pe.p_aliases = nlibc_pe_aliases;
                nlibc_pe.p_proto = atoi(number);
                found = &nlibc_pe;
                goto done;
            }
            line = nl + 1;
        }
        if (n == 0)
            break;
        held = strlen(line);
        memmove(buf, line, held);
    }
done:
    native_close(fd);
    if (found != NULL)
        nlibc_pe_pos++;
    return found;
}

// The well-known assignments, used only when the guest has NO /etc/protocols.
//
// This is the one answer in this file that comes from neither the guest nor the
// host, and it needs the governing test applied out loud rather than waved
// past: a protocol number is an IANA assignment, so "tcp is 6" cannot differ
// between a guest and a device, and there is no system where it does. musl's
// getprotoent answers from exactly such a table and reads no file at all, so a
// guest running musl already behaves this way. The FILE still wins where it
// exists, because that is where a guest renames or adds one -- the table is the
// floor, not an override.
static const struct { const char *name; int proto; } nlibc_proto_wellknown[] = {
    {"ip", 0}, {"icmp", 1}, {"igmp", 2}, {"ggp", 3}, {"ipencap", 4},
    {"tcp", 6}, {"egp", 8}, {"pup", 12}, {"udp", 17}, {"hmp", 20},
    {"xns-idp", 22}, {"rdp", 27}, {"iso-tp4", 29}, {"dccp", 33}, {"xtp", 36},
    {"ddp", 37}, {"idpr-cmtp", 38}, {"ipv6", 41}, {"ipv6-route", 43},
    {"ipv6-frag", 44}, {"idrp", 45}, {"rsvp", 46}, {"gre", 47}, {"esp", 50},
    {"ah", 51}, {"skip", 57}, {"ipv6-icmp", 58}, {"ipv6-nonxt", 59},
    {"ipv6-opts", 60}, {"rspf", 73}, {"vmtp", 81}, {"eigrp", 88}, {"ospf", 89},
    {"ipip", 94}, {"encap", 98}, {"pim", 103}, {"ipcomp", 108}, {"vrrp", 112},
    {"l2tp", 115}, {"isis", 124}, {"sctp", 132}, {"fc", 133}, {"udplite", 136},
    {"mpls-in-ip", 137}, {"manet", 138}, {"hip", 139}, {"shim6", 140},
    {"wesp", 141}, {"rohc", 142},
};

static struct protoent *nlibc_proto_lookup(const char *name, int proto) {
    size_t saved = nlibc_pe_pos;
    struct protoent *found = NULL;
    nlibc_pe_pos = 0;
    for (;;) {
        struct protoent *pe = nlibc_getprotoent();
        if (pe == NULL)
            break;
        if (name != NULL ? strcmp(pe->p_name, name) == 0 : pe->p_proto == proto) {
            found = pe;
            break;
        }
    }
    nlibc_pe_pos = saved;
    if (found != NULL)
        return found;
    // "No match" and "no file" are different answers and must not be conflated:
    // a guest that HAS the file and leaves a protocol out has said something,
    // and the table below must not overrule it. The walk above cannot tell them
    // apart (it returns NULL for an empty file as readily as a missing one), so
    // the presence of the file is asked separately.
    struct fd *probe = NULL;
    if (native_open("/etc/protocols", O_RDONLY_, &probe) >= 0) {
        native_close(probe);
        return NULL;
    }
    for (size_t i = 0; i < sizeof(nlibc_proto_wellknown) / sizeof(nlibc_proto_wellknown[0]); i++) {
        if (name != NULL ? strcmp(nlibc_proto_wellknown[i].name, name) == 0
                         : nlibc_proto_wellknown[i].proto == proto) {
            snprintf(nlibc_pe_line, sizeof(nlibc_pe_line), "%s",
                    nlibc_proto_wellknown[i].name);
            nlibc_pe_aliases[0] = NULL;
            nlibc_pe.p_name = nlibc_pe_line;
            nlibc_pe.p_aliases = nlibc_pe_aliases;
            nlibc_pe.p_proto = nlibc_proto_wellknown[i].proto;
            return &nlibc_pe;
        }
    }
    return NULL;
}

struct protoent *nlibc_getprotobyname(const char *name) {
    if (name == NULL)
        return NULL;
    return nlibc_proto_lookup(name, 0);
}

struct protoent *nlibc_getprotobynumber(int proto) {
    return nlibc_proto_lookup(NULL, proto);
}

// ------------------------------------------------------------------- logging
//
// openlog/syslog/closelog reach the DEVICE's log: os_log or ASL on iOS, the
// Mac's syslog on the CLI. The guest has its own /dev/log and AOK already
// serves it (fs/sock/calls.c contemplates "a syslogd reading /dev/log"), so this is
// not a missing capability -- it is a message delivered to the wrong machine.
//
// It is also live on EVERY run rather than on some unusual path: log.c's
// log_init() calls openlog() and then closelog() unconditionally, and every
// entry point calls log_init -- ssh, scp, sftp and ssh-keygen alike. syslog()
// itself fires whenever logging is not on stderr (`ssh -y`, or a SyslogFacility
// and LogLevel that route it away).
//
// The second half of the problem is worse than the destination. openlog() sets
// a PROCESS-WIDE identity on the host, and a native program is a task inside
// one process: one guest task running ssh would have renamed the syslog
// identity for the whole AOK-Workstation app, including whatever logged next. Here the
// state is per-thread, which is per native program.
//
// The wire format is RFC 3164, which is what a Linux syslogd expects on
// /dev/log: "<PRI>Mmm dd hh:mm:ss ident[pid]: message". The facility and level
// NUMBERS need no translation -- both sides inherited BSD's, so LOG_USER is 8,
// LOG_AUTH 32, LOG_AUTHPRIV 80 and LOG_DEBUG 7 on Darwin and Linux alike --
// which is worth stating because almost nothing else in this file gets to pass
// a constant through.
static __thread char nlibc_log_ident[64];
static __thread int nlibc_log_facility = LOG_USER;
static __thread int nlibc_log_option;
static __thread int nlibc_log_fd = -1;

void nlibc_openlog(const char *ident, int option, int facility) {
    // Not `ident != NULL ? ident : ""` straight into snprintf: nlibc_vsyslog
    // below re-opens a dropped connection by calling this with the stored
    // ident, and a snprintf whose source and destination are the same buffer
    // is undefined.
    if (ident != nlibc_log_ident)
        snprintf(nlibc_log_ident, sizeof(nlibc_log_ident), "%s",
                 ident != NULL ? ident : "");
    nlibc_log_option = option;
    if (facility != 0)
        nlibc_log_facility = facility;
    // LOG_NDELAY asks for the connection now; otherwise it waits for the first
    // message, exactly as a real syslog does.
    if ((option & LOG_NDELAY) && nlibc_log_fd < 0) {
        int fd = nlibc_socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd >= 0) {
            struct sockaddr_un addr = { .sun_family = AF_UNIX };
            snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", "/dev/log");
            if (nlibc_connect(fd, &addr, sizeof(addr)) < 0)
                nlibc_close(fd);
            else
                nlibc_log_fd = fd;
        }
    }
}

void nlibc_closelog(void) {
    if (nlibc_log_fd >= 0)
        nlibc_close(nlibc_log_fd);
    nlibc_log_fd = -1;
    nlibc_log_ident[0] = '\0';
    nlibc_log_option = 0;
    nlibc_log_facility = LOG_USER;
}

void nlibc_vsyslog(int priority, const char *fmt, va_list ap) {
    char body[1024];
    // %m is a glibc extension and Darwin's vsnprintf does not know it; OpenSSH
    // does not use it, and expanding it here would mean parsing the format.
    vsnprintf(body, sizeof(body), fmt, ap);

    if ((priority & ~0x7) == 0)          // a bare level: use the stored facility
        priority |= nlibc_log_facility;

    char stamp[32];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(stamp, sizeof(stamp), "%b %e %H:%M:%S", &tm);

    char line[1200];
    int n = snprintf(line, sizeof(line), "<%d>%s %s[%d]: %s", priority, stamp,
            nlibc_log_ident[0] != '\0' ? nlibc_log_ident : "native",
            (int) nlibc_getpid(), body);
    if (n < 0)
        return;
    if ((size_t) n > sizeof(line) - 1)
        n = sizeof(line) - 1;

    if (nlibc_log_fd < 0)
        nlibc_openlog(nlibc_log_ident, nlibc_log_option | LOG_NDELAY,
                nlibc_log_facility);
    if (nlibc_log_fd >= 0 && nlibc_write(nlibc_log_fd, line, (size_t) n) < 0) {
        // A syslogd that went away leaves a dead socket behind; drop it so the
        // next message reconnects.
        nlibc_close(nlibc_log_fd);
        nlibc_log_fd = -1;
    }
    // No /dev/log in the guest means the message is dropped, which is what
    // syslog() does everywhere when nothing is listening. LOG_PERROR still
    // reaches the guest's stderr, because that is routed too.
    if (nlibc_log_option & LOG_PERROR)
        fprintf(nlibc_stderr(), "%s: %s\n",
                nlibc_log_ident[0] != '\0' ? nlibc_log_ident : "native", body);
}

void nlibc_syslog(int priority, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    nlibc_vsyslog(priority, fmt, ap);
    va_end(ap);
}

// ------------------------------------------------------------------- mapping
//
// mmap is the only symbol in this file that must give two DIFFERENT answers in
// the same build, which is why it is a wrapper and not a rename:
//
//  - sshkey.c's sshkey_prekey_alloc() maps MAP_ANON|MAP_PRIVATE with fd -1, on
//    every private-key load, to hold the shielding prekey. That is ordinary
//    host memory for host code to dereference, and it must STAY on the host: a
//    guest mmap would return a guest address that this program cannot touch.
//  - misc.c's lib_contains_symbol() maps a descriptor that came from the routed
//    open() -- a GUEST fd. A host mmap on that number maps whatever host file
//    happens to hold the same descriptor, or fails. It is reached from
//    ssh-sk.c's sshsk_open(), i.e. any FIDO/-sk key.
//
// So the branch is on what the mapping IS, not on who called: anonymous memory
// goes straight to the host, and a file mapping is satisfied by reading the
// guest's file into host anonymous memory. That read is the honest way to give
// host code a pointer to guest file contents -- there is no shared page to hand
// out, because the guest's file lives behind AOK's VFS rather than in the host
// filesystem.
//
// MAP_SHARED on a guest fd is refused rather than faked. A private read-only
// map is a snapshot and copying gives exactly that; a shared one promises that
// writes reach the file and that another mapper's writes become visible, and
// neither is true of a copy. The one caller wants PROT_READ|MAP_PRIVATE.
void *nlibc_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset) {
    if ((flags & MAP_ANON) || fd < 0)
        return mmap(addr, len, prot, flags, fd, offset);

    if (flags & MAP_SHARED) {
        errno = ENOTSUP;
        return MAP_FAILED;
    }
    if (len == 0) {
        errno = EINVAL;
        return MAP_FAILED;
    }
    // Writable to fill, then narrowed to what the caller asked for.
    void *mem = mmap(NULL, len, PROT_READ | PROT_WRITE,
            MAP_ANON | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED)
        return MAP_FAILED;
    size_t at = 0;
    while (at < len) {
        ssize_t got = nlibc_pread(fd, (char *) mem + at, len - at,
                offset + (off_t) at);
        if (got < 0) {
            int saved = errno;
            munmap(mem, len);
            errno = saved;
            return MAP_FAILED;
        }
        if (got == 0)
            break;      // short file: the rest stays zero, as mmap promises
        at += (size_t) got;
    }
    if ((prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE) &&
            mprotect(mem, len, prot) < 0) {
        int saved = errno;
        munmap(mem, len);
        errno = saved;
        return MAP_FAILED;
    }
    return mem;
}

// Both kinds of mapping above are host anonymous memory underneath, so one
// unmap serves both.
int nlibc_munmap(void *addr, size_t len) {
    return munmap(addr, len);
}

// msync, and it is here to be COUPLED to the branch above rather than because
// it does anything.
//
// Every mapping nlibc_mmap can return is host anonymous memory: an anonymous
// request goes straight through, and a file request is satisfied by reading the
// guest's file into a private anonymous copy. Neither has anything to write
// back -- a private mapping never does, by definition -- so "flush this to the
// file" is genuinely a no-op here, and the host's msync over the host's own
// anonymous pages is the right authority for the range and alignment checks
// that remain. The flags are Darwin's on both sides (MS_SYNC is 0x10 there and
// 4 on Linux), and a native program passes the value its own headers gave it,
// so they are passed through rather than translated.
//
// The trap this must not become: nlibc_mmap REFUSES file-backed MAP_SHARED. If
// that refusal is ever lifted, msync stops being a no-op and this function
// becomes silent data loss -- it would report success having written the
// caller's changes to a private copy that no one will ever read back. The two
// move together; that is the entire content of this entry.
int nlibc_msync(void *addr, size_t len, int flags) {
    return msync(addr, len, flags);
}

// _NSGetExecutablePath: the path of the running executable image, which on the
// host is the app -- /tmp/libc-build/ish on the CLI build, the .app bundle on
// iOS. zsh calls it from getmypath() (Src/init.c, behind `#if defined(__APPLE__)`,
// which native code always satisfies) to set $ZSH_EXEPATH, so a guest shell
// advertised a host path with no counterpart in the guest filesystem; anything
// re-execing "$ZSH_EXEPATH" would run nothing.
//
// This one cannot be answered, and reporting failure is the answer rather than
// a shrug. The honest guest path would be /AOK/native/<name>, and the shim has
// no way to know <name>: native_exec_run_pending frees the record naming the
// program before it calls into it (kernel/native.c), and /proc/self/exe is no
// help either -- it still names the image the exec REPLACED, which a probe in
// the guest confirms (`/AOK/native/zsh` reports /usr/bin/dash).
//
// Failing is not a dead end for the caller. It is a documented outcome of this
// API, and every consumer has a fallback that reaches guest-visible sources
// instead: zsh's getmypath falls through to argv[0], the guest's cwd and the
// guest's $PATH, all of which arrive through routed calls, so `/AOK/native/zsh`
// sets ZSH_EXEPATH=/AOK/native/zsh and a symlinked one resolves through the
// guest's own PATH. That is a better answer than this function could give.
//
// *bufsize is left alone deliberately: the contract sets it only to report the
// size a larger buffer would need, and a caller that retries (zsh does, once)
// must not be sent round a growing loop for a call that will never succeed.
int nlibc_NSGetExecutablePath(char *buf, uint32_t *bufsize) {
    (void) buf; (void) bufsize;
    return -1;
}

// ------------------------------------------------- Darwin's copy fast paths
//
// std::fs::copy on Apple does not read and write: it tries fclonefileat, then
// fcopyfile, and only those. Both are libc, not syscalls, and unrouted they
// copied one host file to another while the guest saw nothing happen.
//
// clonefile is refused rather than emulated. It asks the *filesystem* to share
// extents, which fakefs cannot do, and ENOTSUP is a documented outcome that
// every caller already handles -- Rust's copy() explicitly falls through to
// fcopyfile on it, which is the path that works.
int nlibc_fclonefileat(int srcfd, int dstdirfd, const char *dst, int flags) {
    (void) srcfd; (void) dstdirfd; (void) dst; (void) flags;
    errno = ENOTSUP;
    return -1;
}

// The state object exists so the caller can ask how many bytes moved. Only
// COPYFILE_STATE_COPIED is answered, because it is the only key a copy that
// went through this path can know, and guessing at the others would be worse
// than saying no.
struct nlibc_copyfile_state { off_t copied; };

void *nlibc_copyfile_state_alloc(void) {
    struct nlibc_copyfile_state *st = calloc(1, sizeof(*st));
    return st;
}

int nlibc_copyfile_state_free(void *state) {
    free(state);
    return 0;
}

#define NLIBC_COPYFILE_STATE_COPIED 8
int nlibc_copyfile_state_get(void *state, uint32_t flag, void *dst) {
    struct nlibc_copyfile_state *st = state;
    if (st == NULL || dst == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (flag != NLIBC_COPYFILE_STATE_COPIED) {
        errno = EINVAL;
        return -1;
    }
    *(off_t *) dst = st->copied;
    return 0;
}

// A plain read/write loop over the two guest descriptors. It is what fcopyfile
// degrades to on a filesystem without copy acceleration anyway, and both fds
// are already routed, so nothing here needs to know about fakefs.
//
// COPYFILE_DATA is all that is honoured. The metadata bits (ACLs, xattrs,
// resource forks) have no guest counterpart, and quietly claiming to have
// copied them would be the silent-wrong-answer this file exists to avoid --
// but a caller asking for COPYFILE_ALL on a copy of a plain file expects data
// to move, so the flags are not rejected either. Rust asks for ALL.
int nlibc_fcopyfile(int from_fd, int to_fd, void *state, uint32_t flags) {
    struct nlibc_copyfile_state *st = state;
    (void) flags;
    if (st != NULL)
        st->copied = 0;
    if (nlibc_lseek(from_fd, 0, SEEK_SET) < 0 && errno != ESPIPE)
        return -1;

    char buf[64 * 1024];
    for (;;) {
        ssize_t n = nlibc_read(from_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = nlibc_write(to_fd, buf + off, (size_t) (n - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            off += w;
        }
        if (st != NULL)
            st->copied += n;
    }
    return 0;
}

// setattrlist is Darwin's bulk attribute setter, and the only thing that
// reaches it here is std's File::set_times on an older deployment target.
// Refused rather than half-parsed: the attribute list is a variable-length
// description of which fields the caller packed, and answering it wrongly
// would write the wrong timestamps rather than none. A caller that gets
// ENOTSUP reports a failed set_times, which is true.
int nlibc_setattrlist(const char *path, void *attrs, void *buf, size_t size, unsigned long options) {
    (void) path; (void) attrs; (void) buf; (void) size; (void) options;
    errno = ENOTSUP;
    return -1;
}

int nlibc_fsetattrlist(int fd_no, void *attrs, void *buf, size_t size, unsigned long options) {
    (void) fd_no; (void) attrs; (void) buf; (void) size; (void) options;
    errno = ENOTSUP;
    return -1;
}

// --------------------------------------------------------- in-place exec
//
// See native_exec_in_place_wanted in kernel/native.h. The shim keeps some state
// per THREAD rather than per program, on the ground that a native program is
// the one thing its thread ever runs: its thread ended with it. An exec in
// place ends the program and keeps the thread, so what follows is everything a
// program leaves on its thread that the next one must not start with.

bool nlibc_in_stdio(void) {
    return nlibc_stdio_depth > 0;
}

// Take this thread's streams out of the registry. They were flushed before the
// exec (nlibc_exec_in_place); left registered, the next program on this thread
// would find them in its own fflush(NULL) walk and in fileno(), still naming
// descriptor numbers that the exec gave new meanings to. The FILEs themselves
// are abandoned with the program that made them, as its heap is.
static void nlibc_streams_forget_mine(void) {
    if (pthread_mutex_trylock(&nlibc_stream_lock) != 0)
        return;
    pthread_t self = pthread_self();
    struct nlibc_stream **link = &nlibc_streams;
    while (*link != NULL) {
        struct nlibc_stream *s = *link;
        if (pthread_equal(s->owner, self)) {
            *link = s->next;
            free(s);
        } else {
            link = &s->next;
        }
    }
    pthread_mutex_unlock(&nlibc_stream_lock);
}

void nlibc_program_state_reset(void) {
    nlibc_streams_forget_mine();
    for (int i = 0; i < 3; i++)
        nlibc_std[i] = NULL;
    nlibc_stdio_depth = 0;
    nlibc_stdio_deferred = 0;
    nlibc_delivering = false;
    if (current != NULL)
        __atomic_store_n(&current->native_delivering, 0, __ATOMIC_RELEASE);
    // getopt as a new thread has it. BSD getopt keeps its scanning pointer in
    // a static only optreset can reach, and optreset set is how a caller asks
    // for exactly this.
    nlibc_optarg_v = NULL;
    nlibc_optind_v = 1;
    nlibc_opterr_v = 1;
    nlibc_optopt_v = '?';
    nlibc_optreset_v = 1;
    nl_place = NL_EMSG;
    nl_nonopt_start = -1;
    nl_nonopt_end = -1;
    nl_dash_prefix = NL_NO_PREFIX;
    // openlog's connection is a guest descriptor, and the exec has decided
    // what that number is now.
    nlibc_log_ident[0] = '\0';
    nlibc_log_facility = LOG_USER;
    nlibc_log_option = 0;
    nlibc_log_fd = -1;
}
