// Part of kernel/native_libc.c, which #includes it here: processes, the remaining host-libc holes, host-global refusals, interruptible waits.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ----------------------------------------------------------------- process
//
// A native program's child is a real AOK task, not a host process -- there is
// only one of those. native_spawn/native_waitpid (kernel/native_io.h) do the
// work; these give it the shapes a C program expects.
//
// exec-in-place is the one that does not fit: execv replaces the CALLER, and a
// native program cannot be replaced by a guest image in the middle of a C
// function. It is implemented as spawn-then-exit, which is observably the same
// to everything except the caller itself -- the pid changes. nohup and chroot
// use it and do not care; a program that depends on keeping its pid across
// exec would notice.

// Defined beside the signal bookkeeping further down; declared here because
// exec is the first caller in this file.
static void nlibc_spawn_default_sigmask(struct native_spawn_opts *opts);
static void nlibc_exec_reset_handlers(void);

// The wait that stands in for "this process became that program". Getting it
// wrong is not a corner case: `zsh -c 'sleep 5'` execs in place, so the pid a
// shell knows for that job IS this wait, and every signal aimed at the job
// lands here rather than on sleep.
//
// Two things have to hold, and neither did.
//
// A signal must not END the wait. native_waitpid reports EINTR when one
// arrives, and reading that as "the child is gone" exited the stand-in with
// 127 -- a shell's "no such job" status, out of a process the shell had just
// killed. `sleep 5 & p=$!; kill -TERM $p; wait $p` answered 127 where every
// other shell answers 143, for SIGKILL just the same, because the stand-in
// died of its own bookkeeping before the signal was ever acted on.
//
// And the signal has to reach the program that replaced us, which nothing else
// will ever signal: the sender aimed at this pid, and after a real exec this
// pid would BE that program. So forward it -- and then leave it to the
// program. This used to checkpoint on it too, which for a default-fatal
// signal killed the stand-in at once (its handlers are reset to SIG_DFL), and
// that is only right when the program dies of it as well. A program that
// TRAPS the signal lives on, on Linux, as this pid: `su -c 'exec sh script'`
// whose script cleans up on SIGHUP. Here its parent saw the pid exit 129 at
// once while the trap ran on, unseen, for seconds (bip, 2026-10-02 -- the
// Wayland session reported ended while its cleanup still ran). So what was
// forwarded is discarded here, and the stand-in ends when the program does,
// with its status: "killed by SIGTERM" when it was, exit 0 when it trapped it.
// SIGKILL still kills the stand-in at once, as it kills the pid on Linux, and
// the job-control signals still stop and continue it, so the parent's wait
// sees the stop.
//
// SIGCHLD is the one signal not forwarded: the only child this task has is the
// exec'd program itself, so a SIGCHLD here is news ABOUT it, never news FOR it.
//
// sys_kill rather than the shim's own nlibc_kill, and that is not a shortcut:
// every native_syscall CHECKPOINTS on the way in (kernel/native_syscall.c), and
// the signal being forwarded is by definition pending and fatal, so the shim
// route dies inside its own argument evaluation and the child is never
// signalled at all. Measured: `kill -TERM` on a native shell's job left the
// sleep it had exec'd running to full term, reparented to init.
//
// The forward is a best effort, not a guarantee, and the gap is not here: a
// task spawned by a native program INTERMITTENTLY never acts on a pending
// fatal signal at all, SIGKILL included, whoever sends it. That reproduces
// with no exec stand-in in the path and it predates this function, so what is
// queued here is right and what happens to it afterwards is somebody else's
// bug.
static void nlibc_exec_forward_signals(dword_t child) {
    sigset_t_ pending = __atomic_load_n(&current->pending, __ATOMIC_ACQUIRE) |
            __atomic_load_n(&current->sighand->pending, __ATOMIC_ACQUIRE);
    pending &= ~((sigset_t_) 1 << (SIGCHLD_ - 1));
    sigset_t_ forwarded = pending;
    for (int sig = 1; sig < NUM_SIGS && pending != 0; sig++) {
        sigset_t_ bit = (sigset_t_) 1 << (sig - 1);
        if (!(pending & bit))
            continue;
        pending &= ~bit;
        sys_kill((pid_t_) child, (dword_t) sig);
    }
    // Kept for the stand-in itself: SIGKILL, and stop and continue.
    forwarded &= ~(((sigset_t_) 1 << (SIGKILL_ - 1)) | ((sigset_t_) 1 << (SIGSTOP_ - 1)) |
            ((sigset_t_) 1 << (SIGTSTP_ - 1)) | ((sigset_t_) 1 << (SIGTTIN_ - 1)) |
            ((sigset_t_) 1 << (SIGTTOU_ - 1)) | ((sigset_t_) 1 << (SIGCONT_ - 1)));
    if (forwarded != 0)
        signal_discard_pending(current, forwarded);
}

// Exit as the exec'd program did. The guest's wait status word already encodes
// both endings -- code << 8 for an exit, the bare signal number (plus the core
// bit) for a death -- and it is the same word do_exit_group takes, so handing
// it straight back keeps WIFSIGNALED true where it should be. Exiting 128 + N
// instead, as this used to, prints the same number for `$?` and then lies to
// everything that asks HOW the job ended: `jobs`, the "Terminated" line, and
// any script testing the status word itself.
static noreturn void nlibc_exec_standin(dword_t child) {
    // Recorded for a checkpoint: this task is now nothing but the wait below,
    // and that is what a restore has to rebuild (nlibc_exec_standin_resume).
    current->native_standin_child = child;
    nlibc_exec_reset_handlers();
    for (;;) {
        int status = 0;
        int res = native_waitpid(child, &status, 0);
        if (res >= 0) {
            nlibc_flush_std();
            do_exit_group(status);
        }
        if (res != _EINTR)
            nlibc_exit(127);        // the child really is unreachable
        nlibc_exec_forward_signals(child);
        native_checkpoint();        // SIGKILL, a stop, a freeze
    }
}

// The same wait, for a stand-in a checkpoint is bringing back (kernel/native.c,
// native_exec_run_pending): the program it stood in for is restored as its
// child, so resuming means waiting again, not running anything.
void nlibc_exec_standin_resume(dword_t child) {
    nlibc_exec_standin(child);
}

// A traced task's exec, done for real (native_exec_in_place_wanted,
// kernel/native.h). The program's streams are flushed first, as its exit would
// have flushed them, and the image is handed the program's own mask without the
// shim's holds, as the stand-in's child is (nlibc_spawn_default_sigmask).
// Returns only if the exec failed.
static int nlibc_exec_in_place(const char *path, char *const argv[], char *const envp[]) {
    struct native_spawn_opts mask = { .pgid = NATIVE_SPAWN_PGID_INHERIT };
    nlibc_spawn_default_sigmask(&mask);
    nlibc_flush_std();
    nlibc_flush_thread_streams();
    return native_exec_in_place(path, argv, envp, mask.set_sigmask, mask.sigmask);
}

// Wait for a child this shim started on the program's behalf, and do not let a
// signal be mistaken for the answer.
//
// A signal is not an answer to that question. task_wait_child returns _EINTR
// whenever a signal becomes deliverable while it blocks -- and the callers
// below treated any negative return as "the exec failed", exiting 127 without
// ever collecting the child's status. The child is running perfectly well at
// that point, so the shell got a "command not found" for a command that was
// still executing, and the command's output turned up afterwards, out of order,
// attributed to nothing.
//
// It took a very ordinary line to hit: `wc -c < <(echo hi)` in native zsh
// reported 127 while printing 3, and `/bin/sleep 2 < <(print x)` came back in
// zero seconds. The interrupting signal is SIGCHLD from the process
// substitution's own child, which exits while the consumer is still being
// waited for -- so the bug needed a second child, which is why plain external
// commands never showed it.
//
// EINTR therefore means "look for signals, then carry on waiting", exactly as
// native_syscall does for every other interrupted call: native_checkpoint runs
// the handlers (and does not return at all if the signal is fatal, which is
// what makes ^C still work here), and then the wait is reissued. Every other
// error is still an error.
//
// exec is where it was found, but system() and pclose() reap the same way and
// had the same hole: system() would have returned -1, and pclose() -1, for a
// command that ran to completion.
static int nlibc_wait_for_child(dword_t pid, int *status) {
    for (;;) {
        int res = native_waitpid(pid, status, 0);
        if (res != _EINTR)
            return res;
        native_checkpoint();
    }
}

static int nlibc_exec_common(const char *path, char *const argv[], int search_path) {
    nlibc_flush_stdout_for_child();
    if (path == NULL || argv == NULL)
        return nlibc_fail(_EFAULT);

    char resolved[MAX_PATH];
    if (search_path && strchr(path, '/') == NULL) {
        if (native_path_search(path, resolved, sizeof(resolved)) < 0)
            return nlibc_fail(_ENOENT);
        path = resolved;
    }

    if (native_exec_in_place_wanted())
        return nlibc_fail(nlibc_exec_in_place(path, argv, native_env_vector()));

    // Through native_spawn_opts rather than native_spawn, for the signal mask:
    // this is the program saying "become that program", and the shim's own
    // blocking must not be part of what it becomes. The CHILD's dispositions
    // are NOT reset here -- exec legitimately preserves SIG_IGN, and a caller
    // that ignored a signal meant it. (The stand-in resets its OWN caught
    // handlers, which is the other half of the same rule: see
    // nlibc_exec_reset_handlers.)
    struct native_spawn_opts opts = { .pgid = NATIVE_SPAWN_PGID_INHERIT };
    nlibc_spawn_default_sigmask(&opts);

    dword_t pid = 0;
    int err = native_spawn_opts(path, argv, native_env_vector(), &opts, &pid);
    if (err < 0)
        return nlibc_fail(err);

    nlibc_exec_standin(pid);
}

int nlibc_execv(const char *path, char *const argv[]) {
    return nlibc_exec_common(path, argv, 0);
}
int nlibc_execvp(const char *file, char *const argv[]) {
    return nlibc_exec_common(file, argv, 1);
}
// execl and execlp differ only in whether the name is searched for on PATH --
// and execlp is the form that was missed, which matters more than it sounds:
// the PATH it would have searched is the HOST's. readpass.c execs SSH_ASKPASS
// this way, so an askpass named without a slash would have been looked up in
// the Mac's directories and run as a device binary in place of the whole app.
static int nlibc_execl_common(const char *path, const char *arg0, va_list ap,
        int search_path) {
    // Collect the varargs into a vector; callers here pass short lists.
    enum { MAX_ARGS = 64 };
    char *argv[MAX_ARGS];
    size_t n = 0;
    argv[n++] = (char *) arg0;
    while (n < MAX_ARGS - 1) {
        char *next = va_arg(ap, char *);
        if (next == NULL)
            break;
        argv[n++] = next;
    }
    argv[n] = NULL;
    return nlibc_exec_common(path, argv, search_path);
}

int nlibc_execl(const char *path, const char *arg0, ...) {
    va_list ap;
    va_start(ap, arg0);
    int res = nlibc_execl_common(path, arg0, ap, 0);
    va_end(ap);
    return res;
}

int nlibc_execlp(const char *file, const char *arg0, ...) {
    va_list ap;
    va_start(ap, arg0);
    int res = nlibc_execl_common(file, arg0, ap, 1);
    va_end(ap);
    return res;
}

static int nlibc_wait_status_to_host(int status);

int nlibc_system(const char *command) {
    if (command == NULL)
        return 1;   // a shell is available
    nlibc_flush_stdout_for_child();
    // argv[0] "sh", as glibc and musl give it: the shell's errors are
    // "sh: 1: x: not found", not "/bin/sh: ...".
    char *argv[] = { (char *) "sh", (char *) "-c", (char *) command, NULL };
    dword_t pid = 0;
    int err = native_spawn("/bin/sh", argv, native_env_vector(), &pid);
    if (err < 0)
        return nlibc_fail(err);
    int status = 0;
    if (nlibc_wait_for_child(pid, &status) < 0)
        return -1;
    return nlibc_wait_status_to_host(status);
}

// NOT translating the wait OPTIONS, deliberately, and this is the note that
// says so. The guest's and Darwin's numbering agree on WNOHANG and WUNTRACED
// and disagree above: Darwin's WCONTINUED is 0x10 where the guest's is 8, and
// Darwin's WSTOPPED is 8, which is the guest's WCONTINUED. The guest answers
// EINVAL for an option it does not recognise, and bash handles exactly that --
// it retries without WCONTINUED (jobs.c, "WCONTINUED may be rejected by
// waitpid as invalid even when defined").
//
// Mapping them properly was tried and made bash HANG: with WCONTINUED really
// enabled, its wait loop never settles. That is a bug in what the guest reports
// for a continued child rather than in the mapping, and fixing it belongs with
// that. Until then, passing the options through unchanged means the one caller
// that matters takes its own documented fallback, which works.

// The signal number inside a wait status is the GUEST's, and the caller will
// read it back with the HOST's WTERMSIG/WSTOPSIG and print it with the host's
// strsignal. The two numberings agree for the signals people notice -- INT,
// TERM, KILL, HUP, SEGV -- and disagree above that: guest SIGUSR1 is 10, which
// is Darwin's SIGBUS. A native bash reported a child killed by SIGUSR1 as "Bus
// error", and $? was 128 plus the wrong number.
static int nlibc_wait_status_to_host(int status) {
    int sig, host;

    if ((status & 0xff) == 0x7f) {                  // stopped
        sig = (status >> 8) & 0xff;
        host = nlibc_signal_to_host(sig);
        return host != 0 ? ((host << 8) | 0x7f) : status;
    }
    if ((status & 0x7f) != 0 && (status & 0x7f) != 0x7f) {   // terminated
        sig = status & 0x7f;
        host = nlibc_signal_to_host(sig);
        return host != 0 ? ((status & ~0x7f) | host) : status;
    }
    return status;                                  // exited, or continued
}

static pid_t nlibc_wait_usage(pid_t pid, int *status, int options, struct rusage_ *usage) {
    int res = native_wait4((dword_t) pid, status, options, usage);
    // Interrupted: run the handler BEFORE the caller sees EINTR, which is the
    // order a real delivery has and what native_syscall does for every call it
    // routes. This one calls the kernel directly, so the handler used to wait
    // for the next checkpoint: a program that sets a flag in its handler and
    // waits in a loop -- SmallCLUE's init, waiting for children until a
    // shutdown signal -- found the flag still clear, waited again, and never
    // shut down.
    if (res == _EINTR)
        native_checkpoint();
    if (res >= 0 && status != NULL)
        *status = nlibc_wait_status_to_host(*status);
    return res < 0 ? nlibc_fail(res) : res;
}
pid_t nlibc_waitpid(pid_t pid, int *status, int options) {
    return nlibc_wait_usage(pid, status, options, NULL);
}
pid_t nlibc_wait(int *status) {
    return nlibc_waitpid(-1, status, 0);
}

// wait3 and wait4, which exist here because a native program that DOES fork --
// a shell -- reaches for them and the host's would answer.
//
// zsh's reaper is `pid = wait3(&status, WAITFLAGS, &ru)` (Src/signals.c), and
// while fork always failed that line was unreachable. The moment a subshell
// can be spawned it is the ONLY way zsh learns a child has exited: unrouted, it
// asks Darwin about the app process's children, is told ECHILD forever, and
// every subshell is reaped by nobody.
//
// Linux counts ru_maxrss in kilobytes and Darwin in bytes, and a program built
// for Darwin divides.
#ifdef __APPLE__
#define NLIBC_MAXRSS_UNIT 1024L
#else
#define NLIBC_MAXRSS_UNIT 1L
#endif

// The rusage is what zsh's `time` prints the processor time from. It was zeroes
// until 2027-01-01, from when AOK counted none for a process.
pid_t nlibc_wait4(pid_t pid, int *status, int options, struct rusage *rusage) {
    struct rusage_ guest = {0};
    pid_t got = nlibc_wait_usage(pid, status, options, &guest);
    if (rusage != NULL) {
        memset(rusage, 0, sizeof(*rusage));
        rusage->ru_utime.tv_sec = guest.utime.sec;
        rusage->ru_utime.tv_usec = guest.utime.usec;
        rusage->ru_stime.tv_sec = guest.stime.sec;
        rusage->ru_stime.tv_usec = guest.stime.usec;
        rusage->ru_maxrss = guest.maxrss * NLIBC_MAXRSS_UNIT;
        rusage->ru_minflt = guest.minflt;
        rusage->ru_majflt = guest.majflt;
        rusage->ru_nvcsw = guest.nvcsw;
        rusage->ru_nivcsw = guest.nivcsw;
    }
    return got;
}

pid_t nlibc_wait3(int *status, int options, struct rusage *rusage) {
    return nlibc_wait4(-1, status, options, rusage);
}

// popen is a guest pipe, a child task with one end wired to its stdio, and a
// FILE* over the other end -- the same funopen wrapper every stream the shim
// hands out is built from, so the caller's fgets/fwrite work unchanged.
//
// pclose has to find the child again from the FILE*, and there is no portable
// way to recover a funopen cookie, so the pairs are kept in a list. It is
// file-scope, which two native programs running at once would share; that is
// safe because the key is a FILE* and no two tasks can produce the same one,
// but it is the same sharing noted for nlibc_std and the passwd cache.
struct nlibc_popen {
    struct nlibc_popen *next;
    FILE *file;
    dword_t pid;
};
static struct nlibc_popen *nlibc_popens;
static pthread_mutex_t nlibc_popen_lock = PTHREAD_MUTEX_INITIALIZER;

static bool nlibc_popen_take(FILE *file, dword_t *pid_out) {
    pthread_mutex_lock(&nlibc_popen_lock);
    for (struct nlibc_popen **link = &nlibc_popens; *link != NULL; link = &(*link)->next) {
        if ((*link)->file != file)
            continue;
        struct nlibc_popen *found = *link;
        *link = found->next;
        pthread_mutex_unlock(&nlibc_popen_lock);
        *pid_out = found->pid;
        free(found);
        return true;
    }
    pthread_mutex_unlock(&nlibc_popen_lock);
    return false;
}

FILE *nlibc_popen(const char *command, const char *mode) {
    if (command == NULL || mode == NULL || (mode[0] != 'r' && mode[0] != 'w')) {
        errno = EINVAL;
        return NULL;
    }
    bool reading = mode[0] == 'r';
    nlibc_flush_stdout_for_child();

    int fds[2];
    if (nlibc_pipe(fds) < 0)
        return NULL;
    // Reading from the child means the child writes: it gets fds[1], and it
    // gets it as its stdout. Writing to the child is the mirror image.
    int child_fd = reading ? fds[1] : fds[0];
    int parent_fd = reading ? fds[0] : fds[1];
    int child_slot = reading ? 1 : 0;

    // In order, as a forked child would have done it: put our end of the pipe
    // where the child expects it, then drop both originals. The child must hold
    // neither our end -- or nobody ever sees EOF, because a writer still exists
    // -- nor a second copy of its own under the number pipe() gave it, which
    // would otherwise sit on top of its stderr.
    struct native_spawn_action actions[3];
    size_t n = 0;
    actions[n++] = (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_DUP2, .fd = child_slot, .from = child_fd };
    actions[n++] = (struct native_spawn_action) {
        .kind = NATIVE_SPAWN_CLOSE, .fd = parent_fd };
    if (child_fd != child_slot)
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_CLOSE, .fd = child_fd };

    struct native_spawn_opts opts = {
        .pgid = NATIVE_SPAWN_PGID_INHERIT,
        .actions = actions,
        .action_count = n,
    };

    struct nlibc_popen *entry = malloc(sizeof(*entry));
    // argv[0] "sh", as glibc and musl give it: the shell's errors are
    // "sh: 1: x: not found", not "/bin/sh: ...".
    char *argv[] = { (char *) "sh", (char *) "-c", (char *) command, NULL };
    dword_t pid = 0;
    int err = entry != NULL
        ? native_spawn_opts("/bin/sh", argv, native_env_vector(), &opts, &pid)
        : _ENOMEM;
    // Ours only for handing to the child; the child has its own copy now.
    nlibc_close(child_fd);
    if (err < 0) {
        free(entry);
        nlibc_close(parent_fd);
        nlibc_fail(err);
        return NULL;
    }

    // popen("r") is read-only to the caller and popen("w") write-only, which is
    // also what the pipe end can actually do.
    FILE *file = nlibc_file_wrap(parent_fd, 1, reading ? NLIBC_RD : NLIBC_WR);
    if (file == NULL) {
        free(entry);
        nlibc_close(parent_fd);
        return NULL;
    }
    entry->file = file;
    entry->pid = pid;
    pthread_mutex_lock(&nlibc_popen_lock);
    entry->next = nlibc_popens;
    nlibc_popens = entry;
    pthread_mutex_unlock(&nlibc_popen_lock);
    return file;
}

// Returns the child's wait status, as system() does -- not the exit code.
int nlibc_pclose(FILE *stream) {
    dword_t pid = 0;
    if (stream == NULL || !nlibc_popen_take(stream, &pid)) {
        // Not a stream popen handed out. POSIX makes this undefined; refusing
        // is better than closing something and waiting for an unrelated child.
        errno = EINVAL;
        return -1;
    }
    // Closing the parent's end first is what lets a child blocked writing to a
    // full pipe finish, so the wait below cannot deadlock against it.
    nlibc_fclose(stream);
    int status = 0;
    if (nlibc_wait_for_child(pid, &status) < 0)
        return -1;
    return nlibc_wait_status_to_host(status);
}

// ------------------------------------------------- remaining host-libc holes
//
// Everything below exists so that NOTHING in SmallCLUE can reach the host's
// libc for a filesystem- or process-shaped call. That matters most on the
// macOS CLI build, where these would otherwise succeed against the developer's
// own machine: a host fork(), a host chroot(), a host kill(). Failing with
// ENOSYS is always better than silently acting on the wrong system.
//
// Most of these were refusals when the shim reimplemented calls by hand -- a
// dup2 or a poll was more machinery than the applet needing it was worth. Over
// the syscall dispatcher they are a few lines each, which is the point.

// The three ways a descriptor gets a second number, all of which have to tell
// the kqueue table: a dup of a kqueue names the same queue (native_kqueue.h).
int nlibc_dup(int fd_no) {
    int newfd = (int) nlibc_ret(native_syscall(NATIVE_SYS_dup, fd_no));
    if (newfd >= 0)
        nlibc_kqueue_dup_hook(fd_no, newfd);
    return newfd;
}

// A pipe made of HOST descriptors would be unusable: every other descriptor a
// native program holds is a guest fd, so the two numbering spaces would collide
// and a close() on one end would shut something unrelated. pipe2 with no flags
// is plain pipe -- Linux has no bare pipe(2) in the asm-generic table.
int nlibc_pipe(int fds[2]) {
    NATIVE_FRAME;
    if (fds == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_fds = native_scratch_alloc(2 * sizeof(dword_t));
    if (guest_fds == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_pipe2, guest_fds, 0);
    if (res < 0)
        return nlibc_fail((int) res);
    dword_t out[2] = {0, 0};
    if (native_scratch_get(out, guest_fds, sizeof(out)) < 0)
        return nlibc_fail(_EFAULT);
    fds[0] = (int) out[0];
    fds[1] = (int) out[1];
    return 0;
}

int nlibc_dup2(int oldfd, int newfd) {
    // dup2(fd, fd) is a no-op returning fd, where dup3 rejects it with EINVAL.
    // The check that the descriptor is open still has to happen.
    if (oldfd == newfd) {
        if (native_syscall(NATIVE_SYS_fcntl, oldfd, F_GETFD, 0) < 0)
            return nlibc_fail(_EBADF);
        return newfd;
    }
    int got = (int) nlibc_ret(native_syscall(NATIVE_SYS_dup3, oldfd, newfd, 0));
    if (got >= 0)
        nlibc_kqueue_dup_hook(oldfd, got);
    return got;
}

// fcntl commands 0-4 (DUPFD/GETFD/SETFD/GETFL/SETFL) happen to agree between
// Darwin and Linux; everything above them does not (Darwin's F_GETLK is 7,
// Linux's is 5), and the lock commands would need struct flock translated as
// well. Refusing the rest is better than acting on the wrong command.
int nlibc_fcntl(int fd_no, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    long arg = va_arg(ap, long);
    va_end(ap);

    switch (cmd) {
        case F_GETFD:
        case F_SETFD:
            return (int) nlibc_ret(native_syscall(NATIVE_SYS_fcntl, fd_no, cmd, arg));
        case F_DUPFD:
        case F_DUPFD_CLOEXEC: {
            int guest_cmd = cmd == F_DUPFD ? F_DUPFD : 1030;
            int got = (int) nlibc_ret(native_syscall(NATIVE_SYS_fcntl, fd_no, guest_cmd, arg));
            if (got >= 0)
                nlibc_kqueue_dup_hook(fd_no, got);
            return got;
        }
        case F_GETFL: {
            sqword_t res = native_syscall(NATIVE_SYS_fcntl, fd_no, F_GETFL, 0);
            if (res < 0)
                return nlibc_fail((int) res);
            // Comes back in the guest's numbering, and the caller will test it
            // against Darwin's.
            return nlibc_open_flags_from_guest((dword_t) res);
        }
        case F_SETFL:
            return (int) nlibc_ret(native_syscall(NATIVE_SYS_fcntl, fd_no, F_SETFL,
                    nlibc_open_flags_to_guest((int) arg)));

        // POSIX advisory locks. Everything above is a flag or a dup; these are
        // the ones carrying a struct, and they used to fall to the ENOSYS below
        // -- which is why nothing that locks a file could run natively. SQLite's
        // ENTIRE locking protocol is fcntl() byte-range locks, so a native
        // sqlite3 would either refuse to open a database or, worse, believe it
        // held a lock it did not.
        //
        // Two traps here, both silent when got wrong:
        //
        //  - Darwin's struct flock and Linux's share no field order. Darwin is
        //    {l_start, l_len, l_pid, l_type, l_whence}; Linux is {l_type,
        //    l_whence, l_start, l_len, l_pid}. Copying the struct across gives
        //    nonsense, so it goes field by field.
        //  - The lock TYPES differ too: Darwin F_RDLCK=1, F_UNLCK=2, F_WRLCK=3
        //    against Linux's 0, 1, 2. A straight assignment turns a read lock
        //    into a write lock, which is the kind of bug that shows up as
        //    database corruption rather than as an error.
        //
        // The plain command numbers and the 64-bit struct, as an arm64 program
        // has them: a native program's syscalls dispatch as arm64's whatever the
        // task's ABI (syscall_dispatch_native), and a 64-bit guest has no
        // F_SETLK64. This used those numbers until 579, and when fcntl began to
        // refuse them every lock a native program took was EINVAL.
        case F_GETLK:
        case F_SETLK:
        case F_SETLKW: {
            // fs/fd.c's struct flock_amd64: every 64-bit Linux has this one.
            struct guest_flock64 {
                int16_t type;
                int16_t whence;
                int64_t start;
                int64_t len;
                int32_t pid;
            } g;
            _Static_assert(offsetof(struct guest_flock64, start) == 8 && sizeof(g) == 32,
                           "a 64-bit guest's struct flock");

            struct flock *host = (struct flock *) (uintptr_t) arg;
            if (host == NULL)
                return nlibc_fail(_EFAULT);
            int type;
            switch (host->l_type) {
                case F_RDLCK: type = 0; break;
                case F_WRLCK: type = 1; break;
                case F_UNLCK: type = 2; break;
                default: return nlibc_fail(_EINVAL);
            }
            memset(&g, 0, sizeof(g));
            g.type = (int16_t) type;
            g.whence = (int16_t) host->l_whence;
            g.start = (int64_t) host->l_start;
            g.len = (int64_t) host->l_len;
            g.pid = (int32_t) host->l_pid;

            NATIVE_FRAME;
            guest_addr_t guest_lock = native_scratch_put(&g, sizeof(g));
            if (guest_lock == 0)
                return nlibc_fail(_ENOMEM);
            int guest_cmd = cmd == F_GETLK ? 5 : (cmd == F_SETLK ? 6 : 7);
            sqword_t res = native_syscall(NATIVE_SYS_fcntl, fd_no, guest_cmd, guest_lock);
            if (res < 0)
                return nlibc_fail((int) res);
            if (cmd == F_GETLK) {
                if (native_scratch_get(&g, guest_lock, sizeof(g)) < 0)
                    return nlibc_fail(_EFAULT);
                switch (g.type) {
                    case 0: host->l_type = F_RDLCK; break;
                    case 1: host->l_type = F_WRLCK; break;
                    default: host->l_type = F_UNLCK; break;
                }
                host->l_whence = (short) g.whence;
                host->l_start = (off_t) g.start;
                host->l_len = (off_t) g.len;
                host->l_pid = (pid_t) g.pid;
            }
            return 0;
        }

        default:
            return nlibc_fail(_ENOSYS);
    }
}

int nlibc_mkstemp(char *template) {
    // mkstemp's contract is create-exclusively and report the name used. The
    // pattern is the caller's buffer, so the substitution has to happen there.
    if (template == NULL) return nlibc_fail(_EINVAL);
    size_t len = strlen(template);
    if (len < 6 || strcmp(template + len - 6, "XXXXXX") != 0)
        return nlibc_fail(_EINVAL);
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int attempt = 0; attempt < 128; attempt++) {
        for (int i = 0; i < 6; i++)
            template[len - 6 + i] = alphabet[(unsigned) rand() % (sizeof(alphabet) - 1)];
        int fd = nlibc_open(template, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd >= 0)
            return fd;
        if (errno != EEXIST)
            return -1;
    }
    return nlibc_fail(_EEXIST);
}

// utimensat's UTIME_NOW/UTIME_OMIT, which the guest reads out of tv_nsec.
#define NLIBC_UTIME_NOW  ((1l << 30) - 1l)
#define NLIBC_UTIME_OMIT ((1l << 30) - 2l)

// The guest's struct timespec is two 64-bit words, which is also Darwin's on
// arm64 -- but writing the pair explicitly keeps this correct if the shim is
// ever built somewhere they differ.
struct nlibc_guest_timespec { sqword_t sec; sqword_t nsec; };

static int nlibc_utimens(int dirfd, const char *path, int fd_no,
        const struct timeval times[2]) {
    NATIVE_FRAME;
    struct nlibc_guest_timespec ts[2];
    for (int i = 0; i < 2; i++) {
        if (times == NULL) {
            ts[i].sec = 0;
            ts[i].nsec = NLIBC_UTIME_NOW;
        } else {
            ts[i].sec = times[i].tv_sec;
            ts[i].nsec = (sqword_t) times[i].tv_usec * 1000;
        }
    }
    guest_addr_t guest_ts = native_scratch_put(ts, sizeof(ts));
    if (guest_ts == 0)
        return nlibc_fail(_ENOMEM);
    if (path == NULL) {
        // futimes: utimensat with a NULL path acts on the descriptor itself.
        return (int) nlibc_ret(native_syscall(NATIVE_SYS_utimensat, fd_no, 0, guest_ts, 0));
    }
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_utimensat, nlibc_at_fd(dirfd),
            guest_path, guest_ts, 0));
}

int nlibc_utimes(const char *path, const struct timeval times[2]) {
    return nlibc_utimens(AT_FDCWD, path, -1, times);
}

// utimes that does NOT follow a final symlink: it sets the times on the link
// itself. Spelled out rather than routed through nlibc_utimens, which passes 0
// for utimensat's flags and has three other callers that want it that way.
int nlibc_lutimes(const char *path, const struct timeval times[2]) {
    NATIVE_FRAME;
    struct nlibc_guest_timespec ts[2];
    for (int i = 0; i < 2; i++) {
        if (times == NULL) {
            ts[i].sec = 0;
            ts[i].nsec = NLIBC_UTIME_NOW;
        } else {
            ts[i].sec = times[i].tv_sec;
            ts[i].nsec = (sqword_t) times[i].tv_usec * 1000;
        }
    }
    guest_addr_t guest_ts = native_scratch_put(ts, sizeof(ts));
    if (guest_ts == 0)
        return nlibc_fail(_ENOMEM);
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_utimensat, AT_FDCWD_,
            guest_path, guest_ts, AT_SYMLINK_NOFOLLOW_));
}
int nlibc_futimes(int fd_no, const struct timeval times[2]) {
    return nlibc_utimens(AT_FDCWD, NULL, fd_no, times);
}

// The nanosecond interface. It was not routed at all: SmallCLUE's cp -p
// called the HOST's utimensat with a guest path, which failed with ENOENT
// (or, for a path that also exists on the host, changed a host file's times).
// The host's UTIME_NOW/UTIME_OMIT are not Linux's numbers on Darwin, so they
// are translated rather than passed through.
static guest_addr_t nlibc_put_timespecs(const struct timespec times[2]) {
    struct nlibc_guest_timespec ts[2];
    for (int i = 0; i < 2; i++) {
        ts[i].sec = times[i].tv_sec;
        if (times[i].tv_nsec == UTIME_NOW)
            ts[i].nsec = NLIBC_UTIME_NOW;
        else if (times[i].tv_nsec == UTIME_OMIT)
            ts[i].nsec = NLIBC_UTIME_OMIT;
        else
            ts[i].nsec = times[i].tv_nsec;
    }
    return native_scratch_put(ts, sizeof(ts));
}

int nlibc_utimensat(int dirfd, const char *path, const struct timespec times[2], int flags) {
    NATIVE_FRAME;
    guest_addr_t guest_ts = 0;
    if (times != NULL && (guest_ts = nlibc_put_timespecs(times)) == 0)
        return nlibc_fail(_ENOMEM);
    NLIBC_PATH(guest_path, path);
    dword_t guest_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW_ : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_utimensat, nlibc_at_fd(dirfd),
            guest_path, guest_ts, guest_flags));
}

int nlibc_futimens(int fd_no, const struct timespec times[2]) {
    NATIVE_FRAME;
    guest_addr_t guest_ts = 0;
    if (times != NULL && (guest_ts = nlibc_put_timespecs(times)) == 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_utimensat, fd_no, 0, guest_ts, 0));
}

int nlibc_chroot(const char *path) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_chroot, guest_path));
}

// A number this side has no signal for goes through as it is: `kill -34` sends
// a real-time signal, and nonsense is the kernel's EINVAL. It was sent as 0,
// which sends nothing and says that it went well.
//
// One that the program sends itself is delivered before kill returns (POSIX):
// `kill -USR1 $$; echo after` in a shell ran the trap after the echo.
int nlibc_kill(pid_t pid, int sig) {
    const int res = (int) nlibc_ret(native_syscall(NATIVE_SYS_kill, pid,
            nlibc_signal_number(sig)));
    if (res == 0 && sig != 0) {
        const int saved_errno = errno;
        native_checkpoint();
        errno = saved_errno;
    }
    return res;
}

// raise() is kill(getpid()) and nothing else, so routing it is free -- both
// halves were already here. Worth doing rather than parking on PURE beside
// abort(): the host's raise ends the APP, this ends the TASK, and the argument
// for leaving abort() alone ("a crash either way") gets weaker the moment the
// signal is a parameter rather than a constant. OpenSSH's one call site is
// sshbuf.c's deliberate SIGSEGV on detected buffer corruption; the next import
// could add another with a different signal, and this way it does not matter.
int nlibc_raise(int sig) {
    return nlibc_kill(nlibc_getpid(), sig);
}

// mkfifo is not a syscall on either side: Darwin's libc and the guest both
// reach it through mknod with S_IFIFO. Routed because Rust's std reaches for
// it directly, and unrouted it made a FIFO on the Mac.
int nlibc_mkfifo(const char *path, mode_t mode) {
    return nlibc_mknod(path, (mode & 07777) | S_IFIFO, 0);
}

// Darwin's AT_SYMLINK_FOLLOW is 0x0040 and the guest's is 0x400, so the flag
// is translated rather than passed through -- the same trap as fstatat's
// AT_SYMLINK_NOFOLLOW above, and the same fix.
#define NLIBC_AT_SYMLINK_FOLLOW 0x400
int nlibc_linkat(int oldfd, const char *from, int newfd, const char *to, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_from, from);
    NLIBC_PATH(guest_to, to);
    dword_t guest_flags = (flags & AT_SYMLINK_FOLLOW) ? NLIBC_AT_SYMLINK_FOLLOW : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_linkat, nlibc_at_fd(oldfd),
            guest_from, nlibc_at_fd(newfd), guest_to, guest_flags));
}

int nlibc_renameat(int oldfd, const char *from, int newfd, const char *to) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_from, from);
    NLIBC_PATH(guest_to, to);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_renameat, nlibc_at_fd(oldfd),
            guest_from, nlibc_at_fd(newfd), guest_to));
}

int nlibc_mknod(const char *path, mode_t mode, dev_t dev) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    // Darwin packs a dev_t as major:minor = 24:8, the guest as Linux does
    // (fs/dev.h). Repacking rather than passing the raw number through.
    dword_t guest_dev = (dword_t) dev_fake_from_real(dev);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_mknodat, AT_FDCWD_, guest_path,
            mode, guest_dev));
}

// The guest writes the asm-generic statfs64 (fs/stat.h's amd64_statfs_, shared
// by every 64-bit ABI here); Darwin's struct statfs is a different shape with
// different field widths, so the fields are copied across by name.
// The type and fsid matter as much as the counts: `stat -f` prints them,
// and df and find -fstype ask the type. They were dropped, so every guest
// filesystem looked like type 0.
static void nlibc_guest_statfs_to_host(const struct amd64_statfs_ *in, struct statfs *out) {
    memset(out, 0, sizeof(*out));
    out->f_bsize = (uint32_t) (in->bsize > 0 ? in->bsize : 4096);
    out->f_blocks = in->blocks;
    out->f_bfree = in->bfree;
    out->f_bavail = in->bavail;
    out->f_files = in->files;
    out->f_ffree = in->ffree;
    out->f_type = (uint32_t) in->type;
#if defined(__linux__)
    out->f_fsid.__val[0] = (int) (uint32_t) in->fsid;
    out->f_fsid.__val[1] = (int) (uint32_t) (in->fsid >> 32);
    out->f_namelen = (long) in->namelen;
    out->f_frsize = (long) in->frsize;
#else
    out->f_fsid.val[0] = (int32_t) (uint32_t) in->fsid;
    out->f_fsid.val[1] = (int32_t) (uint32_t) (in->fsid >> 32);
#endif
}

// statvfs from the guest's statfs directly, not through the host statfs:
// Darwin's struct statfs has nowhere to keep the name length or the
// fundamental block size, which statvfs does carry.
static void nlibc_guest_statfs_to_statvfs(const struct amd64_statfs_ *in, struct statvfs *out) {
    memset(out, 0, sizeof(*out));
    out->f_bsize = (unsigned long) (in->bsize > 0 ? in->bsize : 4096);
    out->f_frsize = (unsigned long) (in->frsize > 0 ? in->frsize : out->f_bsize);
    out->f_blocks = in->blocks;
    out->f_bfree = in->bfree;
    out->f_bavail = in->bavail;
    out->f_files = in->files;
    out->f_ffree = in->ffree;
    out->f_favail = in->ffree;
    out->f_fsid = (unsigned long) in->fsid;
    out->f_namemax = in->namelen > 0 ? (unsigned long) in->namelen : NAME_MAX;
    // ST_RDONLY and ST_NOSUID are 1 and 2 on Linux and Darwin alike.
    out->f_flag = (unsigned long) (in->flags & 3);
}

// The guest's statfs of a path (fd < 0) or a descriptor.
static int nlibc_guest_statfs(const char *path, int fd_no, struct amd64_statfs_ *out) {
    guest_addr_t guest_buf = native_scratch_alloc(sizeof(struct amd64_statfs_));
    if (guest_buf == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res;
    if (fd_no < 0) {
        NLIBC_PATH(guest_path, path);
        res = native_syscall(NATIVE_SYS_statfs, guest_path, guest_buf);
    } else {
        res = native_syscall(NATIVE_SYS_fstatfs, fd_no, guest_buf);
    }
    if (res < 0)
        return nlibc_fail((int) res);
    if (native_scratch_get(out, guest_buf, sizeof(*out)) < 0)
        return nlibc_fail(_EFAULT);
    return 0;
}

// The descriptor form. Rust reaches for it where a path form would race, and
// helix asks it about the file it already has open.
int nlibc_fstatfs(int fd_no, void *buf) {
    NATIVE_FRAME;
    if (buf == NULL)
        return nlibc_fail(_EFAULT);
    if (fd_no < 0)
        return nlibc_fail(_EBADF);
    struct amd64_statfs_ guest_statfs;
    if (nlibc_guest_statfs(NULL, fd_no, &guest_statfs) < 0)
        return -1;
    nlibc_guest_statfs_to_host(&guest_statfs, buf);
    return 0;
}

// statvfs is POSIX's shape over the same information; f_flag carries only
// ST_RDONLY and ST_NOSUID, the bits both systems number alike.
int nlibc_fstatvfs(int fd_no, struct statvfs *out) {
    NATIVE_FRAME;
    if (out == NULL)
        return nlibc_fail(_EFAULT);
    if (fd_no < 0)
        return nlibc_fail(_EBADF);
    struct amd64_statfs_ guest_statfs;
    if (nlibc_guest_statfs(NULL, fd_no, &guest_statfs) < 0)
        return -1;
    nlibc_guest_statfs_to_statvfs(&guest_statfs, out);
    return 0;
}

int nlibc_statvfs(const char *path, struct statvfs *out) {
    NATIVE_FRAME;
    if (out == NULL)
        return nlibc_fail(_EFAULT);
    struct amd64_statfs_ guest_statfs;
    if (nlibc_guest_statfs(path, -1, &guest_statfs) < 0)
        return -1;
    nlibc_guest_statfs_to_statvfs(&guest_statfs, out);
    return 0;
}

int nlibc_statfs(const char *path, void *buf) {
    NATIVE_FRAME;
    if (buf == NULL)
        return nlibc_fail(_EFAULT);
    struct amd64_statfs_ guest_statfs;
    if (nlibc_guest_statfs(path, -1, &guest_statfs) < 0)
        return -1;
    nlibc_guest_statfs_to_host(&guest_statfs, buf);
    return 0;
}

// fork() has no guest syscall that would help: the caller is host code running
// on a task's thread, and a forked task would resume in the middle of a C
// function with no image to execute. nlibc_execv's spawn-then-exit is the
// shape that does work (see the process section above).
int nlibc_fork(void)                        { return nlibc_fail(_ENOSYS); } // init, runit, micro
// vfork MUST be refused here rather than left to reach the host, and the
// difference between the two is not academic. An unredirected vfork() forks the
// EMULATOR: measured with native dash, `dash -c '/bin/echo first; /bin/echo
// second'` printed only "second" and left three ish processes behind, because
// dash's vforkexec path called Darwin's vfork and the child was a second copy
// of the whole app running shell code -- which is what vfork forbids even
// between ordinary processes.
//
// It was invisible because it half-worked: an external command that is the LAST
// thing a shell does goes through shellexec/execve instead, which the spawn
// path handles correctly, so simple cases looked fine.
//
// Any native program that calls vfork has the same hazard, so this belongs in
// the shim rather than in a patch to one of them.
int nlibc_vfork(void)                       { return nlibc_fail(_ENOSYS); } // dash's vforkexec
int nlibc_glob(const char *p, int f, void *e, void *g) { (void) p; (void) f; (void) e; (void) g; return nlibc_fail(_ENOSYS); } // shell globbing

// Darwin and Linux number their ioctls differently, so the request has to be
// mapped, not forwarded. Only the terminal ones are handled; anything else
// still refuses rather than being passed through with a number that means
// something unrelated on the other side.
int nlibc_ioctl(int fd_no, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    switch (request) {
        case TIOCGWINSZ: {
            // struct winsize and AOK's winsize_ are both four u16 in the same
            // order, so this one is a straight copy after the request maps.
            struct winsize_ w = {};
            if (nlibc_tty_ioctl(fd_no, TIOCGWINSZ_, &w, sizeof(w), true) < 0)
                return -1;
            struct winsize *out = arg;
            if (out == NULL)
                return nlibc_fail(_EFAULT);
            out->ws_row = w.row;
            out->ws_col = w.col;
            out->ws_xpixel = w.xpixel;
            out->ws_ypixel = w.ypixel;
            return 0;
        }
        case TIOCSWINSZ: {
            const struct winsize *in = arg;
            if (in == NULL)
                return nlibc_fail(_EFAULT);
            struct winsize_ w = {
                .row = in->ws_row, .col = in->ws_col,
                .xpixel = in->ws_xpixel, .ypixel = in->ws_ypixel,
            };
            return nlibc_tty_ioctl(fd_no, TIOCSWINSZ_, &w, sizeof(w), false);
        }
        // Job control, for the callers that spell these as ioctls rather than
        // through tcgetpgrp/tcsetpgrp. Both are a single dword either way.
        case TIOCGPGRP: {
            pid_t got = nlibc_tcgetpgrp(fd_no);
            if (got < 0)
                return -1;
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            *(pid_t *) arg = got;
            return 0;
        }
        case TIOCSPGRP:
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            return nlibc_tcsetpgrp(fd_no, *(pid_t *) arg);
        // Claim this terminal as the session's controlling one. AOK implements
        // it (tiocsctty, fs/tty.c); the argument is the "steal it from another
        // session" flag and travels by value, not by pointer.
        case TIOCSCTTY:
            return (int) nlibc_ret(native_syscall(NATIVE_SYS_ioctl, fd_no,
                    TIOCSCTTY_, (uintptr_t) arg));

        // The fd-flag ioctls, which every one of these has an fcntl spelling
        // for -- and that is where they go, because the guest answers them
        // per fd type and the fcntl path is routed already.
        //
        // FIOCLEX is not an obscure corner. Rust's std sets close-on-exec this
        // way on every pipe it opens, so a native Rust program could not spawn
        // a child with a redirected stdout at all: Command::output() failed
        // with ENOSYS while the same spawn with inherited stdio worked, which
        // made it look like the spawn path was broken when the spawn had not
        // been reached. Anything that builds a pipeline lands here.
        case FIOCLEX:
            return nlibc_fcntl(fd_no, F_SETFD, (long) FD_CLOEXEC);
        case FIONCLEX:
            return nlibc_fcntl(fd_no, F_SETFD, 0L);
        case FIONBIO: {
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            int flags = nlibc_fcntl(fd_no, F_GETFL, 0L);
            if (flags < 0)
                return -1;
            flags = *(const int *) arg ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
            return nlibc_fcntl(fd_no, F_SETFL, (long) flags);
        }
        case FIOASYNC: {
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            int flags = nlibc_fcntl(fd_no, F_GETFL, 0L);
            if (flags < 0)
                return -1;
            flags = *(const int *) arg ? (flags | O_ASYNC) : (flags & ~O_ASYNC);
            return nlibc_fcntl(fd_no, F_SETFL, (long) flags);
        }
        // Darwin and the guest disagree on the number but not on the shape:
        // one int out. FIONREAD_ is the guest's, from kernel/fs.h.
        case FIONREAD: {
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            dword_t value = 0;
            if (nlibc_tty_ioctl(fd_no, FIONREAD_, &value, sizeof(value), true) < 0)
                return -1;
            *(int *) arg = (int) value;
            return 0;
        }
        // Linux's own termios requests, passed through untranslated, for a
        // host program that speaks the guest's termios directly rather than
        // Darwin's: SmallCLUE's stty, whose `stty -g` has to match GNU's on
        // Linux bit for bit and whose settings include ones Darwin's struct
        // has no field for (iuclc, olcuc, xcase, cmspar, swtch). The argument
        // is the kernel's struct termios (termios_, 36 bytes). These numbers
        // carry none of Darwin's IOC_IN/OUT/VOID bits, so no Darwin ioctl
        // can be mistaken for one; on a real Darwin kernel the same call just
        // fails, and stty falls back to tcgetattr.
        case TCGETS_:
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            return nlibc_tty_ioctl(fd_no, TCGETS_, arg, sizeof(struct termios_), true) < 0 ? -1 : 0;
        case TCSETS_:
        case TCSETSW_:
        case TCSETSF_:
            if (arg == NULL)
                return nlibc_fail(_EFAULT);
            return nlibc_tty_ioctl(fd_no, (dword_t) request, arg, sizeof(struct termios_), false) < 0 ? -1 : 0;
        default:
            return nlibc_fail(_ENOSYS);
    }
}

// The timespec form, which is what nlibc_poll is built on anyway. Exposed
// because the kqueue front end's timeout arrives as a timespec, and routing it
// through poll()'s milliseconds would round a sub-millisecond wait either up
// (a timer runtime sleeps too long) or down to zero (it spins).
int nlibc_ppoll(void *fds, unsigned nfds, const struct timespec *timeout) {
    NATIVE_FRAME;
    size_t size = (size_t) nfds * sizeof(struct pollfd);
    guest_addr_t guest_fds = native_scratch_put(fds, size);
    if (guest_fds == 0 && size > 0)
        return nlibc_fail(_ENOMEM);

    guest_addr_t guest_ts = 0;
    if (timeout != NULL) {
        struct nlibc_guest_timespec ts = {
            .sec = timeout->tv_sec,
            .nsec = timeout->tv_nsec,
        };
        guest_ts = native_scratch_put(&ts, sizeof(ts));
        if (guest_ts == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_ppoll, guest_fds, nfds, guest_ts, 0, 0);
    if (res >= 0 && size > 0 && native_scratch_get(fds, guest_fds, size) < 0)
        return nlibc_fail(_EFAULT);
    return (int) nlibc_ret(res);
}

// struct pollfd is {int, short, short} on both sides and the POLL* bits share
// their values, so this one really is a straight copy.
int nlibc_poll(void *fds, unsigned nfds, int timeout) {
    NATIVE_FRAME;
    size_t size = (size_t) nfds * sizeof(struct pollfd);
    guest_addr_t guest_fds = native_scratch_put(fds, size);
    if (guest_fds == 0 && size > 0)
        return nlibc_fail(_ENOMEM);

    // ppoll takes a timespec rather than poll's milliseconds; a negative
    // timeout is "wait forever", which is a NULL pointer here.
    guest_addr_t guest_ts = 0;
    if (timeout >= 0) {
        struct nlibc_guest_timespec ts = {
            .sec = timeout / 1000,
            .nsec = (sqword_t) (timeout % 1000) * 1000000,
        };
        guest_ts = native_scratch_put(&ts, sizeof(ts));
        if (guest_ts == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_ppoll, guest_fds, nfds, guest_ts, 0, 0);
    if (res >= 0 && size > 0 && native_scratch_get(fds, guest_fds, size) < 0)
        return nlibc_fail(_EFAULT);
    return (int) nlibc_ret(res);
}

// An fd_set is a bit array in both libcs, and on a little-endian machine the
// byte-level layout is the same despite Darwin's 32-bit words against Linux's
// 64-bit ones. Only the number of bytes the guest reads has to be worked out
// from nfds, since the two disagree on FD_SETSIZE.
int nlibc_select(int nfds, void *readfds, void *writefds, void *errorfds, void *timeout) {
    NATIVE_FRAME;
    if (nfds < 0)
        return nlibc_fail(_EINVAL);
    size_t size = ((size_t) nfds + 7) / 8;
    size = (size + 7) & ~(size_t) 7;   // the guest reads whole 64-bit words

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
        const struct timeval *tv = timeout;
        struct nlibc_guest_timespec ts = {
            .sec = tv->tv_sec,
            .nsec = (sqword_t) tv->tv_usec * 1000,
        };
        guest_ts = native_scratch_put(&ts, sizeof(ts));
        if (guest_ts == 0)
            return nlibc_fail(_ENOMEM);
    }

    sqword_t res = native_syscall(NATIVE_SYS_pselect6, nfds, guest_sets[0],
            guest_sets[1], guest_sets[2], guest_ts, 0);
    if (res < 0)
        return nlibc_fail((int) res);
    for (int i = 0; i < 3; i++)
        if (guest_sets[i] != 0 && native_scratch_get(host_sets[i], guest_sets[i], size) < 0)
            return nlibc_fail(_EFAULT);
    return (int) res;
}

// ------------------------------------------------------ host-global refusals
//
// These change state belonging to the whole machine, not to a guest process.
// An applet must never be able to reach the host's clock, hostname, mount
// table or power state -- on the macOS CLI build those calls would land on the
// developer's own system, and `reboot` in particular is not a mistake worth
// making once. iOS marks several of them unavailable outright, which is how
// clock_settime surfaced: the CLI build accepted it and only the iOS SDK
// refused.
//
// A guest-side implementation would go through AOK's own syscall handlers, not
// these. Until then, refusing is the only safe answer.
// A guest cannot move the host's clock, and should not be told it failed
// either -- the guest's own clock is the host's. Succeed and do nothing,
// matching what a VM does when the hypervisor owns the timebase.
int nlibc_clock_settime(int clk, const struct timespec *ts) {
    (void) clk; (void) ts;
    return 0;
}

// This genuinely works: AOK namespaces the hostname per task (kernel/uts.h),
// so setting it changes what the GUEST reports, exactly as it would in a VM,
// without touching the host's.
int nlibc_sethostname(const char *name, size_t len) {
    NATIVE_FRAME;
    if (name == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_name = native_scratch_put(name, len);
    if (guest_name == 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_sethostname, guest_name, len));
}

// Not reached today -- SmallCLUE's reboot applet prints and exits without
// calling this -- but wired rather than left to find the host's reboot(2) if
// that ever changes. Rebooting a guest has no meaning here; the app is the
// machine.
int nlibc_reboot(int howto) {
    (void) howto;
    return nlibc_fail(_EPERM);
}

// Routed to AOK's own mount, so `mount` behaves for a native applet exactly as
// it does for the guest. do_mount requires mounts_lock to be HELD (kernel/fs.h
// groups it with the other "must hold mounts_lock while calling these"
// entries) -- this called it without, which is the kind of thing that only
// shows up under contention.
int nlibc_mount(const char *src, const char *tgt, const char *type, unsigned long f, const void *d) {
    (void) d;
    // Same CAP_SYS_ADMIN gate the guest syscall carries. This path calls
    // do_mount() directly rather than going through sys_mount_guest, so without
    // its own check a native program -- SmallCLUE's mount applet, say -- would
    // be the one way left to mount without privilege. The boot-time do_mount()
    // callers in main.c and the app are deliberately not gated; they run before
    // there is a guest task to have credentials at all.
    if (!current_capable(CAP_SYS_ADMIN_))
        return nlibc_fail(_EPERM);
    if (src == NULL || tgt == NULL || type == NULL)
        return nlibc_fail(_EFAULT);
    const struct fs_ops *fs = fs_lookup(type);
    if (fs == NULL)
        return nlibc_fail(_ENODEV);
    lock(&mounts_lock, 0);
    int err = do_mount(fs, src, tgt, "", (int) f);
    unlock(&mounts_lock);
    return err < 0 ? nlibc_fail(err) : 0;
}

// sysctl answers about the HOST -- hw.memsize is the Mac's RAM, KERN_BOOTTIME
// the Mac's boot. Failing is the right answer rather than the easy one:
// SmallCLUE already handles the failure, falling back to /proc (which AOK
// serves for the guest) and to a monotonic clock for uptime, so the guest gets
// guest numbers. Failing here also short-circuits the mach_host_self /
// host_statistics64 path in smallclueReadMemStats, which runs only after
// sysctlbyname succeeds and would otherwise report host memory.
int nlibc_sysctl(int *name, unsigned namelen, void *old, size_t *oldlen,
              const void *new, size_t newlen) {
    (void) name; (void) namelen; (void) old; (void) oldlen;
    (void) new; (void) newlen;
    errno = ENOTSUP;
    return -1;
}
// Split by what the key is actually asking about, because two callers inside
// one Rust binary want opposite answers and both are right.
//
//   available_parallelism() asks hw.ncpu to size a thread pool. AOK
//   deliberately reports fewer CPUs than the host has, reserving cores so the
//   emulator does not starve the UI (get_cpu_count, platform/darwin.c). A
//   program that went around that would size itself for the whole machine.
//
//   std_detect asks hw.optional.arm.FEAT_* to decide which instructions it may
//   emit. A native program IS host arm64 code, so the host's answer is the only
//   correct one; a guest notion of CPU features would have it avoid
//   instructions the silicon has, or use ones it does not.
//
// This replaced a blanket ENOTSUP. That was the safe answer while nothing
// called it -- refusing beats answering about the wrong machine -- but it
// stops being safe once a native program asks: Rust's available_parallelism
// falls back to 1 on ENOTSUP, so every Rust program would have run
// single-threaded and looked like an emulator performance problem.
//
// This file is compiled with NATIVE_LIBC_NO_REDIRECT, so the sysctlbyname
// called below is the real one.
int nlibc_sysctlbyname(const char *name, void *old, size_t *oldlen,
                    const void *new, size_t newlen) {
    if (name == NULL) {
        errno = EINVAL;
        return -1;
    }

    bool is_cpu_count =
            strcmp(name, "hw.ncpu") == 0 ||
            strcmp(name, "hw.logicalcpu") == 0 ||
            strcmp(name, "hw.logicalcpu_max") == 0 ||
            strcmp(name, "hw.activecpu") == 0 ||
            strcmp(name, "hw.availcpu") == 0 ||
            strcmp(name, "hw.physicalcpu") == 0 ||
            strcmp(name, "hw.physicalcpu_max") == 0;
    if (!is_cpu_count) {
#if defined(__linux__)
        // No sysctlbyname on Linux, so there is no host answer to pass
        // through. ENOTSUP is the same answer nlibc_sysctl gives, and callers
        // already handle it -- see its comment. Only the CPU-count path below
        // survives here, and that one is portable.
        (void) old; (void) oldlen; (void) new; (void) newlen;
        errno = ENOTSUP;
        return -1;
#else
        return sysctlbyname(name, old, oldlen, (void *) (uintptr_t) new, newlen);
#endif
    }

    // A guest program does not get to change the host's idea of anything.
    if (new != NULL || newlen != 0) {
        errno = EPERM;
        return -1;
    }

    long value = get_cpu_count_allowed();
    if (old == NULL) {
        if (oldlen != NULL)
            *oldlen = sizeof(int);
        return 0;
    }
    if (oldlen == NULL) {
        errno = EFAULT;
        return -1;
    }
    // Callers ask as int or int64; serve the width requested. A short write
    // here is a garbage core count, a long one a buffer overrun.
    if (*oldlen >= sizeof(int64_t)) {
        int64_t v64 = (int64_t) value;
        memcpy(old, &v64, sizeof(v64));
        *oldlen = sizeof(v64);
    } else if (*oldlen >= sizeof(int)) {
        int v32 = (int) value;
        memcpy(old, &v32, sizeof(v32));
        *oldlen = sizeof(v32);
    } else {
        errno = ENOMEM;
        return -1;
    }
    return 0;
}

// uname reported the HOST: Darwin, the Mac's kernel version, the Mac's
// hostname. A guest must see the guest. do_uname is the same source of truth
// the guest's own uname(2) uses, so a native applet and a translated one now
// agree.
int nlibc_uname(struct utsname *buf) {
    NATIVE_FRAME;
    if (buf == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_uts = native_scratch_alloc(sizeof(struct uname));
    if (guest_uts == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_uname, guest_uts);
    if (res < 0)
        return nlibc_fail((int) res);
    struct uname u;
    if (native_scratch_get(&u, guest_uts, sizeof(u)) < 0)
        return nlibc_fail(_EFAULT);
    memset(buf, 0, sizeof(*buf));
    strncpy(buf->sysname, u.system, sizeof(buf->sysname) - 1);
    strncpy(buf->nodename, u.hostname, sizeof(buf->nodename) - 1);
    strncpy(buf->release, u.release, sizeof(buf->release) - 1);
    strncpy(buf->version, u.version, sizeof(buf->version) - 1);
    strncpy(buf->machine, u.arch, sizeof(buf->machine) - 1);
    return 0;
}

// df walks the mount table. On macOS SmallCLUE reaches for getmntinfo, which
// answers about the HOST -- df inside the guest listed the Mac's volumes. The
// traversal itself belongs in fs/mount.c, which owns the locking; doing it
// here held mounts_lock across mount_statfs and hung.
int nlibc_getmntinfo(struct statfs **mntbufp, int flags) {
    (void) flags;
    if (mntbufp == NULL)
        return nlibc_fail(_EFAULT);

    struct mount_info *info = NULL;
    size_t count = 0;
    int err = mount_snapshot(&info, &count);
    if (err < 0)
        return nlibc_fail(err);

    struct statfs *out = calloc(count > 0 ? count : 1, sizeof(*out));
    if (out == NULL) {
        free(info);
        errno = ENOMEM;
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        out[i].f_bsize = (uint32_t) (info[i].statfs.bsize > 0 ? info[i].statfs.bsize : 4096);
        out[i].f_blocks = info[i].statfs.blocks;
        out[i].f_bfree = info[i].statfs.bfree;
        out[i].f_bavail = info[i].statfs.bavail;
        out[i].f_files = info[i].statfs.files;
        out[i].f_ffree = info[i].statfs.ffree;
#if !defined(__linux__)
        // Darwin's struct statfs carries the source, mount point and fs type as
        // strings; Linux's carries none of them -- getmntent(3) is where they
        // live there. Nothing on Linux consumes this, so the numbers are filled
        // in above and the names are simply absent.
        strncpy(out[i].f_mntfromname, info[i].source, sizeof(out[i].f_mntfromname) - 1);
        strncpy(out[i].f_mntonname, info[i].point, sizeof(out[i].f_mntonname) - 1);
        strncpy(out[i].f_fstypename, info[i].type, sizeof(out[i].f_fstypename) - 1);
#endif
    }
    free(info);

    // Freed on the next call: getmntinfo's contract is that the caller never
    // owns the buffer.
    static __thread struct statfs *previous;
    free(previous);
    previous = out;
    *mntbufp = out;
    return (int) count;
}

// ------------------------------------------------------- interruptible waits
//
// A host sleep parks the thread with nothing watching for signals, which is
// the main reason `top` could not be quit: it spends almost all its time in a
// one-second sleep between refreshes, so ^C had nowhere to land. Sleeping in
// short slices with a checkpoint between them makes the wait interruptible.
#define SC_SLEEP_SLICE_NS 50000000L  // 50ms: responsive to a keypress, negligible overhead

// 0 once `req` has gone by. -1 once a handler has run, with what was left in
// *left, as the kernel's nanosleep: a program that sleeps until a handler has
// set its flag used to sleep on to the end.
static int nlibc_sleep_for(struct timespec req, struct timespec *left) {
    struct timespec deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), req);
    unsigned long handlers = nlibc_handlers_run();
    for (;;) {
        native_checkpoint();     // may not return, if the signal is fatal
        *left = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
        if (!timespec_positive(*left)) {
            *left = (struct timespec) {0};
            return 0;
        }
        if (nlibc_handlers_run() != handlers)
            return -1;
        struct timespec slice = *left;
        bool last = slice.tv_sec == 0 && slice.tv_nsec <= SC_SLEEP_SLICE_NS;
        if (!last)
            slice = (struct timespec) {.tv_nsec = SC_SLEEP_SLICE_NS};
        // Asleep to ps, top and the load average, like any other wait.
        bool was_blocked = current != NULL && current->io_block;
        if (current != NULL)
            current->io_block = true;
        if (last)
            host_nanosleep_precise(slice, HOST_TIMER_SLACK_NS);
        else
            nanosleep(&slice, NULL);
        if (current != NULL)
            current->io_block = was_blocked;
    }
}

unsigned int nlibc_sleep(unsigned int seconds) {
    struct timespec left;
    if (nlibc_sleep_for((struct timespec) {.tv_sec = (time_t) seconds}, &left) == 0)
        return 0;
    // Rounded as glibc and Darwin do; never 0, which says it was all slept.
    unsigned int whole = (unsigned int) left.tv_sec + (left.tv_nsec >= 500000000);
    return whole != 0 ? whole : 1;
}

int nlibc_usleep(unsigned int usec) {
    struct timespec left;
    if (nlibc_sleep_for((struct timespec) {.tv_sec = (time_t) (usec / 1000000u),
                .tv_nsec = (long) (usec % 1000000u) * 1000}, &left) == 0)
        return 0;
    errno = EINTR;
    return -1;
}

int nlibc_nanosleep(const struct timespec *req, struct timespec *rem) {
    if (req == NULL || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000) {
        errno = EINVAL;
        return -1;
    }
    struct timespec left;
    int res = nlibc_sleep_for(*req, &left);
    if (rem != NULL)
        *rem = left;
    if (res < 0)
        errno = EINTR;
    return res;
}
