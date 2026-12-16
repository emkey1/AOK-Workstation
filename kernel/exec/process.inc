// Part of kernel/exec.c, which #includes it here: what execve does to the process -- native programs' state, set-id, dumpable.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// Everything execve does to the PROCESS once a native program is committed to.
// The image half has no work -- there is no ELF to load -- but a process is
// more than its image, and each of these was missing for native programs until
// something noticed out loud.
//
// new_mm is the address space the program will run in, already built by the
// caller so that an out-of-memory failure can still be reported as one.
static void exec_apply_native_process_state(struct mm *new_mm) {
    // Every other thread of the process dies here, as it does for an ELF exec
    // (exec_de_thread, and Linux's de_thread). Skipping it left siblings
    // running the old image -- which was survivable only for as long as they
    // went on sharing the exec'ing thread's address space. They do not any
    // more: the swap below would leave one thread group straddling two address
    // spaces, which is not a state a thread group can be in.
    exec_de_thread();

    // The new image gets a new address space, exactly as an ELF one does.
    //
    // This was missing entirely, and the effect was that a native program ran
    // in whatever space it inherited: `/AOK/native/zsh` kept /bin/busybox and
    // the musl loader mapped for its whole run, holding the memory of a program
    // that had already been replaced. That is the ordinary read of the bug. The
    // sharper one is vfork: the parent resumes at vfork_notify below, and until
    // the swap it resumed into an address space its child was still writing
    // guest scratch into (kernel/native_syscall.h).
    //
    // Empty rather than absent. A native program is host code, but it reaches
    // the kernel through the same syscalls a guest does, and those take guest
    // addresses -- so it needs somewhere in the guest to marshal through. What
    // it does not need is anything that was there before.
    //
    // This thread's own scratch goes back to the OLD space first, while it is
    // still the space that address means something in.
    native_arena_release();
    rseq_exec(current);
    // general_lock protects current->mm against a concurrent procfs read, the
    // same way elf_exec's swap does.
    lock(&current->general_lock, 0);
    struct mm *old_mm = current->mm;
    task_set_mm(current, new_mm);
    unlock(&current->general_lock);
    if (old_mm != NULL)
        mm_release(old_mm);

    // cloexec: the trigger above, and the reason this function exists.
    fdtable_do_cloexec(current->files);

    // Caught signals go back to default across an exec; ignored ones stay
    // ignored. Skipping this left a native program running with the previous
    // program's handler addresses -- which, since no image was loaded over it,
    // still pointed into code that is no longer what is executing.
    lock(&current->sighand->lock, 0);
    for (int sig = 0; sig < NUM_SIGS; sig++) {
        struct sigaction_ *action = &current->sighand->action[sig];
        if (action->handler != SIG_IGN_)
            action->handler = SIG_DFL_;
    }
    current->altstack = 0;
    current->altstack_size = 0;
    unlock(&current->sighand->lock);
    // The shim keeps native code's own view of the dispositions beside the
    // guest table (kernel/native_libc.c). Resetting one and not the other
    // would leave the two disagreeing.
    native_sigtable_discard(current);
    exec_discard_posix_timers();

    // Linux clears the membarrier registration on exec (membarrier_exec_mmap):
    // the new image has not asked for expedited barriers and must find out it
    // needs to register, via the EPERM, exactly as a fresh process would.
    lock(&current->group->lock, 0);
    current->group->membarrier_private_expedited = false;
    unlock(&current->group->lock);

    current->did_exec = true;
    current->exec_gen++;
    current->keepcaps = false;
    // A vfork parent is released by its child's exec, not by its exit. Without
    // this it stayed blocked for the native program's whole run -- which is
    // how glibc's posix_spawn waits, so it is not an exotic path.
    vfork_notify(current);
}

// What an exec does to the effective ids, and to the capabilities that go with
// them: decided before the image is loaded, because the aux vector elf_exec
// builds has to describe it, and applied only once the exec can no longer
// fail. Applied any earlier, a FAILED exec would leave the caller holding the
// privilege of a program that never ran.
//
// The capability half is Linux's cap_bprm_creds_from_file, whole:
//
//   pP' = (fP & bounding) | (fI & pI) | pA'     pA' = 0 if the file is set-id
//   pE' = fE ? pP' : pA'                              or has capabilities
//
// where fP, fI and fE are the file's capabilities (security.capability) --
// with root's shortcut on top: an exec that leaves the real or the effective
// uid 0 gets pP' = bounding | pI, and pE' = pP' when the effective one is 0
// (handle_privileged_root). The only exception is a setuid-root file that has
// capabilities of its own run by someone else: it gets only those, as Linux
// does (with its "has both setuid-root and effective capabilities" warning).
// Before file capabilities existed here this was a special case -- the
// setuid-root grant of everything, and a collapse to the ambient set for
// everyone else -- which the formula above reduces to when a file has none.
struct exec_setid {
    uid_t_ euid;
    uid_t_ egid;
    // AT_SECURE: Linux's secureexec. Set when the exec leaves the effective
    // ids other than the real ones (its is_setid) -- whether a set-id bit did
    // that or the process was already running that way -- and, for a caller
    // whose real uid is not root, when the file's effective bit is set or the
    // permitted set comes out wider than the ambient one: the exec gained
    // capabilities.
    //
    // It used to be "the file has a set-id bit". That marked a root running a
    // setuid-root program, or anyone running a setuid program of their own,
    // as gaining privilege they already had. And it marked as ordinary a
    // process whose effective uid was not its real one -- a setuid program's
    // child, a daemon between seteuid calls -- so its loader honoured
    // LD_PRELOAD from an environment its real user controls. Measured on
    // Linux 6.12 (camd, root): after setresuid(-1, 1000, -1), or
    // setresgid(-1, 1234, -1), a plain exec has AT_SECURE 1; a root exec of a
    // setuid-root binary has 0.
    //
    // Decided BEFORE the downgrade below, as Linux decides it, so an exec that
    // was refused its privilege is still a secure one: measured on 6.12, a
    // traced exec of a set-group-ID binary runs with the real gid and
    // AT_SECURE 1, AT_EGID showing the gid it really got. Likewise an exec of
    // a file with capabilities under no_new_privs: nothing is gained, and it
    // is still secure (tests/manual/file_caps_exec.c).
    bool secure;
    // The permitted, effective and ambient sets the new image starts with.
    // The inheritable and bounding sets pass through unchanged.
    dword_t prm[2], eff[2], amb[2];
    // A refusal: the file's effective bit asks for a capability this exec
    // cannot grant -- one outside the bounding set -- which is EPERM rather
    // than a program run without it; or its capability attribute is not a
    // valid one of any revision (EINVAL). Raised by the loader that takes the
    // file (elf_exec), so a #! script's own attribute never refuses anything.
    int error;
};

// Whether this exec must not gain privilege: the conditions Linux's
// check_unsafe_exec records, as cap_bprm_creds_from_file weighs them.
//
// A traced process, unless whoever made the ptrace link could have traced
// anything anyway (ptracer_capable, which asks for CAP_SYS_PTRACE). Otherwise a
// debugger any user can run would be a way to run a setuid-root program with
// its memory and registers in that user's hands: strace or gdb on sudo, by
// its own unprivileged user, ran sudo as root. And no_new_privs, which is what
// the flag is for.
//
// Not modelled: Linux's third condition, a filesystem context shared with a
// process outside this one (clone with CLONE_FS but not CLONE_THREAD).
static bool exec_gain_unsafe(void) {
    if (current->no_new_privs)
        return true;
    lock(&current->ptrace.lock, 0);
    bool unsafe = current->ptrace.traced && !current->ptrace_link_capable;
    unlock(&current->ptrace.lock);
    return unsafe;
}

// Linux's bprm_fill_uid and cap_bprm_creds_from_file, for a file whose set-id
// bits (already stripped for a nosuid mount) are `setuid` with owner `owner`
// and `setgid` with group `group`, and whose capabilities are `caps` -- NULL
// for none. `caps_error` is a refusal from reading them (EINVAL for a
// malformed attribute), which this plan then carries.
static void exec_setid_plan(struct exec_setid *plan, bool setuid, uid_t_ owner,
        bool setgid, uid_t_ group, const struct file_caps *caps, int caps_error) {
    // In a user namespace: "root" is the id that is 0 there; and the set-id
    // bits count only when the namespace maps the file's owner and group both
    // (bprm_fill_uid), so a setuid-root program run in a sandbox is an
    // ordinary one. A file's capabilities are granted there as anywhere --
    // they are capabilities in the namespace, like every other the task
    // holds -- when they were written for its root or one above it
    // (kernel/xattr.c, read_file_caps).
    const uid_t_ root = task_root_kuid(current);
    if (current->user_ns != NULL) {
        if (user_ns_from_kuid(current->user_ns, owner) == USER_NS_INVALID_ID ||
                user_ns_from_kgid(current->user_ns, group) == USER_NS_INVALID_ID)
            setuid = setgid = false;
    }
    *plan = (struct exec_setid) {.euid = current->euid, .egid = current->egid,
            .error = caps_error};
    // no_new_privs: the set-id bits are not even looked at.
    if (!current->no_new_privs) {
        if (setuid)
            plan->euid = owner;
        if (setgid)
            plan->egid = group;
    }
    // Against the REAL ids: Linux's __is_setuid compares the new effective
    // uid with the old real one.
    bool is_setid = plan->euid != current->uid || plan->egid != current->gid;

    // pP' = (fP & bounding) | (fI & pI), for the file's capabilities.
    dword_t prm[2] = {0, 0};
    bool effective = false;
    if (caps != NULL) {
        effective = caps->effective;
        for (int i = 0; i < 2; i++)
            prm[i] = (caps->permitted[i] & current->cap_bounding[i]) |
                    (caps->inheritable[i] & current->cap_inheritable[i]);
        // A program that says it needs these to run (fE) is refused rather
        // than started without them. Measured on 6.12: CAP_NET_BIND_SERVICE
        // dropped from the bounding set, a +ep file of it fails with EPERM,
        // and a +p one runs without it.
        if (effective && ((caps->permitted[0] & ~prm[0]) || (caps->permitted[1] & ~prm[1])))
            plan->error = _EPERM;
    }

    // Root's capabilities, whatever the file says -- except for a setuid-root
    // file with capabilities of its own, run by someone else, which gets only
    // those (Linux's handle_privileged_root).
    //
    // And except under SECBIT_NOROOT, which is the request that uid 0 be given
    // nothing for being uid 0 (Linux's root_privileged): then only the file's
    // own capabilities and the ambient set count. Measured on 6.12: root of a
    // user namespace, NOROOT set, plain exec -- effective and permitted 0.
    if (!(current->securebits & SECBIT_NOROOT_) &&
            !(caps != NULL && current->uid != root && plan->euid == root)) {
        if (plan->euid == root || current->uid == root) {
            prm[0] = current->cap_bounding[0] | current->cap_inheritable[0];
            prm[1] = current->cap_bounding[1] | current->cap_inheritable[1];
        }
        if (plan->euid == root)
            effective = true;
    }

    // The downgrade, which Linux applies to an exec that would change the
    // effective ids or give capabilities the caller does not have (its
    // __cap_gained). The ids go back to the real ones -- unless the caller
    // could have set any ids it liked anyway (CAP_SETUID), which
    // no_new_privs does not allow for -- and the capabilities stay within what
    // the caller already had.
    //
    // Nothing looked at any of this, so a traced exec took everything the
    // file offered. Measured on Linux 6.12, as uid 1000 with a setgid binary
    // of one of its supplementary groups: untraced it runs with that egid;
    // traced -- PTRACE_TRACEME, a parent's SEIZE or ATTACH, or a fork the
    // tracer followed -- with egid 1000; traced and detached again before the
    // exec, with the group's. CAP_SYS_PTRACE and CAP_SETUID are asked as
    // current_capable asks everything, so root counts as holding both.
    //
    // "Gained" is against the caller's own permitted set: under no_new_privs a
    // caller already holding a file's capabilities keeps them (measured).
    bool gains_caps = (prm[0] & ~current->cap_permitted[0]) != 0 ||
            (prm[1] & ~current->cap_permitted[1]) != 0;
    if ((is_setid || gains_caps) && exec_gain_unsafe()) {
        if (current->no_new_privs || !ns_capable(current_user_ns(), CAP_SETUID_)) {
            plan->euid = current->uid;
            plan->egid = current->gid;
        }
        prm[0] &= current->cap_permitted[0];
        prm[1] &= current->cap_permitted[1];
    }

    // The ambient set survives an ordinary exec -- that is what it is for --
    // but not one that is set-id or brings capabilities of its own.
    for (int i = 0; i < 2; i++) {
        plan->amb[i] = (caps != NULL || is_setid) ? 0 : current->cap_ambient[i];
        plan->prm[i] = prm[i] | plan->amb[i];
        plan->eff[i] = effective ? plan->prm[i] : plan->amb[i];
    }

    plan->secure = is_setid || (current->uid != root &&
            (effective || (plan->prm[0] & ~plan->amb[0]) != 0 ||
             (plan->prm[1] & ~plan->amb[1]) != 0));
}

// Hands the planned ids to the aux vector elf_exec is about to build. musl and
// glibc both decide a process is secure-execution from AT_SECURE, and musl
// additionally from AT_UID == AT_EUID && AT_GID == AT_EGID -- all four were
// hardcoded 0, so a setuid-root binary looked like an ordinary one and
// honoured LD_PRELOAD, giving any local user root.
static void exec_setid_stage(const struct exec_setid *plan) {
    // (As the program's user namespace names them: it compares these with
    // what getuid() tells it.)
    current->exec_auxv_uid = current_uid_shown(current->uid);
    current->exec_auxv_gid = current_gid_shown(current->gid);
    current->exec_auxv_euid = current_uid_shown(plan->euid);
    current->exec_auxv_egid = current_gid_shown(plan->egid);
    current->exec_secure = plan->secure;
    exec_plan_error = plan->error;
}

// Plan for the file an exec is about to load, from its stat and its
// capabilities -- which a nosuid mount's files do not have, as they have no
// set-id bits (open_exec strips those from the stat already).
static void exec_setid_plan_file(struct exec_setid *plan, struct fd *fd,
        const struct statbuf *stat) {
    struct file_caps caps;
    int caps_err = _ENODATA;
    if (!(fd->mount_flags & MS_NOSUID_))
        caps_err = xattr_exec_file_caps(fd, &caps);
    // A set-group-ID bit counts only with group execute beside it: without
    // S_IXGRP it is the old mandatory-locking marker, and Linux's bprm_fill_uid
    // ignores it. Measured on 6.12: a mode-2745 file of another group ran
    // with the caller's egid and AT_SECURE 0; AOK gave it the file's group.
    bool setgid = (stat->mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP);
    exec_setid_plan(plan, stat->mode & S_ISUID, stat->uid, setgid, stat->gid,
            caps_err == 0 ? &caps : NULL, caps_err == _ENODATA || caps_err == 0 ? 0 : caps_err);
    exec_setid_stage(plan);
}

// What every exec does to the saved and filesystem ids, set-id or not, once
// the effective ones are settled: they take the effective ones. POSIX's "the
// effective user ID of the new process image shall be saved (as the saved
// set-user-ID)", and Linux's cap_bprm_creds_from_file, "new->suid =
// new->fsuid = new->euid" with the same for the gids.
//
// Only a set-id exec did it here. So a program that lowered its effective uid
// and kept root as its saved one -- a setuid-root program's
// seteuid(getuid()) before it runs a helper -- handed the saved root to what it
// exec'd, which could take it back with setuid(0); and a filesystem id set
// with setfsuid outlived the program that set it. Measured on Linux 6.12: a
// plain exec after setresuid(-1, -1, 1000) leaves the saved uid 0, one after
// setfsuid(1000) leaves the filesystem uid 0, and the same for the gids.
static void exec_reset_saved_ids(void) {
    current->suid = current->fsuid = current->euid;
    current->sgid = current->fsgid = current->egid;
}

// Does the plan leave the process with ids or capabilities it does not have
// now -- what makes commit_creds turn dumpable off.
static bool exec_plan_gains(const struct exec_setid *plan) {
    return plan->euid != current->euid || plan->egid != current->egid ||
        (plan->prm[0] & ~current->cap_permitted[0]) != 0 ||
        (plan->prm[1] & ~current->cap_permitted[1]) != 0;
}

// The new image goes in before the credentials it was planned for
// (task_set_mm, then exec_setid_apply once nothing can fail), and in between
// the process is its old user's to inspect by every rule that reads ids: the
// memory map of a set-id program, stack and loader addresses included, was
// there for /proc/<pid>/maps to show. Linux holds exec_update_lock across
// the two and makes every such reader wait. Here the process stops being
// inspectable first: undumpable from just before the swap, which is what it
// is about to be for good (cred_change_commit). Called at the point of no
// return, with the plan for the file being loaded; NULL plans nothing.
static void exec_gain_hide(const struct exec_setid *plan) {
    if (plan != NULL && exec_plan_gains(plan))
        atomic_store(&current->group->undumpable, true);
}

// The credential change exec_setid_plan decided on, made once the exec is
// committed.
static void exec_setid_apply(const struct exec_setid *plan) {
    current->euid = plan->euid;
    current->egid = plan->egid;
    for (int i = 0; i < 2; i++) {
        current->cap_permitted[i] = plan->prm[i];
        current->cap_effective[i] = plan->eff[i];
        current->cap_ambient[i] = plan->amb[i];
    }
    exec_reset_saved_ids();
}

// The parent-death signal (PR_SET_PDEATHSIG) does not outlive an exec that
// changes who the process is. Linux forgets it twice over: begin_new_exec for
// a secure exec ("Make sure parent cannot signal privileged process") --
// struct exec_setid's `secure`, handed in here -- and commit_creds for a
// change of the effective or filesystem ids, the reset above included, or
// growth in the permitted capabilities (cred_change_commit). Any other exec
// keeps it. Measured on Linux 6.12: a set-group-ID binary of another group, a
// set-user-ID binary of another user, and a plain exec after setfsuid or
// setresuid(-1, 1000, -1) forget it; a root's exec of a setuid-root binary, a
// set-user-ID binary of the caller's own, and a plain exec after
// setresuid(-1, -1, 1000) keep it. A traced exec of a set-group-ID binary of
// another group forgets it too: it is secure although the downgrade left the
// ids as they were.
static void exec_forget_pdeath(const struct cred_change *before, bool secure) {
    if (secure)
        current->pdeath_signal = 0;
    cred_change_commit(before);
}

// Linux's begin_new_exec: the new image is dumpable -- inspectable by its own
// user through ptrace and /proc (task_ptrace_may_access) -- unless the caller
// was already running with euid != uid or egid != gid, or could not read the
// file it ran (would_dump: an execute-only binary must not be read back out
// of memory). Asked of the credentials before the exec changes them, as Linux
// asks, and followed by cred_change_commit, which makes it undumpable as well
// when the exec changes the effective or filesystem ids -- a setuid program.
//
// `plan`: an exec that gains ids or capabilities stays undumpable through
// here, as exec_gain_hide left it, rather than becoming readable for the
// instant before its credentials change.
static void exec_set_dumpable(bool unreadable, const struct exec_setid *plan) {
    bool undumpable = unreadable ||
            current->euid != current->uid || current->egid != current->gid ||
            exec_plan_gains(plan);
    atomic_store(&current->group->undumpable, undumpable);
}
