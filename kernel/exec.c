#include "kernel/pid_ns.h"
#include "kernel/user_ns.h"
#include "kernel/signal.h"
#include "task.h"
#include "kernel/foreign_exec.h"
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"
#include "misc.h"
#include "kernel/calls.h"
#include "emu/cpuid.h"
#include "emu/xsave.h"
#include "emu/i386_sreg.h"
#include "kernel/personality.h"
#include "kernel/random.h"
#include "kernel/errno.h"
#include "fs/fd.h"
#include "fs/devices.h"
#include "fs/tty.h"
#include "fs/path.h"
#include "kernel/elf.h"
#include "kernel/native.h"
#include "kernel/native_syscall.h"
#include "kernel/vdso.h"
#include "jit/jit.h"
#include "tools/ptraceomatic-config.h"
#include "util/sync.h"
#include "kernel/binfmt_misc.h"
#include "kernel/xattr.h"
#include "kernel/rseq.h"
#include "kernel/anonfd_ckpt.h"
#include "jit/arm64_mops.h"

// What one execve may carry, counted as Linux 5.10 counts it (fs/exec.c:
// bprm_stack_limits, copy_strings, copy_string_kernel; the numbers are
// include/uapi/linux/binfmts.h's and limits.h's). The argument strings, the
// environment strings, the file name the new image is given, and one pointer
// per argument and variable together may take a quarter of RLIMIT_STACK, but
// never more than 3/4 of _STK_LIM and never less than ARG_MAX; and no one
// string may be longer than MAX_ARG_STRLEN, its NUL included. Past either it
// is E2BIG. See exec_args_check.
//
// This was one fixed 32-page buffer each for argv and envp, so 128 KiB of
// arguments was E2BIG however large the stack limit -- while `getconf ARG_MAX`
// said 2 MiB, which is what xargs and `cp ... *` size their commands to.
#define EXEC_MAX_ARG_STRLEN (32 * PAGE_SIZE)    // MAX_ARG_STRLEN
#define EXEC_MAX_ARG_STRINGS 0x7fffffffu        // MAX_ARG_STRINGS
#define EXEC_ARG_MAX 131072                     // ARG_MAX, the total's floor
#define EXEC_STK_LIM (8 * 1024 * 1024)          // _STK_LIM

struct exec_args {
    // number of arguments
    size_t count;
    // series of count null-terminated strings, plus an extra null for good measure
    const char *args;
};

struct elf_info {
    enum guest_abi abi;
    byte_t bitness;
    uint16_t type;
    uint16_t machine;
    qword_t entry_point;
    qword_t prghead_off;
    uint16_t phent_size;
    uint16_t phent_count;
};

struct elf_prg_info {
    uint32_t type;
    uint32_t flags;
    qword_t offset;
    qword_t vaddr;
    qword_t filesize;
    qword_t memsize;
    qword_t alignment;
};

static inline guest_addr_t align_stack(guest_addr_t sp);
static inline ssize_t user_strlen(guest_addr_t p);
static inline int user_memset(guest_addr_t start, byte_t val, dword_t len);
static inline guest_addr_t copy_string(guest_addr_t sp, const char *string);
static inline guest_addr_t args_copy(guest_addr_t sp, struct exec_args args);
static size_t args_size(struct exec_args args);
static inline size_t args_strings_size(struct exec_args args);
static ssize_t user_read_exec_ptr(guest_addr_t addr, qword_t *ptr_out);
static ssize_t read_execve_user_args(guest_addr_t argv_addr, guest_addr_t envp_addr, ssize_t *argc_out,
        char **argv_out, ssize_t *envc_out, char **envp_out);
static size_t exec_args_limit(void);
static int exec_args_check(const char *filename, struct exec_args argv, struct exec_args envp);
static int read_header(struct fd *fd, struct elf_info *header);
static int read_prg_headers(struct fd *fd, struct elf_info header, struct elf_prg_info **ph_out);
static int load_entry(enum guest_abi abi, struct elf_prg_info ph, guest_addr_t bias, struct fd *fd);
static guest_addr_t find_hole_for_elf(struct elf_info *header, struct elf_prg_info *ph, pages_t headroom);
static int elf_load_addr_candidate(enum guest_abi abi, struct elf_prg_info ph, guest_addr_t bias,
        guest_addr_t *addr_out);
static void amd64_trace_exec_attempt(const char *file, const char *argv);
static void amd64_trace_exec_loader_failure(const char *stage, const char *file, enum guest_abi abi,
        struct elf_prg_info *ph, guest_addr_t bias, struct fd *fd, int err, const char *interp_name);

#include "kernel/exec/load.inc"

#include "kernel/exec/elf_exec.inc"

#include "kernel/exec/args.inc"

#include "kernel/exec/process.inc"

// Natively-implemented programs (/AOK/native/*, kernel/native.h) are dispatched
// here: after the caller's existence and permission checks, so they behave like
// any other executable, but before any ELF parsing, since there is no guest
// image to load. Keyed off the resolved fd rather than a path, so a symlink
// from anywhere in the guest lands here while argv[0] stays whatever the caller
// passed.
//
// Answers _ENOEXEC for anything that is not a native program this build
// carries, which is the same "not my format" every other loader answers, so a
// caller can try it alongside the rest. It never closes `fd`: the caller keeps
// the reference it opened with, exactly as it does across format_exec.
//
// A caller, not just __do_execve. An interpreter named on a #! line is
// executed, and it is executed by the same rules as anything else -- so this
// has to be asked there too. It was not, and the answer was silent: the file
// served at /AOK/native/<name> is a `#!/bin/sh` placeholder (fs/aok.c), so a
// script saying `#!/AOK/native/bash` reached that placeholder, found no loader
// that would take a shell script as an interpreter, and came back ENOEXEC --
// which every shell answers by re-running the script under /bin/sh. Writing
// `#!/AOK/native/bash` and being given dash is the worst available outcome:
// not the program asked for, not the placeholder's diagnostic, no error at all.
static int native_dispatch_exec(struct fd *fd, struct exec_args argv, struct exec_args envp) {
    const char *native_name = aokfs_native_program_name(fd);
    if (native_name == NULL)
        return _ENOEXEC;
    const struct native_program *prog = native_program_lookup(native_name);
    // No match means this build does not carry that program; the caller falls
    // through and runs the /AOK/native stub, which says so out loud.
    if (prog == NULL)
        return _ENOEXEC;

    char **native_argv = exec_args_to_vector(argv);
    char **native_envp = exec_args_to_vector(envp);
    if (native_argv == NULL || native_envp == NULL) {
        free(native_argv);
        free(native_envp);
        return _ENOMEM;
    }
    // Built here, before anything is committed, for the same reason elf_exec
    // builds its new_mm before exec_de_thread: past the commit point a failure
    // has nowhere to go but a dead process.
    struct mm *native_mm = mm_new(current->abi);
    if (native_mm == NULL) {
        free(native_argv);
        free(native_envp);
        return _ENOMEM;
    }
    // /proc/<pid>/exe should name what was exec'd. Inheriting the mm meant it
    // named the PARENT's binary -- /bin/busybox for anything a shell started --
    // which is worse than either the truth or nothing. For a #! script this is
    // the interpreter, which is what Linux records there too.
    native_mm->exefile = fd_retain(fd);
    // Recorded rather than run here. Running a native program never returns, so
    // doing it at this point would strand every buffer the execve syscall still
    // means to free -- including the argv/envp blocks themselves. Instead take
    // a private copy, report success, and let each entry point run it once its
    // own frees are done (see native_exec_run_pending).
    int perr = native_exec_set_pending(prog, (int) argv.count,
            native_argv, native_envp);
    free(native_argv);
    free(native_envp);
    if (perr < 0) {
        mm_release(native_mm);
        return perr;
    }
    // Only once the record is safely taken: everything below commits the exec,
    // and there is no undoing a closed descriptor.
    struct exec_setid setid;
    exec_setid_plan(&setid, prog->setuid_root, 0, false, 0, NULL, 0);
    exec_gain_hide(&setid);
    exec_apply_native_process_state(native_mm);

    // The setuid transition, on the far side of the commit -- which is the
    // only safe side. Applied any earlier, an exec that then FAILED would
    // leave the task holding root, which is the trap the ELF path below
    // spells out at its own set-id block. This is that same transition: uid 0
    // because /AOK is root-owned, so the bit can only ever mean setuid-root.
    //
    // A native program is NOT reached through elf_exec, so there is no aux
    // vector and AT_SECURE has nobody to tell -- the LD_PRELOAD hole that
    // motivated exec_secure cannot exist for compiled-in host code. What DOES
    // carry over is the caller's environment, and sanitising that is the
    // program's own job (kernel/native.h says so where the flag is declared).
    //
    // Planned as the ELF path plans it, so the same rules refuse the
    // privilege: a native sudo run under a tracer that could not have traced
    // root, or with no_new_privs set, runs as its caller. It was root either
    // way. The grant itself is the ELF path's for setuid-root, and for the
    // same reason: a sudo that means to drop to a target uid needs CAP_SETGID
    // and CAP_SETUID still in hand to do it.
    exec_set_dumpable(false, &setid);
    struct cred_change creds;
    cred_change_begin(&creds);
    exec_setid_apply(&setid);
    exec_forget_pdeath(&creds, setid.secure);
    return EXEC_NATIVE_DISPATCHED;
}

// What a traced exec tells its tracer once it has committed: a
// PTRACE_EVENT_EXEC stop if the tracer asked for them, and otherwise, for a
// tracer that did not seize, a SIGTRAP (Linux's ptrace_event). `old_pid` is the
// event's message.
//
// The SIGTRAP is QUEUED, as Linux's send_sig queues it, and not a stop taken
// here: it is delivered on the way out of execve like any other signal, so a
// PTRACE_SYSCALL tracer sees the syscall-exit stop first and the SIGTRAP's
// signal-delivery-stop after it. This used to stop at once, inside the call --
// between execve's entry and exit stops, where no Linux tracer sees it.
// Measured on 6.12: entry, exit, then 0x57f with si_code SI_USER and the
// tracee's own pid, which is what gdb counts one exec by.
//
// A native program is an exec too, and the tracer is told the same thing. It
// was told nothing, so gdb -- which starts a program as `$SHELL -c exec prog`
// and counts one trap per exec -- never saw the shell's when $SHELL was
// /AOK/native/zsh, and gave up with "During startup program exited".
static void exec_report_to_tracer(pid_t_ old_pid) {
    if (!current->ptrace.traced)
        return;
    struct siginfo_ info = {
        .sig = SIGTRAP_,
        .code = SI_USER_,
        .kill.pid = current_pid_shown(current->pid),
        .kill.uid = current->uid,
    };
    if (current->ptrace.options & PTRACE_O_TRACEEXEC_)
        ptrace_event_stop(SIGTRAP_, &info, PTRACE_EVENT_EXEC_, old_pid);
    else if (!current->ptrace.seized)
        send_signal(current, SIGTRAP_, info);
}

// What an exec runs: the file, found the way open_exec says, and the name the
// new image is given for it -- Linux's bprm->filename, which is AT_EXECFN and
// the name a #! or binfmt_misc interpreter is handed to open.
struct exec_file {
    struct fd *at;          // AT_PWD, or execveat's descriptor
    const char *name;       // as spelled; "" under AT_EMPTY_PATH
    int flags;              // AT_EMPTY_PATH_, AT_SYMLINK_NOFOLLOW_
    const char *filename;
    // The name is made up -- "/dev/fd/<n>" or "/dev/fd/<n>/<name>" -- because
    // the file was named through a descriptor; see sys_execveat.
    bool fdpath;
    // ...and that descriptor is close-on-exec. See format_exec.
    bool path_inaccessible;
};

// execve: a name, resolved from the cwd and root, and the same name given to
// the new image.
static struct exec_file exec_file_named(const char *file) {
    return (struct exec_file) {.at = AT_PWD, .name = file, .filename = file};
}

static int __do_execve_body(const struct exec_file *exe, struct exec_args argv, struct exec_args envp,
        struct foreign_exec *foreign);

// The exec, with what a program from another root needed undone if it then
// failed (kernel/foreign_exec.c): a ROOT-mode program's task was chrooted to
// open it, and a failed exec must leave the caller where it was.
static int __do_execve(const struct exec_file *exe, struct exec_args argv, struct exec_args envp) {
    struct foreign_exec foreign = {0};
    int err = __do_execve_body(exe, argv, envp, &foreign);
    if (err < 0)
        foreign_exec_undo(&foreign);
    foreign_exec_done(&foreign);
    return err;
}

static int __do_execve_body(const struct exec_file *exe, struct exec_args argv, struct exec_args envp,
        struct foreign_exec *foreign) {
    const char *file = exe->filename;
    // PTRACE_EVENT_EXEC's message is the pid this task had BEFORE the exec. A
    // thread that is not the leader takes the leader's pid in exec_de_thread,
    // and the tracer needs the old one to tell which of its tasks is gone.
    pid_t_ old_pid = current->pid;

    // An empty argv runs the program with one empty argument, as Linux has
    // since 5.18 (fs/exec.c: "When argv is empty, add an empty string ("") as
    // argv[0] to ensure confused userspace programs that start processing
    // from argv[1] won't end up walking envp"). Measured on 6.12: argc is 1
    // and /proc/<pid>/cmdline is a single NUL. It also keeps every loader
    // below from meeting argv.count == 0 -- the #! path's argv.count - 1
    // would wrap.
    static const char empty_argv[] = {'\0', '\0'};   // "", then the terminator
    if (argv.count == 0)
        argv = (struct exec_args) {.count = 1, .args = empty_argv};

    // Whether the arguments fit the new stack, before the file is so much as
    // looked at (exec_args_check).
    int args_err = exec_args_check(file, argv, envp);
    if (args_err < 0)
        return args_err;

    // open_exec decides what the file IS and whether this caller may execute
    // it before opening it, which is Linux's do_open_execat order. This used
    // to open first and then ask only whether ANY execute bit was set, so a
    // root-owned 0744 binary was executable by every user on the system.
    struct statbuf stat;
    struct fd *fd = open_exec(exe->at, exe->name, exe->flags, &stat);
    // A program inside another root that does not open from here: look again
    // from inside that root (kernel/foreign_exec.c).
    char foreign_root[MAX_PATH];
    const char *foreign_rest = NULL;
    if (IS_ERR(fd) && PTR_ERR(fd) == _ENOENT && exe->at == AT_PWD && exe->name[0] == '/' &&
            foreign_exec_split(exe->name, foreign_root, sizeof(foreign_root), &foreign_rest)) {
        if (foreign_exec_get_mode() == FOREIGN_EXEC_ROOT) {
            if (foreign_exec_enter_root(foreign_root, foreign) == 0) {
                fd = open_exec(AT_PWD, foreign_rest, exe->flags, &stat);
                if (IS_ERR(fd))
                    foreign_exec_undo(foreign);
            }
        } else {
            struct fd *old_root = foreign_exec_lookup_root_begin(foreign_root);
            if (!IS_ERR(old_root)) {
                fd = open_exec(AT_PWD, foreign_rest, exe->flags, &stat);
                foreign_exec_lookup_root_end(old_root);
            }
        }
    }
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);
    int err;

    // comm is the last component of bprm->filename. For a made-up
    // "/dev/fd/<n>" that is a number, which Linux 6.14 stopped using
    // ("exec: fix up /proc/pid/comm in the execveat(AT_EMPTY_PATH) case") in
    // favour of the name of the file itself; so does this.
    char comm_path[MAX_PATH];
    const char *comm_from = file;
    if (exe->fdpath && generic_getpath(fd, comm_path) == 0) {
        // A memfd's path is the way /proc shows it, "/memfd:<name> (deleted)",
        // and the file's own name is "memfd:<name>".
        static const char deleted[] = " (deleted)";
        size_t len = strlen(comm_path);
        if (memfd_fd_is(fd) && len >= sizeof(deleted) - 1 &&
                strcmp(comm_path + len - (sizeof(deleted) - 1), deleted) == 0)
            comm_path[len - (sizeof(deleted) - 1)] = '\0';
        comm_from = comm_path;
    }
    // would_dump(), with the caller's credentials as they are now.
    bool unreadable = access_check(&stat, AC_R) < 0;

    // A native program replaces this image with compiled-in host code, so it
    // is asked about before any loader gets the file. Anything else comes back
    // _ENOEXEC and carries on below.
    err = native_dispatch_exec(fd, argv, envp);
    if (err != _ENOEXEC) {
        fd_close(fd);
        if (err != EXEC_NATIVE_DISPATCHED)
            return err;
        exec_report_to_tracer(old_pid);
        return 0;
    }

    // Decide what the credentials will be once this exec commits, and stage
    // them for the aux vector elf_exec is about to build. The real change
    // stays below, after the image is loaded.
    //
    // For THIS file. If it turns out to be a #! script (or a binfmt_misc
    // format), exec_interpreter plans again for the interpreter, because the
    // credentials Linux applies are the ones of the file it finally loads: a
    // script's own set-id bits and capabilities count for nothing -- we were
    // applying the SCRIPT's bits once, so a root-owned mode-4755 script with a
    // cooperative interpreter handed any local user a root shell -- and its
    // interpreter's count in full (measured: an interpreter with
    // cap_net_bind_service+ep gives it to every script it runs).
    struct exec_setid setid;
    exec_setid_plan_file(&setid, fd, &stat);
    exec_plan_current = &setid;

    err = format_exec(fd, file, argv, envp, 0, exe->path_inaccessible);
    if (err == _ENOEXEC)
        err = shebang_exec(fd, file, argv, envp, 0, exe->path_inaccessible);
    exec_plan_current = NULL;
    exec_plan_error = 0;
    fd_close(fd);
    if (err < 0) {
        amd64_trace_exec_loader_failure("do-execve", file, current->abi, NULL, 0, NULL, err, NULL);
        return err;
    }
    // The interpreter was a native program, so the exec is already committed
    // and everything below has already happened once
    // (exec_apply_native_process_state). Returning here is what the direct
    // native path does a hundred lines up, and this is the same exec -- the
    // tracer's report included.
    if (err == EXEC_NATIVE_DISPATCHED) {
        exec_report_to_tracer(old_pid);
        return 0;
    }

    // The credentials, as planned: the ids, and the capabilities recomputed
    // from the file's own and the ambient set (exec_setid_plan). Nothing
    // survives an ordinary exec but the ambient set -- a process that had
    // lowered its uid while holding capabilities, which is exactly what
    // prctl(PR_SET_KEEPCAPS) plus setresuid is for, does not hand them to
    // whatever it runs next. Measured on 6.12: root exec'ing a set-user-ID
    // binary of uid 1000, traced or not, ran with CapEff 0 and a full CapPrm.
    exec_set_dumpable(unreadable, &setid);
    struct cred_change creds;
    cred_change_begin(&creds);
    exec_setid_apply(&setid);
    exec_forget_pdeath(&creds, setid.secure);

    // save current->comm
    char old_comm[sizeof(current->comm)];
    lock(&current->general_lock, 0);
    strncpy(old_comm, current->comm, sizeof(old_comm));
    old_comm[sizeof(old_comm) - 1] = '\0';
    const char *basename = strrchr(comm_from, '/');
    if (basename == NULL)
        basename = comm_from;
    else
        basename++;
    strncpy(current->comm, basename, sizeof(current->comm));
    current->comm[sizeof(current->comm) - 1] = '\0';
    unlock(&current->general_lock);

    bool force_safe_i386 = current->abi == GUEST_ABI_I386 &&
            i386_force_safe_exec_comm(current->comm);
    current->force_single_step = (current->abi == GUEST_ABI_I386 &&
            i386_single_step_comm_matches(current->comm)) || force_safe_i386;
    current->force_no_jit_cache = (current->abi == GUEST_ABI_I386 &&
            i386_no_cache_comm_matches(current->comm)) || force_safe_i386;
    if (current->force_no_jit_cache) {
        i386_special_trace_reset(current->tgid, current->comm);
    }

    {
        enum { AMD64_EXEC_TRACE_BUDGET = 64 };
        static unsigned amd64_exec_trace_count;
        lock(&current->group->lock, 0);
        struct tty *tty = current->group->tty;
        unlock(&current->group->lock);
        bool trace_exec = current->abi == GUEST_ABI_AMD64 &&
                tty != NULL &&
                (tty->type == TTY_CONSOLE_MAJOR || tty->type == TTY_PSEUDO_SLAVE_MAJOR);
        bool tracked_exec = strstr(file, "rustc") != NULL || strstr(file, "cargo") != NULL;
        bool tracked_lineage = amd64_trace_is_lineage_tgid(current->tgid);
        if ((trace_exec || tracked_exec || tracked_lineage) &&
                amd64_exec_trace_count < AMD64_EXEC_TRACE_BUDGET)
            amd64_exec_trace_count++;
        if (tracked_exec || tracked_lineage)
            amd64_trace_track_exec(current->pid, current->tgid, file);
    }

    update_thread_name();

    // cloexec
    // consider putting this in fd.c?
    fdtable_do_cloexec(current->files);

    // reset signal handlers
    lock(&current->sighand->lock, 0);
    for (int sig = 0; sig < NUM_SIGS; sig++) {
        struct sigaction_ *action = &current->sighand->action[sig];
        if (action->handler != SIG_IGN_)
            action->handler = SIG_DFL_;
    }
    current->altstack = 0;
    current->altstack_size = 0;
    unlock(&current->sighand->lock);
    // And the shim's own copy of the dispositions, for a task whose previous
    // image was a native program. A no-op for every other task, which never
    // allocates one.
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
    vfork_notify(current);

    if (current->ptrace.traced) {
        current->ptrace.syscall = current->cpu.eax;
        current->cpu.eax = 0;
        // Without PTRACE_O_TRACEEXEC, the legacy post-exec SIGTRAP goes only
        // to a tracee that was not seized (Linux's ptrace_event). A seized one
        // got it too, and a tracer that injects what it does not expect
        // killed the program it had just spawned.
        exec_report_to_tracer(old_pid);
    }

    return 0;
}

// Some getty/inittab setups hard-code TERM=vt102 on the boot console and apply it
// with setenv() before exec'ing login, so it can't be corrected through the
// environment we hand the boot command — only here, at exec time. vt102 advertises
// no color at all, so rewrite that single bogus value to screen-256color, matching
// the TERM the app hands its interactive sessions (TerminalViewController.m). Returns
// a malloc'd replacement buffer (caller frees) or NULL when no rewrite is needed,
// keeping the common path allocation-free.
//
// The block is walked by envp.count. It cannot be walked by scanning for the
// terminator: an empty string is a legal entry and looks exactly like the end
// of the list, so a scan stopped at the first one.
static char *exec_fixup_term(struct exec_args envp) {
    const char bogus[] = "TERM=vt102";
    const char fixed[] = "TERM=screen-256color";
    const char *match = NULL;
    const char *e = envp.args;
    for (size_t i = 0; i < envp.count; i++, e += strlen(e) + 1) {
        if (strncmp(e, "TERM=", 5) == 0) {
            // Only the first TERM entry takes effect; stop at it whatever its value.
            if (strcmp(e, bogus) == 0)
                match = e;
            break;
        }
    }
    if (match == NULL)
        return NULL;

    // Every byte of the block, the trailing terminator included.
    size_t envp_len = args_size(envp);
    char *buf = malloc(envp_len + (sizeof(fixed) - sizeof(bogus)));
    if (buf == NULL)
        return NULL; // out of memory: leave the env unchanged rather than fail exec
    size_t prefix = (size_t) (match - envp.args);
    const char *rest = match + sizeof(bogus); // next entry (sizeof includes the NUL)
    size_t rest_len = envp_len - (size_t) (rest - envp.args);
    char *w = buf;
    memcpy(w, envp.args, prefix); w += prefix;
    memcpy(w, fixed, sizeof(fixed)); w += sizeof(fixed);
    memcpy(w, rest, rest_len);
    return buf;
}

// Every exec funnels through here with BOTH counts already known. The packed
// block format ("s1\0s2\0...\0\0") cannot say how many strings it holds when one
// of them is empty, so the count travels beside it -- which is why argc has
// always been a parameter, and why envc has to be one too.
static int do_execve_args(const struct exec_file *exe, struct exec_args argv, struct exec_args envp) {
    char *fixed_env = exec_fixup_term(envp);
    if (fixed_env != NULL)
        envp.args = fixed_env;
    int err = __do_execve(exe, argv, envp);
    free(fixed_env); // NULL-safe: no-op when no rewrite happened
    return err;
}

// For the host's own callers -- app/*.m, kernel/init.c, kernel/native_io.c --
// whose blocks hold no empty string, so recounting one by scanning is safe
// here. A guest can pass one, which is why the execve syscalls below carry
// envc rather than coming through this. native_io.c is the one to watch: it
// packs a char *const[] a native program handed it, so if a native program
// ever passes an empty variable it belongs on the counted path instead --
// native_pack_args already computes the count it would need.
int do_execve(const char *file, size_t argc, const char *argv_p, const char *envp_p) {
    struct exec_args envp = {.args = envp_p};
    for (const char *e = envp_p; *e != '\0'; e += strlen(e) + 1)
        envp.count++;
    struct exec_file exe = exec_file_named(file);
    return do_execve_args(&exe, (struct exec_args) {.count = argc, .args = argv_p}, envp);
}

// A guest's NULL-terminated array of string pointers, packed into a block
// allocated here ("s1\0s2\0...\0", one more NUL ending it) that grows as it
// fills. Each string is held to MAX_ARG_STRLEN with its NUL, as copy_strings
// holds it, and the strings to `cap` bytes in all: past either the exec
// cannot fit (exec_args_check), so reading stops there with E2BIG. *used_out
// is the strings' bytes, the terminator not counted.
//
// A page at a time rather than a byte at a time, and never past the page the
// string ends on, so a string that ends just before an unmapped page reads.
static ssize_t user_read_string_array(guest_addr_t addr, size_t cap, char **buf_out,
        size_t *used_out) {
    size_t guest_ptr_size = task_abi_desc(current).pointer_size;
    size_t alloc = PAGE_SIZE;
    char *buf = malloc(alloc);
    if (buf == NULL)
        return _ENOMEM;
    size_t i = 0;
    size_t p = 0;
    ssize_t err;
    for (;; i++) {
        qword_t str_addr_q;
        err = user_read_exec_ptr(addr + i * guest_ptr_size, &str_addr_q);
        if (err < 0)
            goto fail;
        if (str_addr_q == 0)
            break;
        err = _E2BIG;
        if (i >= EXEC_MAX_ARG_STRINGS)
            goto fail;
        err = _EFAULT;
        if (!guest_abi_addr_valid(current->abi, str_addr_q))
            goto fail;
        guest_addr_t str_addr = str_addr_q;
        size_t str_p = 0;
        for (;;) {
            size_t chunk = PAGE_SIZE - (size_t) ((str_addr + str_p) & (PAGE_SIZE - 1));
            if (chunk > EXEC_MAX_ARG_STRLEN - str_p)
                chunk = EXEC_MAX_ARG_STRLEN - str_p;
            // MAX_ARG_STRLEN bytes and no NUL among them.
            err = _E2BIG;
            if (chunk == 0)
                goto fail;
            if (p + chunk + 1 > alloc) {
                while (p + chunk + 1 > alloc)
                    alloc *= 2;
                char *grown = realloc(buf, alloc);
                err = _ENOMEM;
                if (grown == NULL)
                    goto fail;
                buf = grown;
            }
            err = _EFAULT;
            if (user_read(str_addr + str_p, buf + p, chunk))
                goto fail;
            char *nul = memchr(buf + p, '\0', chunk);
            size_t take = nul != NULL ? (size_t) (nul - (buf + p)) + 1 : chunk;
            str_p += take;
            p += take;
            err = _E2BIG;
            if (p > cap)
                goto fail;
            if (nul != NULL)
                break;
        }
    }
    buf[p] = '\0';
    *buf_out = buf;
    *used_out = p;
    return (ssize_t) i;
fail:
    free(buf);
    return err;
}

static ssize_t user_read_exec_ptr(guest_addr_t addr, qword_t *ptr_out) {
    if (task_is_64bit(current)) {
        qword_t ptr;
        if (user_get(addr, ptr))
            return _EFAULT;
        *ptr_out = ptr;
    } else {
        dword_t ptr;
        if (user_get(addr, ptr))
            return _EFAULT;
        *ptr_out = ptr;
    }
    return 0;
}

ssize_t sys_execve(addr_t filename_addr, addr_t argv_addr, addr_t envp_addr) {
    char filename[MAX_PATH];
    int path_err = user_read_path(filename_addr, filename, sizeof(filename));
    if (path_err)
        return path_err;

    ssize_t argc;
    ssize_t envc;
    char *argv = NULL;
    char *envp = NULL;
    ssize_t err = read_execve_user_args(argv_addr, envp_addr, &argc, &argv, &envc, &envp);
    if (err < 0)
        return err;

    STRACE("execve(\"%.1000s\", {", filename);
    const char *args = argv;
    for (ssize_t i = 0; i < argc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("}, {");
    args = envp;
    for (ssize_t i = 0; i < envc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("})");

    amd64_trace_exec_attempt(filename, argv);
    struct exec_file exe = exec_file_named(filename);
    err = do_execve_args(&exe, (struct exec_args) {.count = (size_t) argc, .args = argv},
            (struct exec_args) {.count = (size_t) envc, .args = envp});

    free(envp);
    free(argv);
    // After the frees: a native program recorded by __do_execve runs here and
    // does not return (kernel/native.h).
    native_exec_run_pending();
    return err;
}

ssize_t sys_execve_guest(guest_addr_t filename_addr, guest_addr_t argv_addr, guest_addr_t envp_addr) {
    char filename[MAX_PATH];
    int path_err = user_read_path(filename_addr, filename, sizeof(filename));
    if (path_err)
        return path_err;

    ssize_t argc;
    ssize_t envc;
    char *argv = NULL;
    char *envp = NULL;
    ssize_t err = read_execve_user_args(argv_addr, envp_addr, &argc, &argv, &envc, &envp);
    if (err < 0)
        return err;

    STRACE("execve(\"%.1000s\", {", filename);
    const char *args = argv;
    for (ssize_t i = 0; i < argc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("}, {");
    args = envp;
    for (ssize_t i = 0; i < envc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("})");

    amd64_trace_exec_attempt(filename, argv);
    struct exec_file exe = exec_file_named(filename);
    err = do_execve_args(&exe, (struct exec_args) {.count = (size_t) argc, .args = argv},
            (struct exec_args) {.count = (size_t) envc, .args = envp});

    free(envp);
    free(argv);
    // After the frees: a native program recorded by __do_execve runs here and
    // does not return (kernel/native.h).
    native_exec_run_pending();
    return err;
}

// execveat's file, and its name for it, as Linux's alloc_bprm chooses: the
// name itself for AT_FDCWD or an absolute name, and otherwise "/dev/fd/<n>"
// or "/dev/fd/<n>/<name>". That made-up name is what AT_EXECFN says and what
// a #! interpreter is handed to open, and it reaches the file for as long as
// the descriptor is open -- a path of the descriptor would not, from a
// chroot, where it carries the chroot's prefix, or from anywhere when the
// file is in a mount `umount -l` detached, where it is a staging point no
// process may walk into or be shown. A close-on-exec descriptor is gone by
// the time an interpreter would open it: path_inaccessible.
//
// Holds a reference to the descriptor, dropped by exec_file_release, so a
// sibling thread's close cannot free it under the exec.
static int exec_file_at(struct exec_file *exe, fd_t dirfd, const char *name, int flags,
        char *fdpath, size_t fdpath_size) {
    // getname_flags(): an empty name is ENOENT unless AT_EMPTY_PATH says it
    // means the descriptor.
    if (name[0] == '\0' && !(flags & AT_EMPTY_PATH_))
        return _ENOENT;
    *exe = (struct exec_file) {.at = AT_PWD, .name = name, .flags = flags, .filename = name};
    if (dirfd == AT_FDCWD_ || name[0] == '/')
        return 0;
    struct fdtable *table = current->files;
    lock(&table->lock, 0);
    struct fd *at = fdtable_get(table, dirfd);
    if (at != NULL) {
        fd_retain(at);
        exe->path_inaccessible = bit_test(dirfd, table->cloexec);
    }
    unlock(&table->lock);
    if (at == NULL)
        return _EBADF;
    exe->at = at;
    exe->fdpath = true;
    if (name[0] == '\0')
        snprintf(fdpath, fdpath_size, "/dev/fd/%d", dirfd);
    else
        snprintf(fdpath, fdpath_size, "/dev/fd/%d/%s", dirfd, name);
    exe->filename = fdpath;
    return 0;
}

static void exec_file_release(struct exec_file *exe) {
    if (exe->at != AT_PWD)
        fd_close(exe->at);
}

ssize_t sys_execveat(fd_t dirfd, addr_t filename_addr, addr_t argv_addr, addr_t envp_addr, int_t flags) {
    if (flags & ~(AT_EMPTY_PATH_ | AT_SYMLINK_NOFOLLOW_)) {
        if (current != NULL && current->abi == GUEST_ABI_AMD64 && amd64_trace_is_lineage_tgid(current->tgid))
            printk("amd64 execveat invalid flags: pid=%d tgid=%d comm=%s flags=%#x dirfd=%d guest=0\n",
                   current->pid, current->tgid, current->comm, flags, dirfd);
        return _EINVAL;
    }

    char filename[MAX_PATH] = "";
    if (filename_addr != 0) {
        int path_err = user_read_path(filename_addr, filename, sizeof(filename));
        if (path_err)
            return path_err;
    }

    ssize_t argc;
    ssize_t envc;
    char *argv = NULL;
    char *envp = NULL;
    ssize_t err = read_execve_user_args(argv_addr, envp_addr, &argc, &argv, &envc, &envp);
    if (err < 0)
        return err;

    char fdpath[MAX_PATH + 32];
    struct exec_file exe;
    err = exec_file_at(&exe, dirfd, filename, flags, fdpath, sizeof(fdpath));
    if (err < 0)
        goto out_free_args;

    STRACE("execveat(%d, \"%s\", ..., %#x)", dirfd, filename, flags);
    amd64_trace_exec_attempt(exe.filename, argv);
    err = do_execve_args(&exe, (struct exec_args) {.count = (size_t) argc, .args = argv},
            (struct exec_args) {.count = (size_t) envc, .args = envp});
    exec_file_release(&exe);

out_free_args:
    free(envp);
    free(argv);
    // After the frees: a native program recorded by __do_execve runs here and
    // does not return (kernel/native.h).
    native_exec_run_pending();
    return err;
}

ssize_t sys_execveat_guest(fd_t dirfd, guest_addr_t filename_addr, guest_addr_t argv_addr, guest_addr_t envp_addr, int_t flags) {
    if (flags & ~(AT_EMPTY_PATH_ | AT_SYMLINK_NOFOLLOW_)) {
        if (current != NULL && current->abi == GUEST_ABI_AMD64 && amd64_trace_is_lineage_tgid(current->tgid))
            printk("amd64 execveat invalid flags: pid=%d tgid=%d comm=%s flags=%#x dirfd=%d guest=1\n",
                   current->pid, current->tgid, current->comm, flags, dirfd);
        return _EINVAL;
    }

    char filename[MAX_PATH] = "";
    if (filename_addr != 0) {
        int path_err = user_read_path(filename_addr, filename, sizeof(filename));
        if (path_err)
            return path_err;
    }

    ssize_t argc;
    ssize_t envc;
    char *argv = NULL;
    char *envp = NULL;
    ssize_t err = read_execve_user_args(argv_addr, envp_addr, &argc, &argv, &envc, &envp);
    if (err < 0)
        return err;

    char fdpath[MAX_PATH + 32];
    struct exec_file exe;
    err = exec_file_at(&exe, dirfd, filename, flags, fdpath, sizeof(fdpath));
    if (err < 0)
        goto out_free_args;

    STRACE("execveat(%d, \"%.1000s\", {", dirfd, filename);
    const char *args = argv;
    for (ssize_t i = 0; i < argc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("}, {");
    args = envp;
    for (ssize_t i = 0; i < envc; i++, args += strlen(args) + 1)
        STRACE("\"%.1000s\", ", args);
    STRACE("}, %d)", flags);

    amd64_trace_exec_attempt(exe.filename, argv);
    err = do_execve_args(&exe, (struct exec_args) {.count = (size_t) argc, .args = argv},
            (struct exec_args) {.count = (size_t) envc, .args = envp});
    exec_file_release(&exe);

out_free_args:
    free(envp);
    free(argv);
    // After the frees: a native program recorded by __do_execve runs here and
    // does not return (kernel/native.h).
    native_exec_run_pending();
    return err;
}

// The strings are read to the most an exec could take (exec_args_limit), argv
// and envp together; the exact sum, with the file name and the pointers, is
// exec_args_check's, once the file name is known.
static ssize_t read_execve_user_args(guest_addr_t argv_addr, guest_addr_t envp_addr, ssize_t *argc_out,
        char **argv_out, ssize_t *envc_out, char **envp_out) {
    size_t cap = exec_args_limit();
    char *argv = NULL;
    size_t argv_used = 0;
    ssize_t argc = 0;
    if (argv_addr != 0) {
        argc = user_read_string_array(argv_addr, cap, &argv, &argv_used);
        if (argc < 0)
            return argc;
    } else {
        // A NULL argv is an empty one, as Linux's count() has it (not
        // EFAULT); the exec then runs it as {""}, like any empty argv.
        argv = malloc(2);
        if (argv == NULL)
            return _ENOMEM;
        argv[0] = argv[1] = '\0';
    }

    char *envp = NULL;
    ssize_t envc = 0;
    if (envp_addr != 0) {
        size_t envp_used = 0;
        envc = user_read_string_array(envp_addr, cap - argv_used, &envp, &envp_used);
        if (envc < 0) {
            free(argv);
            return envc;
        }
    } else {
        // Do not take advantage of this nonstandard and nonportable misfeature!
        // - Michael Kerrisk, execve(2)
        envp = malloc(2);
        if (envp == NULL) {
            free(argv);
            return _ENOMEM;
        }
        envp[0] = envp[1] = '\0';
    }

    *argc_out = argc;
    *argv_out = argv;
    *envc_out = envc;
    *envp_out = envp;
    return 0;
}
