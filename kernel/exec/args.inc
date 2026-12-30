// Part of kernel/exec.c, which #includes it here: argument vectors, binfmt_misc, and #! scripts.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// exec_args packs its strings back to back; natively-implemented programs
// (kernel/native.h) are ordinary C and want the argv/envp shape. The pointers
// alias the caller's block rather than copying it, so the vector is only valid
// for as long as that block is.
static char **exec_args_to_vector(struct exec_args args) {
    char **vec = malloc((args.count + 1) * sizeof(*vec));
    if (vec == NULL)
        return NULL;
    const char *p = args.args;
    for (size_t i = 0; i < args.count; i++) {
        vec[i] = (char *) p;
        p += strlen(p) + 1;
    }
    vec[args.count] = NULL;
    return vec;
}

static size_t args_size(struct exec_args args) {
    const char *args_end = args.args;
    for (size_t i = 0; i < args.count; i++) {
        args_end += strlen(args_end) + 1;
    }
    // don't forget the very last null terminator
    assert(args_end[0] == '\0');
    args_end++;
    return args_end - args.args;
}

static inline guest_addr_t align_stack(guest_addr_t sp) {
    return sp &~ 0xf;
}

static inline guest_addr_t copy_string(guest_addr_t sp, const char *string) {
    sp -= strlen(string) + 1;
    if (user_write_string(sp, string))
        return 0;
    return sp;
}

// The block's strings, each with its NUL, without the list terminator after
// the last one: args_size() less that one byte.
static inline size_t args_strings_size(struct exec_args args) {
    return args_size(args) - 1;
}

// How many bytes of argument strings the image an exec is building may hold:
// what exec_args_check left once the file name, the environment and the
// pointers were paid for. A #! line or a binfmt_misc registration rewrites
// argv, and Linux checks each string it pushes against the same bprm->argmin,
// which bprm_stack_limits fixed from the ORIGINAL argc and envc -- a dropped
// argv[0] gives its bytes back, and the pointers of the strings added are not
// charged. So the argv a rewrite builds may take this many bytes, at every
// level of the chain alike.
static _Thread_local size_t exec_argv_room;

// bprm_stack_limits: a quarter of the stack limit, at most 3/4 of _STK_LIM, at
// least ARG_MAX. The limit is the one in force at the exec (bprm->rlim_stack,
// the caller's).
static size_t exec_args_limit(void) {
    rlim_t_ stack = rlimit(RLIMIT_STACK_);
    rlim_t_ limit = EXEC_STK_LIM / 4 * 3;
    if (stack / 4 < limit)
        limit = stack / 4;
    if (limit < EXEC_ARG_MAX)
        limit = EXEC_ARG_MAX;
    return (size_t) limit;
}

// The bytes a block's strings take on the new stack (args_strings_size), or
// SIZE_MAX when any one of them is longer than MAX_ARG_STRLEN.
static size_t exec_args_measure(struct exec_args args) {
    const char *p = args.args;
    for (size_t i = 0; i < args.count; i++) {
        size_t len = strlen(p) + 1;
        if (len > EXEC_MAX_ARG_STRLEN)
            return SIZE_MAX;
        p += len;
    }
    return (size_t) (p - args.args);
}

// Whether an exec of these arguments fits, by Linux's arithmetic. The pointers
// are paid for first, (argc + envc) of them at the kernel's pointer size -- 8
// on the 64-bit kernels AOK presents to its 64-bit guests, 4 on the i686 one
// its i386 guests are shown -- and then each string as copy_string_kernel and
// copy_strings push it: the file name (bprm->filename, which tops the new
// stack as AT_EXECFN's string), the environment, the arguments. 5.10 counts
// argc as given; since 5.18 an empty argv counts as one pointer and one empty
// string, and since AOK runs an empty argv as {""} the way 5.18 does, the
// caller has made that substitution and the count follows it.
//
// And a second bound, which only a stack limit under 512 KiB reaches: the
// strings are copied into the new stack's mapping as they are counted, from a
// pointer's width below its top (bprm->p), and each page that takes is stack
// growth, which acct_stack_growth refuses past RLIMIT_STACK -- get_arg_page
// fails and copy_strings answers E2BIG. So the pages the strings reach may not
// add up to more than the stack limit, ARG_MAX's floor notwithstanding.
// Measured on 6.12 (5.10 has the same path): at a 64 KiB limit, 65528 bytes of
// strings with a 64-bit kernel exec, 65529 are E2BIG. A command that fits so
// tightly leaves the program no stack and Linux kills it a moment later, as
// AOK does (elf_exec's stack writes fault past the bound); the point is the
// E2BIG one byte further, which AOK answered with that SIGSEGV instead.
//
// Called before anything is opened, as do_execveat_common copies the strings
// before bprm_execve opens the file: an over-long command is E2BIG even when
// the file does not exist.
static int exec_args_check(const char *filename, struct exec_args argv, struct exec_args envp) {
    uint64_t limit = exec_args_limit();
    size_t kernel_ptr = task_abi_desc(current).pointer_size;
    uint64_t ptr_size = (uint64_t) (argv.count + envp.count) * kernel_ptr;
    if (limit <= ptr_size)
        return _E2BIG;
    uint64_t room = limit - ptr_size;
    rlim_t_ stack = rlimit(RLIMIT_STACK_);
    if (stack != RLIM_INFINITY_) {
        // The first page is there before anything is copied; growth past it
        // is what the limit is asked about.
        uint64_t pages_room = stack & ~(uint64_t) (PAGE_SIZE - 1);
        if (pages_room < PAGE_SIZE)
            pages_room = PAGE_SIZE;
        if (pages_room - kernel_ptr < room)
            room = pages_room - kernel_ptr;
    }
    size_t file_len = strlen(filename) + 1;
    if (file_len > EXEC_MAX_ARG_STRLEN || file_len > room)
        return _E2BIG;
    room -= file_len;
    size_t env_len = exec_args_measure(envp);
    if (env_len == SIZE_MAX || env_len > room)
        return _E2BIG;
    room -= env_len;
    size_t arg_len = exec_args_measure(argv);
    if (arg_len == SIZE_MAX || arg_len > room)
        return _E2BIG;
    exec_argv_room = (size_t) room;
    return 0;
}

// Copies the strings only (see args_strings_size); the stack layout in
// elf_exec depends on nothing separating one block from the next.
static inline guest_addr_t args_copy(guest_addr_t sp, struct exec_args args) {
    size_t size = args_strings_size(args);
    sp -= size;
    if (size != 0 && user_write(sp, args.args, size))
        return 0;
    return sp;
}

static inline ssize_t user_strlen(guest_addr_t p) {
    size_t i = 0;
    char c;
    do {
        if (user_get(p + i, c))
            return -1;
        i++;
    } while (c != '\0');
    return i - 1;
}

static inline int user_memset(guest_addr_t start, byte_t val, dword_t len) {
    while (len--)
        if (user_put(start++, val))
            return 1;
    return 0;
}

static struct fd *open_exec(struct fd *at, const char *name, int flags, struct statbuf *stat);
// path_inaccessible: `file` names the program through a close-on-exec
// descriptor -- "/dev/fd/<n>" -- so nothing the exec starts could open it,
// and an interpreter handed it would fail. Linux's
// BINPRM_FLAGS_PATH_INACCESSIBLE: a #! script or a binfmt_misc format is
// refused with ENOENT instead, once it is recognised. Only the file the
// caller named can be that; an interpreter is always named by path.
static int format_exec(struct fd *fd, const char *file, struct exec_args argv, struct exec_args envp,
        unsigned depth, bool path_inaccessible);
static int shebang_exec(struct fd *fd, const char *file, struct exec_args argv, struct exec_args envp,
        unsigned depth, bool path_inaccessible);

// How many times an exec may be handed on from one file to another before it
// is refused. `depth` is how many such rewrites it took to reach the file being
// loaded, so the top-level file is depth 0, the interpreter a #! line names is
// depth 1, and an interpreter THAT file names is depth 2.
//
// Linux runs the same thing as a loop in exec_binprm() -- "this allows 4 levels
// of binfmt rewrites before failing hard", `if (depth > 5) return -ELOOP;` --
// and the constant and the comparison here are that loop's. Measured on Linux
// 6.12 against a chain of scripts each naming the previous one: five rewrites
// resolve and run, the sixth is ELOOP.
#define EXEC_MAX_DEPTH 5

// Load one file that another file named as its interpreter, with every loader
// in turn. Declared here because both things that can name an interpreter --
// a #! line and a binfmt_misc registration -- are defined below it.
static int exec_interpreter(struct fd *fd, const struct statbuf *stat, const char *file,
        struct exec_args argv, struct exec_args envp, unsigned depth);

// Returned by native_dispatch_exec, and propagated by every loader path that
// can reach it, when the file turned out to be a program compiled into
// AOK-Workstation. Distinct from a plain 0 because the two mean opposite things to the
// caller: 0 says an image was loaded and the rest of execve's process-state
// work is still to be done, while this says the exec is already COMMITTED --
// exec_apply_native_process_state has done all of it -- and doing it a second
// time is at best redundant and at worst a ptrace stop the direct native path
// never takes. __do_execve turns it back into 0 for the guest.
#define EXEC_NATIVE_DISPATCHED 1
static int native_dispatch_exec(struct fd *fd, struct exec_args argv, struct exec_args envp);

// binfmt_misc: hand the file to a registered interpreter.
//
// This is what makes /proc/sys/fs/binfmt_misc honest. That directory used to
// present `register` and `status` with nothing behind them, so update-binfmts
// registered a format, was told it worked, and execve never consulted it -- a
// guest looked configured and silently ran nothing. A registration that is
// visible there has to reach here, or the empty directory was the better lie.
//
// Modelled on shebang_exec above, and the argv it builds is Linux's
// (fs/binfmt_misc.c load_misc_binary):
//
//   without P: interpreter, file, original argv[1..]   -- argv[0] is DROPPED
//   with    P: interpreter, file, original argv[0..]   -- argv[0] preserved
static int binfmt_misc_exec(struct fd *fd, const char *file, struct exec_args argv,
                            struct exec_args envp, unsigned depth, bool path_inaccessible) {
    char header[128];
    ssize_t size = exec_read_at(fd, header, sizeof(header), 0);
    if (size < 0)
        return _EIO;

    char interpreter[MAX_PATH];
    bool preserve_argv0 = false;
    if (!binfmt_misc_match(file, header, (size_t) size, interpreter,
                           sizeof(interpreter), &preserve_argv0))
        return _ENOEXEC;
    // load_misc_binary: "Need to be able to load the file after exec".
    if (path_inaccessible)
        return _ENOENT;

    // Everything after argv[0]. With P the original argv[0] is kept as well,
    // so the interpreter can see how the program was invoked.
    struct exec_args argv_rest = {
        .count = argv.count > 0 ? argv.count - 1 : 0,
        .args = argv.count > 0 ? argv.args + strlen(argv.args) + 1 : argv.args,
    };
    const char *argv0 = argv.count > 0 ? argv.args : NULL;
    size_t args_rest_size = args_size(argv_rest);
    size_t interpreter_len = strlen(interpreter);
    size_t file_len = strlen(file);
    size_t argv0_len = (preserve_argv0 && argv0 != NULL) ? strlen(argv0) : 0;

    size_t extra = interpreter_len + 1 + file_len + 1;
    if (preserve_argv0 && argv0 != NULL)
        extra += argv0_len + 1;
    // load_misc_binary's copy_string_kernel calls, against the room the exec
    // started with (exec_argv_room). args_rest_size carries the terminator.
    if (extra + args_rest_size - 1 > exec_argv_room)
        return _E2BIG;

    char *new_argv_buf = malloc(extra + args_rest_size);
    if (new_argv_buf == NULL)
        return _ENOMEM;
    struct exec_args new_argv = {.args = new_argv_buf};
    size_t n = 0;
    memcpy(new_argv_buf, interpreter, interpreter_len + 1);
    new_argv.count++;
    n += interpreter_len + 1;
    memcpy(new_argv_buf + n, file, file_len + 1);
    new_argv.count++;
    n += file_len + 1;
    if (preserve_argv0 && argv0 != NULL) {
        memcpy(new_argv_buf + n, argv0, argv0_len + 1);
        new_argv.count++;
        n += argv0_len + 1;
    }
    memcpy(new_argv_buf + n, argv_rest.args, args_rest_size);
    new_argv.count += argv_rest.count;

    // The interpreter is executed, so it faces the same rules as any other
    // program -- execute permission, ordinary file, a mount that allows exec.
    struct statbuf interpreter_stat;
    struct fd *interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
    if (IS_ERR(interpreter_fd)) {
        free(new_argv_buf);
        return (int) PTR_ERR(interpreter_fd);
    }
    // A registration's interpreter is a program chosen by this exec, so it gets
    // every loader -- native dispatch, ELF, another registration, a #! line --
    // exactly as the one on a #! line does.
    int err = exec_interpreter(interpreter_fd, &interpreter_stat, interpreter, new_argv, envp, depth + 1);
    free(new_argv_buf);
    // Unconditionally, as shebang_exec does with its own: a loader that takes
    // the file retains its own reference for mm->exefile (elf_exec), so the one
    // open_exec handed back is still ours either way. Closing it only on
    // failure leaked a descriptor on every successful binfmt_misc exec.
    fd_close(interpreter_fd);
    return err;
}

// depth is carried rather than used: only binfmt_misc_exec, which can hand the
// exec on to another file, needs it.
static int format_exec(struct fd *fd, const char *file, struct exec_args argv, struct exec_args envp,
        unsigned depth, bool path_inaccessible) {
    int err = (int)elf_exec(fd, file, argv, envp);
    if (err != _ENOEXEC)
        return err;
    // A registered binfmt_misc interpreter is consulted only after every
    // built-in format has declined, exactly as Linux orders its binfmt list.
    err = binfmt_misc_exec(fd, file, argv, envp, depth, path_inaccessible);
    if (err != _ENOEXEC)
        return err;
    return _ENOEXEC;
}

// execveat(fd, "", AT_EMPTY_PATH) -- fexecve -- runs the descriptor's own
// file. Linux opens a new description of it by its inode, and so does this
// where it can, by the descriptor's path (generic_reopen_by_path, which checks
// the path still names the file): the loaders keep it as mm->exefile, and
// the caller's description -- its flags, its locks, an O_PATH one that the
// guest cannot read -- is the caller's.
//
// A file no path reaches has nothing to open by: a memfd never had one, and
// an unlinked file's is the name it used to have. Both were ENOENT, where
// Linux runs them -- runc re-executes a sealed memfd copy of itself this way,
// and Python's os.fexecve is this call. And the name an unlinked file had can
// belong to another file by now, which is what this used to run.
//
// So such a file gets a description from its filesystem instead
// (generic_reopen_pathless: a memfd's state, a tmpfs file's entry, a host
// file's descriptor duplicated), with no access question asked -- exec has
// asked its own. Its position is its own, so /proc/self/exe opened from it
// reads the file from the start, and nothing the caller holds -- a flock or
// OFD lock taken through its description -- is held for the new image. A
// write-only descriptor is not readable underneath, and Linux refuses that one
// anyway: a file open for writing is never executed, and this one is, by this
// very descriptor.
//
// A filesystem with no such description to give runs the file from the
// caller's description itself. The loaders read it only at offsets of their
// own (exec_read_at), so the caller's position is where it left it; /proc's
// exe link never hands this one out.
static struct fd *open_exec_descriptor(struct fd *at, int open_flags) {
    uint32_t rights;
    int err = landlock_check_reopen(at, open_flags, &rights);
    if (err < 0)
        return ERR_PTR(err);
    struct fd *fd = generic_reopen_by_path(at, open_flags);
    if (fd != NULL)
        return fd;
    if (at->ops == NULL || at->ops->pread == NULL)
        return ERR_PTR(_ENOENT);
    if ((fd_getflags(at) & O_ACCMODE_) == O_WRONLY_)
        return ERR_PTR(_ETXTBSY);
    fd = generic_reopen_pathless(at, open_flags, false);
    if (fd != NULL)
        return fd;
    return fd_retain(at);
}

// Open a file for execution, the way Linux's open_exec does: resolve the
// caller's execute permission BEFORE opening, and refuse anything that is not
// an ordinary file on a mount that allows execution. Fills *stat with the file
// it decided on, because the caller needs the set-id bits from the same stat
// the decision was made on. Returns an ERR_PTR on refusal.
//
// It used to be an ordinary O_RDONLY open with no permission question asked at
// all, which got three separate things wrong. The read check is a different
// question from the execute check, so a 0644 file the caller could read was
// executed and a 0711 file -- executable but not readable -- was refused. The
// type was never checked, so a directory reached the ELF loader and came back
// EIO while a FIFO reached open(2) and BLOCKED, hanging the task forever with
// no way to tell it from a slow program. And MS_NOEXEC was recorded on the
// mount, reported in /proc/mounts, and then never consulted, so `mount -o
// noexec` was purely decorative -- worse than not supporting it, because the
// whole point is that somebody is relying on it to hold.
//
// The extra stat costs one path resolution per exec. That is the honest price
// of asking the questions in the right order; exec is not a hot path next to
// open and stat.
//
// `at`, `name` and `flags` are execveat's (AT_EMPTY_PATH_, AT_SYMLINK_NOFOLLOW_),
// as Linux's do_open_execat takes them; execve is AT_PWD and no flags. The
// name is resolved from the descriptor, and with AT_EMPTY_PATH the file is
// the descriptor's own. That used to be done by taking the descriptor's PATH
// and resolving it again from the root, which is not the same file: in a
// chroot the path carries the chroot's prefix, which the root put on a second
// time, and in a mount `umount -l` has detached it is a staging point no walk
// from the root may enter (N_DETACHED_OK, fs/path.h). Both were ENOENT, and
// AT_SYMLINK_NOFOLLOW was dropped on the way.
static struct fd *open_exec(struct fd *at, const char *name, int flags, struct statbuf *stat) {
    int err = generic_statat(at, name, stat, flags);
    if (err < 0)
        return ERR_PTR(err);

    // may_open() refuses a symlink with ELOOP. Only a lookup that did not
    // follow one sees it: a final component under AT_SYMLINK_NOFOLLOW, or an
    // O_PATH|O_NOFOLLOW descriptor of a symlink under AT_EMPTY_PATH.
    if (S_ISLNK(stat->mode))
        return ERR_PTR(_ELOOP);
    // Only a regular file is ever executable. Linux reports EACCES for a
    // directory, a fifo or a device alike.
    if (!S_ISREG(stat->mode))
        return ERR_PTR(_EACCES);

    // The CALLER's execute permission, not anybody's. access_check keeps
    // Linux's rule that even root needs at least one execute bit on a
    // non-directory, which is what the old test got right by accident.
    err = access_check_at(stat, AC_X, at, name, !(flags & AT_SYMLINK_NOFOLLOW_));
    if (err < 0)
        return ERR_PTR(err);

    // O_NOACCESS_CHECK_ because the execute check above is the one that
    // governs: an execute-only file has to load despite being unreadable,
    // which is why Linux opens it with FMODE_EXEC rather than for reading.
    int open_flags = O_RDONLY_ | O_NOACCESS_CHECK_ | O_FOR_EXEC_;
    struct fd *fd;
    if (name[0] == '\0' && at != AT_PWD) {
        fd = open_exec_descriptor(at, open_flags);
    } else {
        if (flags & AT_SYMLINK_NOFOLLOW_)
            open_flags |= O_NOFOLLOW_;
        fd = generic_openat(at, name, open_flags, 0);
    }
    if (IS_ERR(fd))
        return fd;

    // fd->mount_flags, not fd->mount->flags: for a bind, fd->mount is the
    // origin the bind aliases, and noexec on the bind is not noexec on the
    // origin -- reading it off the mount asked about the wrong one, so
    // `mount -o remount,bind,noexec` executed anyway.
    if (fd->mount_flags & MS_NOEXEC_) {
        fd_close(fd);
        return ERR_PTR(_EACCES);
    }
    // Nor while somebody can write to it, and nobody may from here on.
    err = fd_deny_write(fd);
    if (err < 0) {
        fd_close(fd);
        return ERR_PTR(err);
    }

    // MS_NOSUID: the set-id bits on a file here do not apply. Linux drops them
    // in bprm_fill_uid before anything reads them, so the binary still runs --
    // just without the privilege. Stripping them from the stat we return does
    // the same, because every decision downstream (the credential change, and
    // the AT_SECURE/AT_EUID aux vector) is made from these bits and nothing
    // else. Nosuid was recorded and printed and never enforced, which is worse
    // than not supporting it: a caller that mounts untrusted media nosuid,
    // reads /proc/mounts, and sees "nosuid" has been told a thing that is not
    // true about a decision it cannot re-check.
    if (fd->mount_flags & MS_NOSUID_)
        stat->mode &= ~(mode_t_) (S_ISUID | S_ISGID);
    return fd;
}

static int shebang_exec(struct fd *fd, const char *file, struct exec_args argv, struct exec_args envp,
        unsigned depth, bool path_inaccessible) {
    // read the first 128 bytes to get the shebang line out of
    char header[128];
    ssize_t size = exec_read_at(fd, header, sizeof(header) - 1, 0);
    if (size < 0)
        return _EIO;
    header[size] = '\0';

    // only look at the first line
    char *newline = strchr(header, '\n');
    if (newline == NULL)
        return _ENOEXEC;
    *newline = '\0';

    // format: #![spaces]interpreter[spaces]argument[spaces]
    char *p = header;
    if (p[0] != '#' || p[1] != '!')
        return _ENOEXEC;
    p += 2;
    while (*p == ' ')
        p++;
    if (*p == '\0')
        return _ENOEXEC;

    char *interpreter = p;
    while (*p != ' ' && *p != '\0')
        p++;
    if (*p != '\0') {
        *p++ = '\0';
        while (*p == ' ')
            p++;
    }

    char *argument = p;
    // strip trailing whitespace
    p = strchr(p, '\0') - 1;
    while (*p == ' ')
        *p-- = '\0';
    if (*argument == '\0')
        argument = NULL;

    // Where load_script asks it: after the #! line has been parsed, before
    // the interpreter is looked at.
    if (path_inaccessible)
        return _ENOENT;

    struct exec_args argv_rest = {
        .count = argv.count - 1,
        .args = argv.args + strlen(argv.args) + 1,
    };
    size_t args_rest_size = args_size(argv_rest);

    // A script that belongs to another root runs inside that root when
    // programs from other roots do (kernel/foreign_exec.c, ROOT mode): its
    // interpreter is that root's, and so is everything the script goes on to
    // name -- /usr/share/..., /etc/..., the commands it runs. Looked up from
    // here, `#!/usr/bin/env python3` found this root's env, which then
    // entered the root to run python3 and handed it a script path that does
    // not exist in there; and `#!/bin/sh` ran the script with this root's sh
    // against this root's files. The task moves in first, the interpreter is
    // opened there, and the script is named by its path in there. If the
    // root has no such interpreter the move is taken back and the exec goes
    // on as it would have. A task already in that root stays as it is: `file`
    // is the script's name in there.
    struct foreign_exec foreign = {0};
    char script_path[MAX_PATH], foreign_root[MAX_PATH];
    const char *foreign_rest = NULL;
    struct statbuf interpreter_stat;
    struct fd *interpreter_fd = NULL;
    bool script_is_foreign = interpreter[0] == '/' &&
            generic_getpath(fd, script_path) == 0 &&
            foreign_exec_split(script_path, foreign_root, sizeof(foreign_root), &foreign_rest) &&
            !foreign_exec_inside(foreign_root);
    if (script_is_foreign && foreign_exec_get_mode() == FOREIGN_EXEC_ROOT &&
            foreign_exec_enter_root(foreign_root, &foreign) == 0) {
        interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
        if (IS_ERR(interpreter_fd)) {
            foreign_exec_undo(&foreign);
            interpreter_fd = NULL;
        } else {
            file = foreign_rest;
        }
    }
    // A script of this root's whose interpreter only its companion has, as
    // ~/plot.py with #!/usr/bin/python3 once apt has installed Python. Where
    // the script cannot be seen from in there it stays an error: the
    // interpreter would not find it.
    struct statbuf script_stat;
    if (!script_is_foreign && interpreter[0] == '/' && foreign_exec_get_mode() != FOREIGN_EXEC_OFF) {
        interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
        if (IS_ERR(interpreter_fd)) {
            bool missing = PTR_ERR(interpreter_fd) == _ENOENT;
            interpreter_fd = NULL;
            if (missing && generic_getpath(fd, script_path) == 0 &&
                    generic_statat(AT_PWD, script_path, &script_stat, 0) == 0 &&
                    foreign_exec_companion(foreign_root, sizeof(foreign_root))) {
                if (foreign_exec_get_mode() == FOREIGN_EXEC_LIBS) {
                    script_is_foreign = true;
                } else if (foreign_exec_enter_root(foreign_root, &foreign) == 0) {
                    if (foreign_exec_sees(script_path, &script_stat))
                        interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
                    if (interpreter_fd == NULL || IS_ERR(interpreter_fd)) {
                        foreign_exec_undo(&foreign);
                        interpreter_fd = NULL;
                    } else if (!foreign_exec_sees(file, &script_stat)) {
                        file = script_path;     // the cwd did not come along
                    }
                }
            }
        }
    }

    // Bolt: Cache lengths to avoid redundant O(N) traversals
    size_t interpreter_len = strlen(interpreter);
    size_t file_len = strlen(file);
    size_t argument_len = argument ? strlen(argument) : 0;

    size_t extra_args_size = interpreter_len + 1 + file_len + 1;
    if (argument)
        extra_args_size += argument_len + 1;
    // load_script's remove_arg_zero and three copy_string_kernel calls, against
    // the room the exec started with (exec_argv_room). args_rest_size carries
    // the terminator.
    if (extra_args_size + args_rest_size - 1 > exec_argv_room) {
        if (interpreter_fd != NULL)
            fd_close(interpreter_fd);
        foreign_exec_undo(&foreign);
        foreign_exec_done(&foreign);
        return _E2BIG;
    }

    char *new_argv_buf = malloc(extra_args_size + args_rest_size);
    if (new_argv_buf == NULL) {
        if (interpreter_fd != NULL)
            fd_close(interpreter_fd);
        foreign_exec_undo(&foreign);
        foreign_exec_done(&foreign);
        return _ENOMEM;
    }
    struct exec_args new_argv = {.args = new_argv_buf};
    size_t n = 0;

    // Bolt: Use memcpy with cached lengths instead of strcpy + strlen
    memcpy(new_argv_buf, interpreter, interpreter_len + 1);
    new_argv.count++;
    n += interpreter_len + 1;
    if (argument) {
        memcpy(new_argv_buf + n, argument, argument_len + 1);
        new_argv.count++;
        n += argument_len + 1;
    }
    memcpy(new_argv_buf + n, file, file_len + 1);
    n += file_len + 1;
    new_argv.count++;
    memcpy(new_argv_buf + n, argv_rest.args, args_rest_size);
    new_argv.count += argv_rest.count;

    // The interpreter is executed, so it faces the same rules as any other
    // program: the caller must have execute permission on it, it must be an
    // ordinary file, and its mount must allow execution. This was a plain
    // O_RDONLY open, so a script could run an interpreter the caller was not
    // allowed to execute -- Linux answers EACCES.
    if (interpreter_fd == NULL)
        interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
    // In LIBS mode a script of another root still runs here; only an
    // interpreter this root lacks is taken from the script's root.
    if (IS_ERR(interpreter_fd) && PTR_ERR(interpreter_fd) == _ENOENT && script_is_foreign &&
            foreign_exec_get_mode() == FOREIGN_EXEC_LIBS) {
        struct fd *old_root = foreign_exec_lookup_root_begin(foreign_root);
        if (!IS_ERR(old_root)) {
            interpreter_fd = open_exec(AT_PWD, interpreter, 0, &interpreter_stat);
            foreign_exec_lookup_root_end(old_root);
        }
    }
    if (IS_ERR(interpreter_fd)) {
        foreign_exec_undo(&foreign);
        foreign_exec_done(&foreign);
        free(new_argv_buf);
        return (int)PTR_ERR(interpreter_fd);
    }
    // ...and it faces every loader on the same terms, this one included: an
    // interpreter may itself be a #! script, which is how the placeholder at
    // /AOK/native/<name> gets to say out loud that this build does not carry
    // the program (fs/aok.c). new_argv_buf has to outlive the call because
    // new_argv points into it, so a chain holds one buffer per level, each the
    // size of its own argv; EXEC_MAX_DEPTH is what bounds how many.
    int err = exec_interpreter(interpreter_fd, &interpreter_stat, interpreter, new_argv, envp, depth + 1);
    if (err < 0)
        foreign_exec_undo(&foreign);
    foreign_exec_done(&foreign);
    fd_close(interpreter_fd);
    free(new_argv_buf);
    return err;
}

// One file that another named as its interpreter, offered to every loader in
// the order __do_execve offers them, and refused once the exec has been handed
// on too many times.
//
// The depth test is here, after the caller has opened the file, rather than
// before: Linux opens the interpreter inside the handler that named it and only
// then reaches the loop's `depth > 5` check, so a chain that ends in an
// interpreter that does not exist answers ENOENT rather than ELOOP however deep
// it is. Keeping the order keeps that answer.
static int exec_interpreter(struct fd *fd, const struct statbuf *stat, const char *file,
        struct exec_args argv, struct exec_args envp, unsigned depth) {
    if (depth > EXEC_MAX_DEPTH)
        return _ELOOP;
    // This file is what the exec now loads, so its credentials are the ones
    // it commits -- its set-id bits and capabilities, not the script's.
    if (exec_plan_current != NULL)
        exec_setid_plan_file(exec_plan_current, fd, stat);
    int err = native_dispatch_exec(fd, argv, envp);
    if (err != _ENOEXEC)
        return err;
    err = format_exec(fd, file, argv, envp, depth, false);
    if (err != _ENOEXEC)
        return err;
    return shebang_exec(fd, file, argv, envp, depth, false);
}

// A native program (kernel/native.h) replaces this process image exactly as an
// ELF would, and everything below format_exec that is NOT about loading an
// image applies to it just the same. That half used to be skipped altogether,
// because the native branch returns before reaching any of it.
//
// The descriptor half of the omission was a deadlock. A parent that wants to
// know whether its child's exec worked hands the child a close-on-exec pipe
// and reads it: EOF means the exec happened, four bytes of errno mean it did
// not. apt's pager handshake is exactly that, and `apt search maria` wedged
// the whole app whenever the pager it found resolved to SmallCLUE's native
// less -- the write end survived an exec that never closed it, so apt sat on a
// four-byte read while the pager sat on the stdin apt had not begun writing.
// Neither could move. See docs/TODO.md.
// POSIX timers (timer_create) do not survive execve on Linux: the new image
// gets none. AOK kept them armed on the tgroup, which outlives the exec, so a
// timer set before the exec fired into a program that never created it -- with
// the old image's signal number and, for SIGALRM's default action, killing it
// outright. fork() already clears them (kernel/fork.c); this is the other half.
//
// Freed rather than merely forgotten, since the tgroup lives on.
static void exec_discard_posix_timers(void) {
    struct tgroup *group = current->group;
    if (group == NULL)
        return;
    // A signal of one's that is queued stays -- pending signals survive an exec
    // -- but is no longer the signal of any timer the new image makes there.
    for (int i = 0; i < TIMERS_MAX; i++)
        posix_timer_delete(group, i);
}
