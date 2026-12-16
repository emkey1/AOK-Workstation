// Part of kernel/calls.c, which #includes it here: the amd64 and dpkg system call tracers (ISH_TRACE_* switches).
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

static struct tty *amd64_session_tty(void) {
    if (current == NULL || current->abi != GUEST_ABI_AMD64 || current->group == NULL)
        return NULL;
    lock(&current->group->lock, 0);
    struct tty *tty = current->group->tty;
    unlock(&current->group->lock);
    if (tty == NULL)
        return NULL;
    if (tty->type != TTY_CONSOLE_MAJOR && tty->type != TTY_PSEUDO_SLAVE_MAJOR)
        return NULL;
    return tty;
}

static bool __attribute__((unused)) amd64_console_tty_is_num(struct tty *tty, int tty_num) {
    return tty != NULL && tty->type == TTY_CONSOLE_MAJOR && tty->num == tty_num;
}

static bool __attribute__((unused)) amd64_session_tty_is_interactive(struct tty *tty) {
    return tty != NULL &&
        (tty->type == TTY_CONSOLE_MAJOR || tty->type == TTY_PSEUDO_SLAVE_MAJOR);
}

static bool __attribute__((unused)) amd64_interactive_session_comm(const char *comm) {
    return strcmp(comm, "login") == 0 ||
        strcmp(comm, "sh") == 0 ||
        strcmp(comm, "ash") == 0 ||
        strcmp(comm, "dash") == 0 ||
        strcmp(comm, "bash") == 0 ||
        strcmp(comm, "getty") == 0 ||
        strcmp(comm, "agetty") == 0;
}

static void amd64_trace_copy_user_path(qword_t guest_path, char *buf, size_t size) {
    if (size == 0)
        return;
    buf[0] = '\0';
    if (guest_path == 0)
        return;
    if (user_read_string((guest_addr_t) guest_path, buf, size) != 0)
        strncpy(buf, "<unreadable>", size);
    buf[size - 1] = '\0';
}

static bool dpkg_overflow_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_DPKG_SYSCALL") != NULL ? 1 : 0;
    if (!enabled)
        return false;
    if (current == NULL)
        return false;
    return strncmp(current->comm, "dpkg", 4) == 0 ||
        strcmp(current->comm, "apt") == 0 ||
        strcmp(current->comm, "apt-get") == 0;
}

static void dpkg_overflow_syscall_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    if (!dpkg_overflow_trace_enabled() || (sqword_t) result != _EOVERFLOW)
        return;

    char path[128] = "";
    bool have_path = false;
    bool have_fd = false;
    qword_t fd = 0;

    switch (current->abi) {
    case GUEST_ABI_I386:
        switch (syscall_num) {
        case 33:  // access
        case 106: // stat
        case 107: // lstat
        case 195: // stat64
        case 196: // lstat64
            amd64_trace_copy_user_path(raw_args[0], path, sizeof(path));
            have_path = true;
            break;
        case 108: // fstat
        case 197: // fstat64
            fd = raw_args[0];
            have_fd = true;
            break;
        case 295: // openat
        case 300: // fstatat64
        case 307: // faccessat
        case 383: // statx
            amd64_trace_copy_user_path(raw_args[1], path, sizeof(path));
            have_path = true;
            fd = raw_args[0];
            have_fd = true;
            break;
        default:
            break;
        }
        break;
    case GUEST_ABI_AMD64:
        switch (syscall_num) {
        case 4:   // stat
        case 6:   // lstat
        case 21:  // access
            amd64_trace_copy_user_path(raw_args[0], path, sizeof(path));
            have_path = true;
            break;
        case 5:   // fstat
            fd = raw_args[0];
            have_fd = true;
            break;
        case 257: // openat
        case 262: // newfstatat
        case 269: // faccessat
        case 332: // statx
            amd64_trace_copy_user_path(raw_args[1], path, sizeof(path));
            have_path = true;
            fd = raw_args[0];
            have_fd = true;
            break;
        default:
            break;
        }
        break;
    default:
        break;
    }

    if (have_path && have_fd) {
        fprintf(stderr,
                "ish-dpkgsys:eoverflow pid=%d tgid=%d abi=%d comm=%s nr=%llu fd=%#llx path=%s a2=%#llx a3=%#llx\n",
                current->pid, current->tgid, current->abi, current->comm,
                (unsigned long long) syscall_num, (unsigned long long) fd,
                path, (unsigned long long) raw_args[2], (unsigned long long) raw_args[3]);
        return;
    }
    if (have_path) {
        fprintf(stderr,
                "ish-dpkgsys:eoverflow pid=%d tgid=%d abi=%d comm=%s nr=%llu path=%s a1=%#llx a2=%#llx a3=%#llx\n",
                current->pid, current->tgid, current->abi, current->comm,
                (unsigned long long) syscall_num, path,
                (unsigned long long) raw_args[1], (unsigned long long) raw_args[2],
                (unsigned long long) raw_args[3]);
        return;
    }
    if (have_fd) {
        fprintf(stderr,
                "ish-dpkgsys:eoverflow pid=%d tgid=%d abi=%d comm=%s nr=%llu fd=%#llx a1=%#llx a2=%#llx a3=%#llx\n",
                current->pid, current->tgid, current->abi, current->comm,
                (unsigned long long) syscall_num, (unsigned long long) fd,
                (unsigned long long) raw_args[1], (unsigned long long) raw_args[2],
                (unsigned long long) raw_args[3]);
        return;
    }

    fprintf(stderr,
            "ish-dpkgsys:eoverflow pid=%d tgid=%d abi=%d comm=%s nr=%llu a0=%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx a5=%#llx\n",
            current->pid, current->tgid, current->abi, current->comm,
            (unsigned long long) syscall_num,
            (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
            (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
            (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
}

enum { AMD64_TRACE_LINEAGE_MAX = 32 };
static pid_t_ amd64_traced_exec_pid __attribute__((unused));
static pid_t_ amd64_traced_exec_tgid __attribute__((unused));
static unsigned amd64_traced_exec_trace_count __attribute__((unused));
static pid_t_ amd64_traced_tgid_lineage[AMD64_TRACE_LINEAGE_MAX];
static unsigned amd64_tracked_proc_trace_count;
static unsigned amd64_trace_child_count;
static unsigned amd64_tty_proc_trace_count;
static unsigned amd64_enoent_path_trace_count;
static unsigned amd64_errno_trace_count;
static unsigned amd64_other_errno_trace_count;
static unsigned amd64_signal_trace_count;
static unsigned amd64_write_trace_count;

static void __attribute__((unused)) amd64_trace_clear_lineage(void) {
    memset(amd64_traced_tgid_lineage, 0, sizeof(amd64_traced_tgid_lineage));
}

bool amd64_trace_is_lineage_tgid(pid_t_ tgid) {
    (void) tgid;
    return false;
}

static void amd64_trace_add_lineage_tgid(pid_t_ tgid) {
    if (tgid == 0 || amd64_trace_is_lineage_tgid(tgid))
        return;
    for (unsigned i = 0; i < AMD64_TRACE_LINEAGE_MAX; i++) {
        if (amd64_traced_tgid_lineage[i] == 0) {
            amd64_traced_tgid_lineage[i] = tgid;
            return;
        }
    }
}

void amd64_trace_track_exec(pid_t_ pid, pid_t_ tgid, const char *file) {
    (void) pid;
    (void) tgid;
    (void) file;
}

static bool amd64_tracked_exec_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_AMD64_WRITES") != NULL ? 1 : 0;
    return enabled != 0;
}

static void amd64_decode_wait_status(int status, char *buf, size_t size) {
    if (size == 0)
        return;
    if ((status & 0xff) == 0x7f) {
        snprintf(buf, size, "stopped sig=%d status=%#x", (status >> 8) & 0xff, status);
        return;
    }
    if ((status & 0x7f) == 0) {
        snprintf(buf, size, "exited code=%d status=%#x", (status >> 8) & 0xff, status);
        return;
    }
    snprintf(buf, size, "signaled sig=%d core=%d status=%#x",
             status & 0x7f, (status & 0x80) != 0, status);
}

static void amd64_tracked_proc_trace_enter(qword_t syscall_num, const qword_t raw_args[6]) {
    enum { AMD64_TRACKED_PROC_TRACE_BUDGET = 128 };
    if (!amd64_tracked_exec_trace_enabled())
        return;
    if (amd64_tracked_proc_trace_count >= AMD64_TRACKED_PROC_TRACE_BUDGET)
        return;
    switch (syscall_num) {
    case 56: // clone
    case 57: // fork
    case 58: // vfork
    case 435: // clone3
        amd64_tracked_proc_trace_count++;
        printk("tracked proc enter: pid=%d tgid=%d abi=%d comm=%s nr=%llu a0=%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
               (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
               (unsigned long long) raw_args[4]);
        break;
    case 59: // execve
    case 322: { // execveat
        char path[128];
        qword_t path_arg = syscall_num == 322 ? raw_args[1] : raw_args[0];
        amd64_trace_copy_user_path(path_arg, path, sizeof(path));
        amd64_tracked_proc_trace_count++;
        printk("tracked proc enter: pid=%d tgid=%d abi=%d comm=%s nr=%llu file=%s\n",
               current->pid, current->tgid, current->abi, current->comm,
               (unsigned long long) syscall_num, path);
        break;
    }
    case 61: // wait4
    case 247: // waitid
        amd64_tracked_proc_trace_count++;
        printk("tracked proc enter: pid=%d tgid=%d abi=%d comm=%s nr=%llu a0=%#llx a1=%#llx a2=%#llx a3=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
               (unsigned long long) raw_args[2], (unsigned long long) raw_args[3]);
        break;
    default:
        break;
    }
}

static void amd64_tracked_proc_trace_exit(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    if (!amd64_tracked_exec_trace_enabled())
        return;
    switch (syscall_num) {
    case 56: // clone
    case 57: // fork
    case 58: // vfork
    case 435: // clone3
    case 59: // execve
    case 322: // execveat
        printk("tracked proc ret: pid=%d tgid=%d abi=%d comm=%s nr=%llu result=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (unsigned long long) result);
        break;
    case 61: { // wait4
        if ((sqword_t) result > 0 && raw_args[1] != 0) {
            int status;
            if (!user_get((addr_t) raw_args[1], status)) {
                char decoded[64];
                amd64_decode_wait_status(status, decoded, sizeof(decoded));
                printk("tracked wait4: pid=%d tgid=%d abi=%d comm=%s child=%#llx %s\n",
                       current->pid, current->tgid, current->abi, current->comm,
                       (unsigned long long) result, decoded);
                return;
            }
        }
        printk("tracked proc ret: pid=%d tgid=%d abi=%d comm=%s nr=%llu result=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (unsigned long long) result);
        break;
    }
    case 247: // waitid
        printk("tracked proc ret: pid=%d tgid=%d abi=%d comm=%s nr=%llu result=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (unsigned long long) result);
        break;
    default:
        break;
    }
}

static void amd64_trace_track_child(qword_t syscall_num, qword_t result) {
    enum { AMD64_TRACE_CHILD_BUDGET = 64 };
    if (current == NULL)
        return;
    if (!amd64_trace_is_lineage_tgid(current->tgid))
        return;
    if (result == 0 || (sqword_t) result < 0)
        return;
    switch (syscall_num) {
    case 56: // clone
    case 57: // fork
    case 58: // vfork
    case 435: // clone3
        amd64_trace_add_lineage_tgid((pid_t_) result);
        if (amd64_trace_child_count < AMD64_TRACE_CHILD_BUDGET) {
            amd64_trace_child_count++;
            printk("tracked child: parent=%d tgid=%d abi=%d child=%d nr=%llu\n",
                   current->pid, current->tgid, current->abi, (pid_t_) result,
                   (unsigned long long) syscall_num);
        }
        break;
    default:
        break;
    }
}

static bool amd64_tty_proc_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0)
        enabled = getenv("ISH_TRACE_AMD64_TTY") != NULL ? 1 : 0;
    return enabled != 0;
}

static void amd64_tty_process_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_TTY_PROC_TRACE_BUDGET = 128 };
    if (!amd64_tty_proc_trace_enabled())
        return;
    struct tty *tty = amd64_session_tty();
    if (tty == NULL)
        return;
    if (amd64_tty_proc_trace_count >= AMD64_TTY_PROC_TRACE_BUDGET)
        return;

    switch (syscall_num) {
    case 56: // clone
    case 57: // fork
    case 58: // vfork
    case 435: // clone3
        amd64_tty_proc_trace_count++;
        printk("tracked tty proc: tty=%d pid=%d tgid=%d nr=%llu result=%#llx\n",
               tty->num, current->pid, current->tgid, (unsigned long long) syscall_num,
               (unsigned long long) result);
        break;
    case 61: // wait4
    case 247: // waitid
        amd64_tty_proc_trace_count++;
        if (syscall_num == 61 && (sqword_t) result > 0 && raw_args[1] != 0) {
            dword_t status = 0;
            char decoded[64];
            if (user_get((guest_addr_t) raw_args[1], status) == 0) {
                amd64_decode_wait_status((int) status, decoded, sizeof(decoded));
                printk("tracked tty wait: tty=%d pid=%d tgid=%d nr=%llu a0=%#llx result=%#llx child_status=%s\n",
                       tty->num, current->pid, current->tgid, (unsigned long long) syscall_num,
                       (unsigned long long) raw_args[0], (unsigned long long) result, decoded);
                break;
            }
        }
        printk("tracked tty wait: tty=%d pid=%d tgid=%d nr=%llu a0=%#llx result=%#llx\n",
               tty->num, current->pid, current->tgid, (unsigned long long) syscall_num,
               (unsigned long long) raw_args[0], (unsigned long long) result);
        break;
    case 59: // execve
    case 322: { // execveat
        char path[128];
        qword_t path_arg = syscall_num == 322 ? raw_args[1] : raw_args[0];
        amd64_trace_copy_user_path(path_arg, path, sizeof(path));
        amd64_tty_proc_trace_count++;
        printk("tracked tty exec syscall: tty=%d pid=%d tgid=%d nr=%llu file=%s result=%#llx\n",
               tty->num, current->pid, current->tgid, (unsigned long long) syscall_num,
               path, (unsigned long long) result);
        break;
    }
    default:
        break;
    }
}

static void amd64_tracked_enoent_path_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_ENOENT_PATH_TRACE_BUDGET = 64 };
    char path[128];
    qword_t path_arg = 0;

    if (!amd64_tracked_exec_trace_enabled())
        return;
    if ((sqword_t) result != _ENOENT)
        return;
    if (amd64_enoent_path_trace_count >= AMD64_ENOENT_PATH_TRACE_BUDGET)
        return;

    switch (syscall_num) {
    case 2:   // open
    case 4:   // stat
    case 6:   // lstat
    case 21:  // access
    case 59:  // execve
        path_arg = raw_args[0];
        break;
    case 257: // openat
    case 262: // newfstatat
    case 269: // faccessat
    case 322: // execveat
    case 437: // openat2
    case 439: // faccessat2
        path_arg = raw_args[1];
        break;
    default:
        return;
    }

    amd64_trace_copy_user_path(path_arg, path, sizeof(path));
    amd64_enoent_path_trace_count++;
    printk("tracked enoent path: pid=%d tgid=%d nr=%llu path=%s a0=%#llx result=%#llx\n",
           current->pid, current->tgid, (unsigned long long) syscall_num, path,
           (unsigned long long) raw_args[0], (unsigned long long) result);
}

static void amd64_tracked_einval_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_EINVAL_TRACE_BUDGET = 64 };
    if (!amd64_tracked_exec_trace_enabled())
        return;
    if ((sqword_t) result != _EINVAL)
        return;
    if (syscall_num == 85) // i386 readlink: EINVAL on non-symlink probes is expected
        return;
    if (amd64_errno_trace_count >= AMD64_EINVAL_TRACE_BUDGET)
        return;
    amd64_errno_trace_count++;

    char path[128] = "";
    bool have_path = false;
    switch (syscall_num) {
    case 2:   // open
    case 4:   // stat
    case 6:   // lstat
    case 21:  // access
    case 59:  // execve
    case 85:  // creat
        amd64_trace_copy_user_path(raw_args[0], path, sizeof(path));
        have_path = true;
        break;
    case 257: // openat
    case 262: // newfstatat
    case 269: // faccessat
    case 322: // execveat
    case 437: // openat2
    case 439: // faccessat2
        amd64_trace_copy_user_path(raw_args[1], path, sizeof(path));
        have_path = true;
        break;
    default:
        break;
    }

    if (have_path) {
        printk("tracked einval: pid=%d tgid=%d abi=%d comm=%s nr=%llu path=%s a0=%#llx a1=%#llx a2=%#llx a3=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               path,
               (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
               (unsigned long long) raw_args[2], (unsigned long long) raw_args[3]);
        return;
    }

    printk("tracked einval: pid=%d tgid=%d abi=%d comm=%s nr=%llu a0=%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx a5=%#llx\n",
           current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
           (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
           (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
           (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
}

static void amd64_tracked_errno_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_OTHER_ERRNO_TRACE_BUDGET = 64 };
    if (!amd64_tracked_exec_trace_enabled())
        return;
    if ((sqword_t) result >= 0)
        return;
    if ((syscall_num == 39 && (sqword_t) result == _EEXIST) ||
            (syscall_num == 54 && (sqword_t) result == _ENOTTY) ||
            (syscall_num == 140 && (sqword_t) result == _ESPIPE) ||
            (syscall_num == 240 && (sqword_t) result == _ETIMEDOUT))
        return;
    if ((sqword_t) result == _ENOENT || (sqword_t) result == _ENOSYS || (sqword_t) result == _EINVAL)
        return;
    if (amd64_other_errno_trace_count >= AMD64_OTHER_ERRNO_TRACE_BUDGET)
        return;
    amd64_other_errno_trace_count++;

    char path[128] = "";
    bool have_path = false;
    switch (syscall_num) {
    case 2:   // open
    case 4:   // stat
    case 5:   // open/i386
    case 6:   // lstat
    case 11:  // execve/i386
    case 21:  // access
    case 33:  // access/i386
    case 59:  // execve
    case 85:  // creat
        amd64_trace_copy_user_path(raw_args[0], path, sizeof(path));
        have_path = true;
        break;
    case 257: // openat
    case 262: // newfstatat
    case 269: // faccessat
    case 295: // openat/i386
    case 307: // faccessat/i386
    case 322: // execveat
    case 437: // openat2
    case 439: // faccessat2
        amd64_trace_copy_user_path(raw_args[1], path, sizeof(path));
        have_path = true;
        break;
    default:
        break;
    }

    if (have_path) {
        printk("tracked errno: pid=%d tgid=%d abi=%d comm=%s nr=%llu err=%lld path=%s a0=%#llx a1=%#llx a2=%#llx a3=%#llx\n",
               current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
               (long long) -(sqword_t) result, path,
               (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
               (unsigned long long) raw_args[2], (unsigned long long) raw_args[3]);
        return;
    }

    printk("tracked errno: pid=%d tgid=%d abi=%d comm=%s nr=%llu err=%lld a0=%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx a5=%#llx\n",
           current->pid, current->tgid, current->abi, current->comm, (unsigned long long) syscall_num,
           (long long) -(sqword_t) result,
           (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
           (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
           (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
}

static void amd64_tracked_sigabrt_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { TRACKED_SIGABRT_TRACE_BUDGET = 16 };
    if (!amd64_tracked_exec_trace_enabled())
        return;
    if ((sqword_t) result != 0)
        return;
    if (amd64_signal_trace_count >= TRACKED_SIGABRT_TRACE_BUDGET)
        return;

    pid_t_ target = 0;
    pid_t_ target_tgid = 0;
    dword_t sig = 0;
    switch (syscall_num) {
    case 37:  // kill (i386)
    case 62:  // kill (amd64)
    case 200: // tkill (amd64)
    case 238: // tkill (i386)
        target = (pid_t_) raw_args[0];
        sig = (dword_t) raw_args[1];
        break;
    case 234: // tgkill (amd64)
    case 270: // tgkill (i386)
        target_tgid = (pid_t_) raw_args[0];
        target = (pid_t_) raw_args[1];
        sig = (dword_t) raw_args[2];
        break;
    case 297: // rt_tgsigqueueinfo (amd64)
        target_tgid = (pid_t_) raw_args[0];
        target = (pid_t_) raw_args[1];
        sig = (dword_t) raw_args[2];
        break;
    default:
        return;
    }
    if (sig != SIGABRT_)
        return;
    amd64_signal_trace_count++;
    printk("tracked sigabrt: sender=%d sender_tgid=%d abi=%d comm=%s nr=%llu target=%d target_tgid=%d\n",
           current->pid, current->tgid, current->abi, current->comm,
           (unsigned long long) syscall_num, target, target_tgid);
}

static void amd64_trace_escape_text(const char *src, size_t src_len, char *dst, size_t dst_size) {
    size_t si = 0, di = 0;
    if (dst_size == 0)
        return;
    while (si < src_len && di + 1 < dst_size) {
        unsigned char ch = (unsigned char) src[si++];
        if (ch == '\n') {
            if (di + 2 >= dst_size) break;
            dst[di++] = '\\';
            dst[di++] = 'n';
            continue;
        }
        if (ch == '\r') {
            if (di + 2 >= dst_size) break;
            dst[di++] = '\\';
            dst[di++] = 'r';
            continue;
        }
        if (ch == '\t') {
            if (di + 2 >= dst_size) break;
            dst[di++] = '\\';
            dst[di++] = 't';
            continue;
        }
        if (ch >= 32 && ch <= 126) {
            dst[di++] = (char) ch;
            continue;
        }
        if (di + 4 >= dst_size)
            break;
        snprintf(&dst[di], dst_size - di, "\\x%02x", ch);
        di += 4;
    }
    dst[di] = '\0';
}

static bool amd64_copy_writev_data(qword_t iov_addr, qword_t iov_count, qword_t result,
        char *raw, size_t raw_size, size_t *copied_out) {
    struct guest_iovec_ *iovec;
    size_t copied = 0;
    size_t want;

    if (raw_size == 0 || copied_out == NULL)
        return false;
    *copied_out = 0;
    if ((sqword_t) result <= 0)
        return false;

    want = (size_t) result;
    if (want > raw_size - 1)
        want = raw_size - 1;

    iovec = user_read_iovecs_abi(current, current->abi, (guest_addr_t) iov_addr, (dword_t) iov_count);
    if (IS_ERR(iovec))
        return false;

    for (dword_t i = 0; i < (dword_t) iov_count && copied < want; i++) {
        size_t chunk = iovec[i].len;
        if (chunk > want - copied)
            chunk = want - copied;
        if (chunk == 0)
            continue;
        if (user_read(iovec[i].base, raw + copied, chunk) != 0) {
            free(iovec);
            return false;
        }
        copied += chunk;
    }

    free(iovec);
    *copied_out = copied;
    return true;
}

static void amd64_tracked_write_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_WRITE_TRACE_BUDGET = 64, AMD64_WRITE_COPY_MAX = 1024, AMD64_WRITE_ESCAPED_MAX = 3072 };
    char raw[AMD64_WRITE_COPY_MAX];
    char escaped[AMD64_WRITE_ESCAPED_MAX];
    qword_t fd, buf_addr = 0, size = 0, iov_count = 0;
    size_t to_copy;

    if (!amd64_tracked_exec_trace_enabled())
        return;
    if (amd64_write_trace_count >= AMD64_WRITE_TRACE_BUDGET)
        return;
    if ((sqword_t) result <= 0)
        return;

    switch (syscall_num) {
    case 1: // write
        fd = raw_args[0];
        buf_addr = raw_args[1];
        size = raw_args[2];
        break;
    case 20: // writev
        fd = raw_args[0];
        buf_addr = raw_args[1];
        iov_count = raw_args[2];
        size = result;
        break;
    default:
        return;
    }

    if (fd != 1 && fd != 2)
        return;

    to_copy = (size_t) result;
    if (to_copy > (size_t) size)
        to_copy = (size_t) size;
    if (to_copy > AMD64_WRITE_COPY_MAX - 1)
        to_copy = AMD64_WRITE_COPY_MAX - 1;
    amd64_write_trace_count++;
    printk("tracked write meta: pid=%d tgid=%d fd=%llu size=%llu result=%llu buf=%#llx\n",
           current->pid, current->tgid, (unsigned long long) fd,
           (unsigned long long) size, (unsigned long long) result,
           (unsigned long long) buf_addr);
    if (to_copy == 0)
        return;
    switch (syscall_num) {
    case 1:
        if (user_read((guest_addr_t) buf_addr, raw, to_copy) != 0) {
            printk("tracked write unreadable: pid=%d tgid=%d fd=%llu buf=%#llx count=%zu\n",
                   current->pid, current->tgid, (unsigned long long) fd,
                   (unsigned long long) buf_addr, to_copy);
            return;
        }
        break;
    case 20:
        if (!amd64_copy_writev_data(buf_addr, iov_count, result, raw, sizeof(raw), &to_copy)) {
            printk("tracked writev unreadable: pid=%d tgid=%d fd=%llu iov=%#llx iovcnt=%llu count=%zu\n",
                   current->pid, current->tgid, (unsigned long long) fd,
                   (unsigned long long) buf_addr, (unsigned long long) iov_count, to_copy);
            return;
        }
        break;
    }
    raw[to_copy] = '\0';
    if (current != NULL && current->abi == GUEST_ABI_AMD64 &&
            strcmp(current->comm, "as") == 0 &&
            (strstr(raw, "Internal error") != NULL ||
             strstr(raw, "build_modrm_byte") != NULL)) {
        dump_amd64_as_trace_task(current);
        dump_amd64_as_state_task(current);
        dump_amd64_as_stack_task(current);
    }
    amd64_trace_escape_text(raw, to_copy, escaped, sizeof(escaped));
    printk("tracked write: pid=%d tgid=%d fd=%llu count=%llu text=\"%s\"\n",
           current->pid, current->tgid, (unsigned long long) fd,
           (unsigned long long) result, escaped);
}

static void amd64_enomem_syscall_trace(qword_t syscall_num, const qword_t raw_args[6], qword_t result) {
    enum { AMD64_ENOMEM_TRACE_BUDGET = 32 };
    static unsigned amd64_enomem_trace_count;
    if (!amd64_tracked_exec_trace_enabled())
        return;
    if (current == NULL || current->abi != GUEST_ABI_AMD64)
        return;
    if ((sqword_t) result != _ENOMEM)
        return;
    if (amd64_enomem_trace_count >= AMD64_ENOMEM_TRACE_BUDGET)
        return;
    amd64_enomem_trace_count++;
    printk("amd64 enomem syscall: pid=%d comm=%s nr=%llu a0=%#llx a1=%#llx a2=%#llx a3=%#llx a4=%#llx a5=%#llx\n",
           current->pid, current->comm, (unsigned long long) syscall_num,
           (unsigned long long) raw_args[0], (unsigned long long) raw_args[1],
           (unsigned long long) raw_args[2], (unsigned long long) raw_args[3],
           (unsigned long long) raw_args[4], (unsigned long long) raw_args[5]);
}
