// checkpoint.c -- save a running guest to a file and bring it back.
//
// WHAT THIS IS FOR
//
// iOS terminates this app routinely: jetsam, memory pressure, a user swiping it
// away. Today that loses the session unconditionally. The promise here is
// narrow and specific -- same device, same root, same build, back where you
// were -- and it is deliberately NOT "checkpoint any process", which is where
// this class of feature usually dies. CRIU has been at the general problem for
// a decade with a real kernel's cooperation and is still partial.
//
// WHY IT IS TRACTABLE HERE AT ALL, which is the interesting part: AOK owns the
// scheduler. There is no host kernel to negotiate with about when a guest
// thread is quiet. Every guest task passes through the top of
// task_run_current's loop, and at that point it holds no address-space lock, is
// not inside a syscall, and its struct cpu_state IS the whole of its
// execution state. Stopping the machine is a flag; the state is a struct.
//
// WHERE THE CHECKPOINT IS TAKEN, and it is not arbitrary. A guest writes to
// /proc/ish/checkpoint; that write does NOT save anything. It sets a flag, and
// the save happens at the next pass round task_run_current's loop -- after the
// syscall's return value has been stored in the guest's register file and the
// program counter has moved past it. So the image describes a task about to
// execute the instruction AFTER the write, and a restore continues rather than
// re-running. The write returns 0 in both lives, and the program tells them
// apart by reading /proc/ish/checkpoint back.
//
// WHAT v1 REFUSES, out loud, rather than approximating:
//
//   - More than one live task. The mechanism to stop several is the same flag,
//     but a task blocked INSIDE a syscall -- a read on a pipe, a wait for a
//     child -- is not at a boundary, and recording "restart this syscall" per
//     family is the next phase's work, not this one's.
//   - A native program. A native program is a C function on a host thread
//     (kernel/native.h); there is no serialising a host C stack. The rule the
//     project already has is that a native program either knows how to dump
//     its own state or the checkpoint refuses while it is running -- and it
//     refuses here, by name, so the limit is reportable rather than silent.
//   - Any descriptor with no restore rule: a pipe, a socket, an unlinked file,
//     an epoll set. Regular files, directories and the console come back;
//     everything else is named in the refusal.
//   - A different build. struct cpu_state is written as bytes, so the image
//     carries the build's own fingerprint and a mismatch is refused rather
//     than reinterpreted.
//
// WHAT IT DOES NOT REFUSE BUT DOES NOT PRESERVE: a private mapping's NAME. It
// comes back as anonymous memory holding the bytes that were in it, which is
// semantically exact (a file-backed private page that has been written is
// already a private copy, and one that has not is identical to the file) and
// wrong only for /proc/<pid>/maps, which will call the text segment anonymous.
// Shared memory, and a private mapping of a file something can still write,
// come back as mappings of the same thing: kernel/checkpoint/backing.inc. A
// page past the end of its file is not exact: the guest
// could not read it (SIGBUS), and a restore brings it back as zeroes -- see
// ckpt_host_page_readable for why the save cannot read it either. SysV
// semaphores and message queues do not travel at all.
//
// THE FORMAT is a header, the tmpfs contents, the shared memory, then one task record, then its mappings, then its
// descriptors. No compression: kernel/zswap.c already compresses guest frames
// and is the right place to do it, but wiring the pool into a file written
// once and read once is phase 1's job, and an uncompressed image is the thing
// to measure it against.

#include <errno.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kernel/bpf.h"
#include "kernel/ipc_ns.h"
#include "kernel/sysvipc.h"
#include "kernel/keys.h"
#include "kernel/sysctl.h"
#include "kernel/mnt_ns.h"
#include "fs/proc.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/mm.h"
#include "kernel/personality.h"
#include "kernel/resource.h"
#include "kernel/signal.h"
#include "kernel/init.h"
#include "kernel/native.h"
#include "kernel/posix_acl.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "kernel/xattr.h"
#include "kernel/seccomp.h"
#include "kernel/landlock.h"
#include "kernel/notify.h"
#include "kernel/uts.h"
#include "fs/fd.h"
#include "fs/fasync.h"
#include "fs/overlay.h"
#include "fs/path.h"
#include "fs/tty.h"
#include "fs/net_nf.h"
#include "fs/net_vif.h"
#include "fs/tun.h"
#include "fs/sock_ckpt.h"
#include "kernel/ns_ckpt.h"
#include "kernel/rseq.h"
#include "kernel/mnt_ns.h"
#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/net_ns.h"
#include "kernel/ipc_ns.h"
#include "kernel/time_ns.h"
#include "kernel/uts.h"
#include "kernel/cgroup.h"
#include "fs/real.h"
#include "fs/fifo.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/timer_ckpt.h"
#include "fs/devices.h"
#include "emu/memory.h"
#include "util/sync.h"

#define CKPT_MAGIC "AOKCKPT"
#define CKPT_VERSION 48  // 48: userfaultfd, and what it watches; 47: a route's metrics; 46: what a packet socket was set to, and its filter; 45: which local datagram socket is connected to which, and what waits at one with a name; 44: what a local socket was shut for, and whose terminals a devpts and a pty are, and the System V limits; 43: what a bridge and its ports are set to; 42: a pipe's packets, and when a tmpfs file was made; 41: namespaces of a program's own, with what is in them, and mounts that are covered or let go of; 40: whose calls a seccomp filter was written for; 39: every link of the machine's own network, and the packet filter's rules; 38: the devices a cgroup may use; 37: the machine's own tuns, and which descriptor has which; 36: threaded cgroups; 35: PR_SET_MDWE and PR_SET_IO_FLUSHER; 34: what /proc/stat says the machine has used; 33: what each task has used, and the deadline of any timed wait; 32: the timer slack, and what was written under /proc/sys; 31: coredump_filter; 30: fanotify; 29: Landlock, and the inode numbers of a tmpfs; 28: pids.max and its counts, sealed memory; 27: cgroups, and who is in them; 26: a tmpfs file's extended attributes and ACLs; 25: the mounts a program made, and a chroot is still one after a restore; 24: shared memory travels once and comes back shared, deleted files with their contents, empty pages not at all; 23: an executable that is a memfd travels as one; 22: a memfd's identity and position; 21: the capability bounding set; 20: NX -- 64-bit guests return from signals through a [sigpage], and the personality; 19: seccomp mode and filters, dumpable; 18: a queued signal says whether it is a POSIX timer's own; 17: no_new_privs; 16: the executable behind /proc/<pid>/exe, capabilities, supplementary groups; 15: the root it was saved from; 14: timers, queued signals, the deadline a frozen wait carries; timerfd as a deadline; 13: the guest's clocks, task start times, timerfd guest clock; 12: a terminal record names its terminal; 11: socket options and unix node attributes; 10: threads and shared objects; 9: socket pairs; 8: anon fds + epoll section; 7: pty slave owner; 6: tmpfs contents; 4: ckpt_task.native_standin_child
                         // 5: ckpt_map.kind, reservations saved as reservations
// How long the freezer waits for a task to reach a syscall boundary.
//
// Generous on purpose. Every wait in the guest is broken by the poke, so a
// task normally parks in microseconds; the cases that take longer are a task
// inside a host syscall that the SIGUSR1 has to interrupt, and one running a
// long stretch of guest code between checkpoints. Five seconds is long enough
// that neither is a flake on a busy machine -- two was not, and the
// first thing it failed under was this project's own test suite running
// beside it -- and short enough that a genuinely stuck task is reported
// rather than waited for.
#define CKPT_FREEZE_TIMEOUT_MS 5000
// And how long the save gives a task that was made after the freeze.
#define CKPT_LATE_TIMEOUT_MS 1000

// Kinds of descriptor this version knows how to bring back. Anything else is a
// refusal naming the fd number and the filesystem it came from, because "the
// checkpoint failed" is useless and "fd 7 is a pipe" is actionable.
enum ckpt_fd_kind {
    CKPT_FD_FILE = 1,     // regular file: re-open by path, seek to offset
    CKPT_FD_DIR,          // directory: re-open by path
    CKPT_FD_TTY,          // the console: re-attach to this run's tty
    CKPT_FD_STDIO,        // 0/1/2 as the app handed them over: re-attach too
    CKPT_FD_CHR,          // /dev/null and friends: re-open the device by path
    CKPT_FD_PIPE,         // one end of a pipe, with whatever is still in it
    CKPT_FD_REF,          // the SAME struct fd as one already described
    CKPT_FD_SOCKET,       // a socket: rebuilt from its description, not copied
    // A pseudo-terminal INTERNAL to the image: one guest process holds the
    // master, another is on the slave. tmux, screen, script, expect and sshd
    // all look like this, and none of them is the UI's terminal -- which is
    // why they cannot go through CKPT_FD_TTY, whose whole model is "re-attach
    // to the terminal this run is using". A tmux pane restored that way came
    // back on a fresh window of its own while tmux's master pointed at
    // nothing, so tmux tore the window down and the server exited.
    //
    // The pair travels as its pty NUMBER (in `offset`): the master re-opens
    // /dev/ptmx, which allocates a new number, and the restore remembers
    // old -> new so the slave can find its way to the same pty.
    CKPT_FD_PTY_MASTER,
    CKPT_FD_PTY_SLAVE,
    // Descriptors with no file behind them (kernel/anonfd_ckpt.h). Each is
    // rebuilt from a description that follows its record -- `offset` bytes of
    // it -- except an epoll set's registrations, which follow the last task:
    // they name descriptors that may belong to other processes.
    CKPT_FD_EPOLL,
    CKPT_FD_EVENTFD,
    CKPT_FD_SIGNALFD,
    CKPT_FD_TIMERFD,
    CKPT_FD_INOTIFY,
    CKPT_FD_PIDFD,
    CKPT_FD_MEMFD,
    // A named FIFO: reopened by its path -- the node itself comes back with
    // its filesystem -- with whatever was buffered in it following the record.
    CKPT_FD_FIFO,
    // A namespace fd (an open /proc/<pid>/ns/* link): which kind, a uint32
    // CLONE_NEW* after the record. Rebuilt on that namespace, which is in the image
    // if it is not the machine's (kernel/checkpoint/namespaces.inc).
    CKPT_FD_NSFS,
    // /dev/ntsync, reopened by its path and joined to its instance (`offset`
    // says which), and one of that instance's objects, rebuilt from the
    // struct ntsync_ckpt after the record. Last, so no older kind is
    // renumbered.
    CKPT_FD_NTSYNC_DEV,
    CKPT_FD_NTSYNC,
    // A regular file whose name is gone: a file, opened from the one the
    // restore made again. `pipe_inode` says which (kernel/checkpoint/backing.inc).
    CKPT_FD_DELETED,
    // A Landlock ruleset, described after the record (kernel/landlock.h).
    CKPT_FD_LANDLOCK,
    // A fanotify group, described after the record (kernel/fanotify.c).
    CKPT_FD_FANOTIFY,
    // A program of a cgroup's devices, described after the record (kernel/bpf.h).
    CKPT_FD_BPF_PROG,
    // A POSIX message queue: a struct mq_fd_ckpt after the record.
    CKPT_FD_MQUEUE,
    // A userfaultfd, described after the record (kernel/userfaultfd.c).
    CKPT_FD_USERFAULTFD,
};

// Which KIND of terminal a process's standard streams were on. The two are
// not interchangeable: the console is the system's, lives at a fixed path and
// is simply re-opened, while a pseudo-terminal is a WINDOW -- created by the
// UI, destroyed with it -- and comes back only by making a new one and handing
// it to the UI to adopt. Collapsing the second into the first is what a
// restored session looked like before this existed: alive, correct, and
// talking to a terminal nobody was looking at, while the app started a fresh
// shell in the window the user could see.
enum ckpt_tty_kind {
    CKPT_TTY_NONE = 0,
    CKPT_TTY_CONSOLE,
    CKPT_TTY_PTS,
};

// ISH_CHECKPOINT_DEBUG=1 traces every record on the way out and on the way
// back. On the HOST's stderr, not the guest's: at restore time the guest has
// no descriptors yet, and at save time the thing being diagnosed is usually
// which descriptor the guest is holding.
static bool ckpt_debug(void) {
    // Read once. This is consulted from the syscall path, where a getenv per
    // call would be a measurable cost for a diagnostic that is off.
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("ISH_CHECKPOINT_DEBUG");
        cached = e != NULL && e[0] != '\0' && e[0] != '0';
    }
    return cached != 0;
}
#define CKPT_TRACE(...) do { \
    if (ckpt_debug()) { fprintf(stderr, "checkpoint: " __VA_ARGS__); } \
} while (0)

// The flags a descriptor is REOPENED with. fd->flags keeps everything the
// original open() was given, and handing that back verbatim replayed the
// open's side effects: O_TRUNC emptied the file -- `cmd > out` running across
// a suspend came back with everything written before it replaced by NULs up
// to the restored offset -- and O_CREAT|O_EXCL made an existing file EEXIST,
// which the degrade then turned into /dev/null. A reopen finds what is there;
// it never creates, truncates or makes an anonymous file.
static int ckpt_reopen_flags(uint32_t flags) {
    // (O_DIRECTORY beside it says that the open named a directory, not that the
    // file is one.)
    if (flags & O_TMPFILE_)
        flags &= ~O_DIRECTORY_;
    return (int) flags & ~(O_CREAT_ | O_EXCL_ | O_TRUNC_ | O_TMPFILE_);
}

static const char *ckpt_kind_name(uint32_t kind) {
    switch (kind) {
        case CKPT_FD_FILE: return "file";
        case CKPT_FD_DIR: return "dir";
        case CKPT_FD_TTY: return "tty";
        case CKPT_FD_CHR: return "chr";
        case CKPT_FD_PIPE: return "pipe";
        case CKPT_FD_REF: return "ref";
        case CKPT_FD_STDIO: return "stdio";
        case CKPT_FD_SOCKET: return "sock";
        case CKPT_FD_PTY_MASTER: return "ptmx";
        case CKPT_FD_PTY_SLAVE: return "pts";
        case CKPT_FD_EPOLL: return "epoll";
        case CKPT_FD_EVENTFD: return "evfd";
        case CKPT_FD_SIGNALFD: return "sigfd";
        case CKPT_FD_TIMERFD: return "tmrfd";
        case CKPT_FD_INOTIFY: return "inotf";
        case CKPT_FD_PIDFD: return "pidfd";
        case CKPT_FD_MEMFD: return "memfd";
        case CKPT_FD_FIFO: return "fifo";
        case CKPT_FD_NSFS: return "nsfs";
        case CKPT_FD_NTSYNC_DEV: return "ntdev";
        case CKPT_FD_NTSYNC: return "ntobj";
        case CKPT_FD_DELETED: return "gone";
        case CKPT_FD_LANDLOCK: return "llock";
        case CKPT_FD_BPF_PROG: return "bpf";
        case CKPT_FD_MQUEUE: return "mqueue";
        case CKPT_FD_USERFAULTFD: return "uffd";
        case CKPT_FD_FANOTIFY: return "fanotify";
        default: return "?";
    }
}

struct ckpt_header {
    char magic[8];
    uint32_t version;
    uint32_t abi;
    uint32_t cpu_state_size;   // struct cpu_state is written as bytes
    uint32_t page_size;
    uint64_t build_fingerprint;
    uint32_t n_tasks;
    uint64_t total_pages;
    // WHICH console, and which device it has to be. The CLI's is /dev/tty1
    // (4:1) and the app's is /dev/console (5:1) -- a session that came back on
    // the other one would be talking to a terminal nobody is looking at.
    // create_stdio checks the major/minor and falls back to an adhoc node if
    // they do not match, so both halves travel.
    char console[64];
    uint32_t console_major, console_minor;
    // The UTS namespace: the guest's own state, and nothing on the resume path
    // puts it back. The app seeds the hostname while provisioning /etc/hostname
    // on a fresh boot, which a resume skips entirely -- so a restored shell
    // kept the name it had cached and every shell started afterwards disagreed
    // with it, two shells on one rootfs apparently on different machines.
    char hostname[UTS_NAME_LENGTH];
    char domainname[UTS_NAME_LENGTH];
    unsigned char boot_id[16];
    // How many tmpfs mounts are described between this header and the first
    // task record. See the tmpfs contents section below.
    uint32_t n_tmpfs;
    // How many struct ckpt_mount come before those: every other mount.
    uint32_t n_mounts;
    // How many epoll registrations follow the last task record.
    uint32_t n_epoll_regs;
    // How many struct ckpt_backing_rec follow the tmpfs contents.
    uint32_t n_backings;
    // How many bytes of namespaces come first of all (ckpt_ns_save).
    uint64_t ns_size;
    // How many bytes of cgroups come after the mounts (cgroup2_ckpt_save).
    uint64_t cgroups_size;
    // And of semaphore sets and message queues after those (sysv_ckpt_save).
    uint64_t sysv_size;
    // And of keys after those (keys_ckpt_save).
    uint64_t keys_size;
    // And of /proc/sys settings after those (sysctl_ckpt_save).
    uint64_t sysctl_size;
    // And of the machine's own links after those (net_vif_ckpt_save).
    uint64_t links_size;
    // And of the packet filter's rules after those (net_nf_ckpt_save).
    uint64_t rules_size;
    // The guest's clocks at the freeze, and the host's wall clock with them
    // (struct guest_clock_reading). Without them a restored machine's clocks
    // restarted at zero, and every absolute CLOCK_MONOTONIC deadline in the
    // image -- Python's time.sleep is one -- waited an extra "uptime at the
    // save". The restore continues MONOTONIC from these and advances BOOTTIME
    // by the wall-clock time the machine spent stopped (guest_clock_resume).
    int64_t clock_monotonic_ns, clock_boottime_ns, clock_raw_ns;
    int64_t clock_realtime_ns;
    int64_t clock_boot_time;
    // What the machine has used, by /proc/stat: the time of what had ended by
    // the save is in no task.
    struct guest_cpu_usage_saved cpu_usage;
    // The root the machine was running on (checkpoint_root_identity), and its
    // name for the refusal. A session is its processes' view of ONE
    // filesystem: every descriptor reopens by path, every mapping names a file
    // in it. Resumed on another root, those paths still resolved -- in the
    // wrong files. Saved on Devuan and resumed on Alpine, the "Devuan" shell
    // read Alpine's /etc/os-release, and a descriptor open for writing would
    // have written into Alpine. 0 means the root had no identity to record.
    uint64_t root_identity;
    char root_name[64];
};

struct ckpt_task {
    uint32_t pid, ppid, pgid, sid;
    // The namespaces it is in, by number: see namespaces.inc.
#define CKPT_TASK_NS 10
    uint64_t ns[CKPT_TASK_NS];
    uint32_t n_maps, n_fds;
    uint32_t abi;
    // A zombie: no address space, no descriptors, nothing but an exit status
    // its parent has not collected yet. Recorded because dropping it turns the
    // parent's wait() into a hang on the far side of a restore.
    uint32_t zombie, exit_code;
    // What a child sends its parent when it dies. Set by clone() from the
    // flags; zero on a freshly built task, which is exactly what a restored
    // child was getting -- it exited cleanly, sent nothing, and its parent's
    // wait() never returned. The rest travel with it for the same reason:
    // nothing else puts them back.
    int32_t exit_signal, pdeath_signal, nice;
    // The policy, its SCHED_RESET_ON_FORK flag (bit 30), and since 579 the
    // realtime priority in bits 8 to 15, which no policy or flag uses.
#define CKPT_SCHED_RT_PRIORITY_SHIFT 8
#define CKPT_SCHED_RT_PRIORITY_MASK 0xff00
    // Since 580, the I/O priority too: its class in bits 19 and 20, over its
    // level in bits 16 to 18.
#define CKPT_IOPRIO_SHIFT 16
#define CKPT_IOPRIO_MASK 0x1f0000
    int32_t sched_policy;
    uint64_t robust_list;
    // Whether it has exec'd, and since 580 the first 31 bits of its CPU mask from
    // bit 1 up. (0 there, as every older save has it, is no mask.)
    uint32_t did_exec;
    // The terminal this process's standard streams were on: enum ckpt_tty_kind,
    // and for a pty the number and path it had. The path is kept for the trace
    // and for the refusal message; nothing re-opens it, because the pty it
    // names is gone.
    uint32_t tty_kind;
    uint32_t tty_num;
    char tty_path[64];
    // The terminal's SESSION and FOREGROUND process group. Not decoration:
    // a read from a terminal by a process outside the foreground group is
    // EIO when the shell has SIGTTIN ignored, which every interactive shell
    // does -- so a restored session whose terminal came back with the wrong
    // foreground group read EIO on its first prompt and exited. Letting the
    // first process to open the new terminal claim it gave the LOGIN's group,
    // never the shell's.
    int32_t tty_session, tty_fg_group;
    // And the line discipline, byte for byte. A shell puts its terminal into
    // raw mode for its own line editing and puts it back when it exits; a
    // terminal rebuilt with the driver's defaults has ECHO on under a shell
    // that is still echoing for itself, so every keystroke came back twice.
    // The window size travels with it -- the UI re-syncs its own size a moment
    // later, but until it does the guest should not think the terminal changed
    // shape.
    struct termios_ tty_termios;
    struct winsize_ tty_winsize;
    // A NATIVE task. There is no address space to photograph and no register
    // file that means anything -- it is a C function on a host thread -- so
    // what travels is the program's name, the argv it was given, and the state
    // it produced about itself. n_maps is 0 and no cpu_state follows; the
    // three blobs below do, in this order, each NUL-terminated.
    uint32_t native;
    uint32_t native_name_len, native_argv_len, native_state_len, native_env_len;
    // The child a native exec stand-in was waiting on, or 0 (struct task's
    // native_standin_child). Such a task comes back as that wait, never by
    // running its program -- and so the command -- a second time.
    uint32_t native_standin_child;
    uint32_t uid, gid, euid, egid, suid, sgid, fsuid, fsgid;
    uint32_t umask;
    char comm[16];
    uint64_t blocked, pending;
    uint64_t altstack, altstack_size;
    uint64_t clear_tid;
    uint64_t brk, start_brk, vdso, stack_start;
    // The room set aside for the heap (struct mem's brk_reserve_start).
    uint64_t brk_reserve_start, brk_reserve_end;
    // SysV attachments, each a struct shm_ckpt_region after the maps.
    uint32_t n_shm_regions;
    uint64_t argv_start, argv_end, env_start, env_end, auxv_start, auxv_end;
    uint32_t n_sigactions;
    uint32_t cwd_len, root_len;
    // The address space's SHAPE, which the ELF loader sets per guest
    // architecture and which nothing else puts back. Without page_limit a
    // restored arm64 guest gets a fresh mm's default -- a 32-bit one -- and
    // every mapping above 4 GiB fails to map with ENOMEM, which is what the
    // first restore attempt did.
    uint64_t page_limit, mmap_floor, mmap_ceiling;
    uint64_t stack_top, stack_limit_pages;
    // THREADS, and anything else that shares with another task. tgid is the
    // thread group. Each owner names the EARLIER task in the image that holds
    // the same address space, descriptor table, fs info or signal handlers --
    // 0 when this task's own follow in this record. A task that shares its
    // address space writes no maps (n_maps is 0) and one that shares its table
    // writes no descriptors (n_fds is 0): the owner's record carries them.
    //
    // Before these, every task was a process. A three-thread rsyslogd came
    // back as three processes, each with a private copy of what had been one
    // address space -- the image held it three times -- so a futex wake, a
    // queue, anything one thread handed another, stopped crossing between
    // them, and nothing said so.
    uint32_t tgid;
    uint32_t mm_owner, files_owner, fs_owner, sighand_owner;
    // A thread group's leader that EXITED while other threads of its process
    // run on. Linux keeps it as a zombie; AOK keeps it in the pid table, off
    // its group's thread list and holding nothing (kernel/exit.c), because
    // the group's exit is reported as the leader's -- to the leader's parent,
    // with the leader's exit signal. Recorded like a zombie, with no maps and
    // no descriptors; `zombie` is 0. Without it the image had threads whose
    // process it did not have.
    uint32_t departed;
    // When it started, in uptime ticks (/proc/<pid>/stat's starttime). The
    // restored uptime goes on from the image's, so this still means what it
    // did; the restore's own clock reading would make every process look as
    // though it had started at the restore.
    uint64_t start_time_ticks;
    // And what it had used: its CPU time went back to nothing at a restore, and
    // its process's, which only ever go up.
    struct task_usage_ckpt usage;
    // The syscall this task was parked in, rewound to run again, and what it
    // had left. A sleep or a poll-family wait the freeze interrupted carries
    // its deadline into the call that re-executes it (struct task's
    // sleep_restart_deadline and poll_restart_deadline); here it travels on
    // the guest clock Linux would count it on (kernel/timer_ckpt.h), because a
    // host deadline means nothing to the next run. Without it the call started
    // its whole timeout again after the restore: `sleep 5`, frozen 3 s in,
    // slept 5 s more. And whether a handler that runs before the call does
    // cancels the restart, which is Linux's answer and was lost with the task.
    uint32_t sleep_restart_valid, sleep_restart_clock;   // the sleep's guest clockid
    int64_t sleep_restart_value_ns;
    uint32_t poll_restart_valid, restart_pending;        // bit 0 NOHAND, bit 1 SYS
    int64_t poll_restart_value_ns;
    // And any other timed wait's (struct task's timed_restart_deadline).
    uint32_t timed_restart_valid, timed_restart_pad;
    int64_t timed_restart_value_ns;
    // Signals sent and not yet taken, each a struct ckpt_sigqueue after the
    // descriptors: this task's own, and -- in the record of the task that
    // holds its signal handlers for the others (sighand_owner 0) -- the
    // process's. The pending sets are rebuilt from them. `pending` alone came
    // back before these, as a bit with no signal behind it: never delivered,
    // since delivery takes from the queue, and ending every wait at once,
    // since the waits ask the bit. A blocked SIGALRM was lost, and unblocked,
    // it spun. (`pending` still carries a native program's, as before.)
    uint32_t n_sigqueue, n_group_sigqueue;
    // Its process's timers follow the signals: a struct group_timers_ckpt and
    // its POSIX timers. In the record of the process's first task in the
    // image that is running -- not a departed leader, whose group lives on in
    // its threads -- and never a native program's, which is re-launched and
    // arms its own.
    uint32_t group_timers;
    // An executable that is a memfd -- fexecve of one, as runc and crun run
    // themselves -- has no path to reopen ("/memfd:name (deleted)"), so the
    // link came back empty and a runtime re-executing itself through
    // /proc/self/exe failed. It travels as a memfd description instead
    // (memfd_ckpt_describe), this many bytes after the exe path, and comes back
    // as a description of the same memfd as any descriptor of it in the image.
    // 0: no memfd, or one past CKPT_MEMFD_MAX, whose link restores empty.
    uint32_t exe_memfd_len;
    // The executable behind /proc/<pid>/exe (mm->exefile), as a path after the
    // root's, in the record that owns the address space. It came back empty:
    // readlink /proc/self/exe failed in every restored process, and ktop, which
    // reads the ELF header through that link, showed "?" as the architecture of
    // all of them.
    uint32_t exe_len;
    // The rest of the credentials. Only the uids and gids travelled, so every
    // restored task kept what the RESTORING task had: root's full capability
    // set and its supplementary groups, for a uid-1000 shell as much as for
    // init -- a restore was a privilege escalation. The groups follow the exe
    // path, ngroups uint32s.
    uint32_t cap_effective[2], cap_permitted[2], cap_inheritable[2], cap_ambient[2];
    // A capability dropped from it stays dropped: restored with the restoring
    // task's full set instead, it would come back at the next exec.
    uint32_t cap_bounding[2];
    uint32_t keepcaps;
    uint32_t ngroups;
    // PR_SET_NO_NEW_PRIVS (struct task's no_new_privs). A sandbox sets it and
    // then runs what it does not trust; restored without it, the process could
    // gain privilege from a set-id binary again, and there is no way for it
    // to find out.
    uint32_t no_new_privs;
    // seccomp (kernel/seccomp.h): the mode, and the filters as programs,
    // oldest first. Restored without them a sandboxed process would come back
    // unconfined, which it has no way to notice. seccomp_nprogs records follow
    // the supplementary groups, each a struct ckpt_seccomp_prog and its
    // instructions.
    uint32_t seccomp_mode;
    uint32_t seccomp_nprogs;
    // Landlock (kernel/landlock.h), for the same reason: landlock_ckpt_export's
    // block, this long, after the filters.
    uint32_t landlock_len;
    // The process is not dumpable (struct tgroup's undumpable): a restore must
    // not open it up to its user's ptrace and /proc.
    uint32_t undumpable;
    // struct tgroup's two beside it.
    uint32_t exec_in_user_ns;
    uint32_t coredump_filter_diff;
    uint32_t thp_disabled;
    uint32_t child_subreaper;   // whose orphans come to it: a container's supervisor
    uint32_t membarrier_private_expedited;
    int32_t oom_score_adj;
    // Its rseq area, and the CPU number that was in it.
    int32_t rseq_cpu;
    uint32_t rseq_len, rseq_sig;
    uint64_t rseq_area;
    uint32_t mdwe;      // PR_SET_MDWE's, the address space's
    uint32_t io_flusher;
    uint64_t timer_slack, default_timer_slack;
    // personality(2), the process's: READ_IMPLIES_EXEC decides whether what
    // it maps from now on is executable, so a pre-NX program restored without
    // it would fault on code that ran before the save. (An image from before
    // version 20 is refused outright: its 64-bit processes have no [sigpage],
    // and their signal handlers would return onto a stack that no longer
    // executes.)
    uint32_t personality;
};

struct ckpt_seccomp_prog {
    uint32_t log;
    uint32_t abi;   // enum guest_abi: whose calls it was written for
    uint32_t len;   // classic BPF instructions, 8 bytes each, follow
};
// More filters than any path could run through (each costs at least five of
// Linux's 32768-instruction budget): a sanity bound for a damaged image.
#define CKPT_MAX_SECCOMP_PROGS 8192
#define CKPT_LANDLOCK_MAX (64u << 20)

struct ckpt_map {
    uint64_t start;    // guest address
    uint64_t pages;
    uint32_t flags;    // P_*; for CKPT_MAP_RESERVED, struct mem_lazy_map's
    uint32_t kind;     // enum ckpt_map_kind. Was `reserved`, always 0, in v4.
    // CKPT_MAP_BACKED: which backing, where in it the first page is, and how
    // the mapping's own descriptor was open (CKPT_BACK_READ, _WRITE).
    uint32_t backing, access;
    uint64_t offset;
};

// How a file behind a mapping was open.
#define CKPT_BACK_READ 1u
#define CKPT_BACK_WRITE 2u
// And of one with no name, that it has had none yet and may be given one.
#define CKPT_BACK_NAMELESS 4u

// What follows a map record. A lazy anonymous reservation (emu/memory.h,
// struct mem_lazy_map) is address space the guest has mapped with no page-table
// entries yet, so a walk of the entries does not see it. Version 4 walked only
// the entries, and a restored process lost every reservation: a JVM's PROT_NONE
// heap came back as a hole that the next mmap could land in (SEGV_MAPERR where
// the heap had given SEGV_ACCERR), and the untouched tail of a large RW mapping
// faulted on the first write. That got worse when splits began leaving the
// remainders of a reservation reserved rather than materialised. Writing them
// out as zero pages instead would be correct and cost the whole reservation in
// the image -- 537 MB for one committed page in a 512 MB heap -- so a
// reservation travels as a range, with no bytes, and is reserved again.
enum ckpt_map_kind {
    // The pages' bytes follow, in groups of CKPT_PAGE_GROUP pages: a uint64 with
    // a bit set for each page of the group that is not all zeroes, then those
    // pages. A page left out costs nothing here or when it is restored.
    CKPT_MAP_PAGES = 0,
    CKPT_MAP_RESERVED = 1,    // nothing follows
    CKPT_MAP_BACKED = 2,      // nothing follows: kernel/checkpoint/backing.inc
    CKPT_MAP_EMPTY = 3,       // entries with no memory behind them; nothing follows
    // Not a mapping but a range of those already named that mseal() sealed;
    // after all of them, since sealed memory cannot be mapped over.
    CKPT_MAP_SEALED = 4,
};
#define CKPT_PAGE_GROUP 64

#define CKPT_LANDLOCK_NO_TRUNCATE 1
#define CKPT_LANDLOCK_NO_IOCTL 2
struct ckpt_fd {
    uint32_t fd;
    uint32_t cloexec;
    uint32_t flags;
    uint32_t kind;
    uint64_t offset;
    uint32_t path_len;
    // WHICH struct fd this is, not just which number it sits at.
    //
    // Two descriptors that are the same object have to come back as the same
    // object: a shell and the child it forked share one struct fd for a
    // redirected file, and giving each its own on restore gives them
    // independent offsets -- the child's reads stop advancing the parent's
    // position, which is the bug `while read; done < file | ...` is made of.
    // The first record for an id describes it; every later one is a
    // CKPT_FD_REF naming it.
    uint32_t id;
    // What Landlock settled when it was opened: CKPT_LANDLOCK_*.
    uint32_t landlock;
    uint32_t reserved0;
    // CKPT_FD_PIPE: the inode both ends share (fs/pipe.c), so a pair held by
    // two different processes is rebuilt as ONE pipe; which end this is; and
    // how much it holds (0 in an image from before F_SETPIPE_SZ was heeded). `offset` carries the number of bytes that were still in it, which
    // follow the record for a read end.
    union {
        struct {
            uint64_t pipe_inode;
            uint32_t pipe_write_end;
            uint32_t pipe_capacity;
            uint32_t fifo_awaits_writer; // fifo_file_awaits_writer
        };
        // CKPT_FD_PTY_MASTER: who owned its slave, and the slave's mode --
        // what login or sshd set with fchown/fchmod once they knew whose
        // terminal it was. The pair is rebuilt by opening /dev/ptmx again, and
        // without this the slave comes back owned by root: the user's shell
        // can no longer open its own terminal, and neither can anything it
        // runs. pty_owner_known is 0 when the master had no slave to ask.
        struct {
            uint32_t pty_uid, pty_gid, pty_perms, pty_owner_known;
            // And the slave's: the devpts it is one of, 0 for the machine's, and
            // its number there (pty_want).
            uint32_t pty_instance, pty_index;
        };
    };
    // Who its signals go to, and how (struct fd's owner and async).
    int32_t owner;
    uint32_t owner_uid, owner_euid;
    int32_t async_fd;
    uint32_t async_sig;
    uint32_t async_flags;   // CKPT_ASYNC_*
};
#define CKPT_ASYNC_ON 1
#define CKPT_ASYNC_TID 2

// ------------------------------------------------------------------ status

static lock_t ckpt_lock = LOCK_INITIALIZER;
static struct checkpoint_status ckpt_status;
static char ckpt_pending_path[PATH_MAX];
static bool ckpt_pending;
static bool ckpt_pending_halt;
// Who asked: the task that wrote to /proc/ish/checkpoint. See
// checkpoint_run_pending for why it matters which task takes the request.
static pid_t_ ckpt_pending_pid;
static char ckpt_session_path[PATH_MAX];

// A root is its data directory's host inode. Not its name: the app renames
// roots, and a renamed root is still the same files. Not its path either,
// which on a device carries the app container's UUID. The inode survives a
// rename, and a COPY never has it -- an import, an exported root brought back,
// a snapshot, a `cp -R` of the directory -- each is another filesystem that
// merely starts out equal, and a session resumed on it would carry on writing
// into files it never saw. fakefs tells a copied root from its original the
// same way (meta.db's db_inode, fs/fake-db.c).
uint64_t checkpoint_root_identity(const char *root_data_dir) {
    struct stat st;
    if (root_data_dir == NULL || stat(root_data_dir, &st) != 0)
        return 0;
    return (uint64_t) st.st_ino;
}

// The same for the root this machine is running on, read from its mount's own
// descriptor -- that data directory, opened (realfs_mount). And a name for it:
// the directory holding "data" for a fakefs root (roots/<name>/data), the
// directory itself otherwise.
static uint64_t ckpt_running_root(char *name, size_t name_size) {
    name[0] = '\0';
    struct mount *root = mount_find("");
    if (root == NULL)
        return 0;
    uint64_t id = 0;
    struct stat st;
    if (root->root_fd >= 0 && fstat(root->root_fd, &st) == 0)
        id = (uint64_t) st.st_ino;
    const char *src = root->source != NULL ? root->source : "";
    size_t len = strlen(src);
    while (len > 1 && src[len - 1] == '/')
        len--;
    if (len > 5 && strncmp(src + len - 5, "/data", 5) == 0)
        len -= 5;
    const char *base = src + len;
    while (base > src && base[-1] != '/')
        base--;
    snprintf(name, name_size, "%.*s", (int) (src + len - base), base);
    mount_release(root);
    return id;
}

static uint64_t ckpt_fingerprint(void);

int checkpoint_peek(const char *host_path, struct checkpoint_image_info *out) {
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(host_path, "rb");
    if (f != NULL)
        setvbuf(f, NULL, _IOFBF, 1 << 20);   // see checkpoint_save's note
    if (f == NULL)
        return errno_map();
    // fread directly rather than this file's rd(): peek sits above it, and a
    // header short read is simply "not an image" rather than an I/O policy.
    struct ckpt_header h;
    size_t got = fread(&h, 1, sizeof(h), f);
    fclose(f);
    if (got != sizeof(h))
        return _EINVAL;
    if (memcmp(h.magic, CKPT_MAGIC, sizeof(h.magic)) != 0)
        return _EINVAL;   // not one of ours at all
    out->version = h.version;
    out->abi = h.abi;
    out->tasks = h.n_tasks;
    out->pages = h.total_pages;
    // The header's hostname is not required to be terminated; the picker is
    // going to hand this straight to a string API.
    size_t n = sizeof(h.hostname) < sizeof(out->hostname) - 1
             ? sizeof(h.hostname) : sizeof(out->hostname) - 1;
    memcpy(out->hostname, h.hostname, n);
    out->hostname[n] = '\0';
    // The same tests checkpoint_restore makes before it changes anything. The
    // fingerprint used to be left out, so after a rebuild the picker offered
    // an image the restore was certain to refuse, and "Resume" booted instead.
    out->loadable = h.version == CKPT_VERSION && h.page_size == PAGE_SIZE &&
            h.build_fingerprint == ckpt_fingerprint() &&
            h.cpu_state_size == sizeof(struct cpu_state);
    // Only a header of this version has these fields where this build reads
    // them; in any other it is whatever followed a shorter header.
    if (h.version == CKPT_VERSION) {
        out->root = h.root_identity;
        h.root_name[sizeof(h.root_name) - 1] = '\0';
        snprintf(out->root_name, sizeof(out->root_name), "%s", h.root_name);
    }
    return 0;
}

void checkpoint_get_status(struct checkpoint_status *out) {
    lock(&ckpt_lock, 0);
    *out = ckpt_status;
    unlock(&ckpt_lock);
}

static void ckpt_status_clear_refusal(void) {
    lock(&ckpt_lock, 0);
    ckpt_status.last_refusal[0] = '\0';
    unlock(&ckpt_lock);
}

static void ckpt_refuse(const char *fmt, ...) {
    va_list ap;
    lock(&ckpt_lock, 0);
    va_start(ap, fmt);
    vsnprintf(ckpt_status.last_refusal, sizeof(ckpt_status.last_refusal), fmt, ap);
    va_end(ap);
    // Traced as well as recorded. Under ISH_CHECKPOINT_DEBUG a refusal was the
    // one thing the checkpoint did NOT say: last_refusal is readable only from
    // inside the guest or from the app's own UI, and a device whose save runs
    // as the app is backgrounded has neither -- the reason went nowhere a
    // console capture could see it, and a refused save looked like a save that
    // had simply stopped.
    CKPT_TRACE("refused: %s\n", ckpt_status.last_refusal);
    unlock(&ckpt_lock);
}

// The build's own fingerprint. struct cpu_state travels as raw bytes -- it is
// hundreds of fields across four guest architectures and transcribing it would
// be a second copy to keep in step -- so an image from another build must be
// refused rather than reinterpreted. Its size plus the compile timestamp is
// enough: the same binary always agrees, and a rebuild never does.
static uint64_t ckpt_fingerprint(void) {
    static const char stamp[] = __DATE__ __TIME__;
    uint64_t h = 1469598103934665603ULL;   // FNV-1a
    for (const char *p = stamp; *p; p++) {
        h ^= (unsigned char) *p;
        h *= 1099511628211ULL;
    }
    h ^= sizeof(struct cpu_state);
    h *= 1099511628211ULL;
    h ^= sizeof(struct ckpt_task);
    return h;
}

#include "kernel/checkpoint/freezer.inc"

#include "kernel/checkpoint/save.inc"

#include "kernel/checkpoint/save_mounts.inc"

#include "kernel/checkpoint/save_tmpfs.inc"

static bool ckpt_task_as_killed(struct task *t);
static bool ckpt_task_departed(struct task *t);
#include "kernel/checkpoint/namespaces.inc"

#include "kernel/checkpoint/save_fds.inc"

#include "kernel/checkpoint/backing.inc"

#include "kernel/checkpoint/save_task.inc"

#include "kernel/checkpoint/restore.inc"

#include "kernel/checkpoint/restore_backing.inc"

#include "kernel/checkpoint/restore_ttys.inc"

#include "kernel/checkpoint/restore_task.inc"
// ------------------------------------------------------------ the trigger

static _Atomic bool ckpt_guest_control;

void checkpoint_set_guest_control(bool allowed) {
    atomic_store_explicit(&ckpt_guest_control, allowed, memory_order_release);
}

bool checkpoint_guest_control(void) {
    return atomic_load_explicit(&ckpt_guest_control, memory_order_acquire);
}

void checkpoint_set_session(const char *host_path) {
    lock(&ckpt_lock, 0);
    snprintf(ckpt_session_path, sizeof(ckpt_session_path), "%s",
             host_path != NULL ? host_path : "");
    unlock(&ckpt_lock);
}

const char *checkpoint_session(void) {
    // Read without the lock: it is written once, by the entry point, before
    // any guest task exists.
    return ckpt_session_path;
}

int checkpoint_request(const char *host_path, bool and_halt) {
    // Refuse NOW for anything that would stop the deferred save from
    // happening at all -- see the note in checkpoint.h.
    int err = ckpt_check_scope();
    if (err < 0) {
        lock(&ckpt_lock, 0);
        ckpt_status.last_err = err;
        unlock(&ckpt_lock);
        return err;
    }
    lock(&ckpt_lock, 0);
    snprintf(ckpt_pending_path, sizeof(ckpt_pending_path), "%s", host_path);
    ckpt_pending = true;
    ckpt_pending_halt = and_halt;
    ckpt_pending_pid = current != NULL ? current->pid : 0;
    ckpt_status.last_err = 0;
    ckpt_status.last_refusal[0] = '\0';
    unlock(&ckpt_lock);
    return 0;
}

// Whether the task that asked for a pending checkpoint can still take it.
static bool ckpt_asker_alive(pid_t_ asker) {
    complex_lockt(&pids_lock, 0);
    struct task *t = pid_get_task_global((dword_t) asker);
    bool alive = t != NULL && !t->zombie && !t->exiting;
    unlock(&pids_lock);
    return alive;
}

// The request is taken by the task that MADE it, at its next boundary -- "one
// pass later", with nothing of its own run in between.
//
// Any task used to take it, whichever reached the top of its loop first, and a
// busy one usually won: a child starting up makes a syscall every few
// microseconds, the shell that asked makes one only when it gets back. Taking
// the request is not freezing the machine, though -- the taker still has to
// get through checkpoint_save's own setup before ckpt_freeze_all stops
// anyone -- and in that gap the asker, finding nothing pending, went on
// running. `echo suspend > /proc/ish/checkpoint; echo after` printed "after"
// six times out of six with a busy child, and the image held a shell that was
// past its own suspend. checkpoint_restore.sh's two-process leg saw it about
// one run in six. Another task still takes it once the asker is gone -- one
// that asked and exited must not lose its suspend.
void checkpoint_run_pending(void) {
    char path[PATH_MAX];
    bool halt_after;
    // Every guest thread asks once per system call. The task that asked for the
    // save sees its own request; another gets to it one pass later.
    if (!__atomic_load_n(&ckpt_pending, __ATOMIC_RELAXED))
        return;
    lock(&ckpt_lock, 0);
    bool want = ckpt_pending;
    pid_t_ asker = ckpt_pending_pid;
    unlock(&ckpt_lock);
    if (!want)
        return;
    if (asker != 0 && (current == NULL || current->pid != asker) &&
            ckpt_asker_alive(asker))
        return;
    lock(&ckpt_lock, 0);
    want = ckpt_pending;
    if (want) {
        memcpy(path, ckpt_pending_path, sizeof(path));
        halt_after = ckpt_pending_halt;
        ckpt_pending = false;
    }
    unlock(&ckpt_lock);
    if (!want)
        return;

    // If the task that asked is ITSELF a native program, it describes itself
    // here. The freezer only asks the others -- this one is not frozen, it is
    // the one doing the freezing -- and its state, like theirs, exists only on
    // its own thread. Reached from native_checkpoint(), which is the only
    // place a native program comes back through.
    const struct native_program *self = native_program_running(current);
    if (self != NULL && self->ckpt_dump != NULL)
        ckpt_native_describe(self);

    // A suspend leaves every OTHER task frozen (CKPT_SAVE_AND_HALT), the same
    // as the app's own Suspend. It used to take the plain save, which thaws
    // the moment the image is written and BEFORE its fsync and rename -- so
    // the rest of the guest ran on through the slowest part of the save and
    // up to the exit below, writing to a root the image no longer described.
    // A refusal still thaws, whatever was asked: a guest that carries on is
    // the better outcome when there is no image to show for stopping it.
    int err = ckpt_save(path, halt_after ? CKPT_SAVE_AND_HALT : 0);
    if (err < 0) {
        lock(&ckpt_lock, 0);
        ckpt_status.last_err = err;
        CKPT_TRACE("save failed: %d -- %s\n", err,
                   ckpt_status.last_refusal[0] ? ckpt_status.last_refusal
                                               : "(no reason recorded)");
        unlock(&ckpt_lock);
        ckpt_native_forget(current);
        return;
    }
    ckpt_native_forget(current);

    if (!halt_after)
        return;

    // A SUSPEND: the image is written, so this guest's job is done and the
    // next launch is the one that continues it. Stopping the machine rather
    // than exiting the task -- an exit would run the guest's own shutdown,
    // and the image already describes a process that is very much alive.
    if (checkpoint_suspended_hook != NULL) {
        // An embedder that may not end its own process. Everything else is
        // parked already; this task is the one thing still running, and the
        // image has it one instruction past its request, so it must not take
        // another. See the hook's declaration.
        CKPT_TRACE("suspending: image written, machine stopped\n");
        checkpoint_suspended_hook(path);
        ckpt_park_for_good();
    }
    CKPT_TRACE("suspending: image written, halting\n");
    if (halt_hook != NULL)
        halt_hook(0);
    exit(0);
}
