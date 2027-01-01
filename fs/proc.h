#ifndef FS_PROC_H
#define FS_PROC_H

#include "fs/stat.h"
#include "misc.h"

struct proc_dir_entry;

struct proc_entry {
    struct proc_dir_entry *meta;
    unsigned long index;
    char **child_names;
    char *name;
    pid_t_ pid;
    sdword_t fd; // typedef might not have been read yet
    // A mapping in map_files: its pages, and its link's permission bits.
    uint64_t map_start, map_end;
    unsigned map_mode;
    struct proc_dir_entry *parent;
    // Set for a .readlink that readlink(2) itself asked for, clear for one the
    // path walk follows: see proc_readlink_shown.
    bool shown;
    // Which task `pid` meant when the path was looked up, for an entry under
    // /proc/<pid>: the number alone is looked up again by every handler, and
    // by then may name the next process to be given it, or the same process
    // running another program. Linux holds the struct pid, and for the files
    // about memory the mm (proc_mem_open); these are the same two bindings,
    // kept by value. `task_start` is the task's start time, which a recycled
    // number does not share; `mm_gen` is the task's count of address spaces
    // (struct task). Not `bound`: looked up some way that did not go through
    // a task's directory, and nothing is compared.
    bool bound;
    uint64_t task_start;
    unsigned mm_gen;
    // The network an open file under net/ is about, a reference, as Linux's has it:
    // whoever opened it may be in another by the time it is read.
    bool net_held;
    struct net_namespace *net_ns;
};
void proc_net_hold(struct proc_entry *entry);

struct fd;
struct mount;
struct task;

struct proc_data {
    char *data;
    size_t size;
    size_t capacity;
    // For an update: the open file the write came through, for the files
    // that ask who opened them (uid_map, gid_map, setgroups). NULL otherwise.
    struct fd *fd;
};

// Which pages of a process are what, and were written (fs/proc/pid_extra.inc).
#define PAGEMAP_SCAN_ 0xc0606610

struct proc_dir_entry {
    const char *name;
    mode_t_ mode;
    // The permission bits, for an entry whose bits depend on what it is about.
    mode_t_ (*getmode)(struct proc_entry *entry);
    // Whose it is, for one that is not root's or its process's.
    void (*getowner)(struct proc_entry *entry, uid_t_ *uid, uid_t_ *gid);
    
    // file with dynamic name
    void (*getname)(struct proc_entry *entry, char *buf);

    // file with custom show data function
    int (*show)(struct proc_entry *entry, struct proc_data *data);
    
    // file with a custom write function
    int (*update)(struct proc_entry *entry, struct proc_data *data);
    
    // file with custom pread functionality. flags are the opening fd's, so a
    // streaming entry can honour O_NONBLOCK -- /proc/kmsg blocks until there
    // is a new message otherwise, and a caller that asked not to block gets
    // exactly the hang it opened O_NONBLOCK to avoid.
    ssize_t (*pread)(struct proc_entry *entry, struct proc_data *data, off_t off, int flags);
    
    // file with custom pwrite functionality
    ssize_t (*pwrite)(struct proc_entry *entry, struct proc_data *data, off_t off);

    // symlink
    int (*readlink)(struct proc_entry *entry, char *buf);
    
    // file that takes device controls. `arg` is as the program gave it: a guest
    // address, for one that reads and answers there itself.
    int (*ioctl)(struct proc_entry *entry, dword_t cmd, guest_addr_t arg);

    // file whose readiness is not simply "always". Without this every procfs
    // file reports POLL_READ, which is right for the ones that answer from a
    // snapshot and wrong for a stream that can be caught up.
    int (*poll)(struct proc_entry *entry, off_t off);

    // remove
    int (*unlink)(struct proc_entry *entry);

    // directory with static list
    struct proc_children *children;

    // directory with dynamic contents
    bool (*readdir)(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry);

    struct proc_dir_entry *parent;
    int inode;

    // Only a caller that may inspect the entry's task -- Linux's
    // ptrace_may_access(PTRACE_MODE_READ_FSCREDS), task_ptrace_may_access --
    // may open it, read it as a link, or look anything up inside it; anyone
    // else gets EACCES. For what describes a process's address space, open
    // files, working directory and executable: Linux gates each of these the
    // same way (mm_access, proc_fd_access_allowed), so another user's process
    // shows its status and cmdline but not its memory map or its files.
    bool ptrace_read;
    // Root's, though it is in a process's directory: /proc/<pid>/net's files
    // are the network's, not the process's.
    bool of_root;
};

// The gate described at ptrace_read, for the task an entry names. True when
// the task is gone: the entry's own handler reports that.
bool proc_entry_may_read(struct proc_entry *entry);

// A process may always list its own /proc/<pid>/fd and name its own threads,
// whoever the files belong to (Linux's proc_fd_permission and
// proc_tid_comm_permission): they are root's while it is undumpable. For a
// caller the mode has refused.
bool proc_permits_own(struct mount *mount, const char *path, struct fd *fd);
bool proc_pid_permits_own(const struct proc_dir_entry *meta, const struct proc_dir_entry *parent);

struct proc_children {
    size_t count;
    struct proc_dir_entry entries[];
};

#define PROC_CHILDREN(...) { .count = sizeof((struct proc_dir_entry[])__VA_ARGS__) / sizeof(struct proc_dir_entry), .entries = __VA_ARGS__ }

// The file mapped at exactly [start, end) of `task`, retained: what a name in
// /proc/<pid>/map_files stands for. NULL if there is none.
struct fd *proc_map_file_retain(struct task *task, uint64_t start, uint64_t end);

// open(2) on a /proc/pid/ns/* magic link: returns a namespace fd (NULL if
// name is not a namespace entry -- caller falls back to path resolution).
struct net_namespace;
struct fd *proc_net_ns_fd(struct net_namespace *ns);
// (`pid` is the machine's number.)
struct fd *proc_ns_open(int pid, const char *name);
// For setns(2): false if `fd` is not a namespace fd; otherwise its CLONE_NEW*
// type, and the UTS or IPC namespace it holds (NULL for the other kinds, of
// which there is only the initial one). `ns` is borrowed from the fd.
bool proc_ns_fd_info(struct fd *fd, unsigned *nstype, void **ns);
// A namespace bound to a file (`mount --bind /proc/self/ns/net /run/netns/x`), which
// is how one is kept with nobody in it: a mount of nsfs, holding it. The mount's
// source is what a link to the namespace says ("net:[4026532201]").
extern const struct fs_ops nsfs;
int nsfs_mount(struct fd *ns_fd, const char *point, int flags);
// Whether a namespace fd refers to the system's own namespace of its kind --
// every kind but UTS and IPC has only that one. What a checkpoint can carry.
bool proc_ns_fd_is_initial(struct fd *fd);
// A namespace fd's /proc/<pid>/fd link text, as Linux prints it: "pid:[ino]".
// False if `fd` is not a namespace fd.
bool proc_ns_fd_link(struct fd *fd, char *buf, size_t size);
// A namespace fd for the system's namespace of kind `nstype` (CLONE_NEW*_),
// as kernel/checkpoint.c rebuilds one. ERR_PTR on an unknown kind.
struct fd *proc_ns_fd_initial(unsigned nstype);

// The task an entry is about, a reference for proc_put_task: a zombie too, NULL
// when its number is another's by now.
struct task *proc_get_task(struct proc_entry *entry);
void proc_put_task(struct task *task);

// A "KEY:" line with one of a task's ids in each pid namespace from the
// reader's down to the task's own.
void proc_show_ns_ids(struct proc_data *buf, const char *key, struct task *task, pid_t_ id);

// /proc/<pid>/net, which /proc/net is a link to the reader's own of.
extern struct proc_children proc_net_children;
bool proc_net_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry);
// Fills in the directory whose contents they are.
void proc_net_init(struct proc_dir_entry *net_dir);

extern struct proc_dir_entry proc_root;
extern struct proc_dir_entry proc_pid;
extern const struct fd_ops procfs_fdops;
bool proc_fd_can_epoll(struct fd *fd);
extern struct proc_children proc_ish_children;
extern struct proc_children proc_sys_children;
extern struct proc_dir_entry proc_root_entries[];

int proc_show_mountinfo(struct proc_entry *entry, struct proc_data *buf);
// Wakes pollers of every open mountinfo fd (fs/proc.c). Call after any
// guest-visible mount-table change (mount/umount/move_mount/...), with
// mounts_lock NOT held. libmount's kernel mount monitor (systemd) depends
// on an edge per change; see the comment at the definition.
void proc_mountinfo_notify_changed(void);
// procfs's readlink for readlink(2), as against for the path walk (the fs
// op). The /proc/<pid>/{fd/N,cwd,root,exe} links answer these differently in
// one case, a lazily unmounted bind: see generic_getpath_shown.
ssize_t proc_readlink_shown(struct mount *mount, const char *path, char *buf, size_t bufsize);
// The pid namespace whose processes the /proc `mount` shows, NULL for the machine's
// (proc_mount); and another for one that is put back in a restored session.
struct pid_namespace;
struct pid_namespace *proc_mount_pid_ns(const struct mount *mount);
void proc_mount_set_pid_ns(struct mount *mount, struct pid_namespace *ns);
int proc_show_mounts(struct proc_entry *entry, struct proc_data *buf);
int proc_show_mountstats(struct proc_entry *entry, struct proc_data *buf);

mode_t_ proc_entry_mode(struct proc_entry *entry);
void proc_entry_getname(struct proc_entry *entry, char *buf);
qword_t proc_entry_inode(struct proc_entry *entry);
int proc_entry_stat(struct proc_entry *entry, struct statbuf *stat);
void proc_entry_cleanup(struct proc_entry *entry);

void free_string_array(char **array);

bool proc_dir_read(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry);

void proc_buf_append(struct proc_data *buf, const void *data, size_t size);
// Format-checked: an argument/conversion mismatch here silently shifts every
// column of a procfs file (see proc_show_dev, which shipped 18 arguments
// against 16 conversions).
void proc_printf(struct proc_data *buf, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

void proc_set_entries_parent(struct proc_dir_entry *entries, size_t count, struct proc_dir_entry *parent);
void proc_set_children_parent(struct proc_children *children, struct proc_dir_entry *parent);
struct proc_dir_entry *proc_find_entry(struct proc_dir_entry *entries, size_t count, const char *name);
struct proc_dir_entry *proc_children_find(struct proc_children *children, const char *name);

void proc_root_init(void);
void proc_pid_init(void);
void proc_ish_init(struct proc_dir_entry *root_entry);
void proc_sys_init(struct proc_dir_entry *root_entry);

#endif
