#include <sys/stat.h>
#include <arpa/inet.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#include <inttypes.h>
#include "kernel/calls.h"
#include "kernel/keys.h"
#include "kernel/fanotify.h"
#include "kernel/inotify.h"
#include "kernel/random.h"
#include "kernel/task.h"
#include "kernel/personality.h"
#include "kernel/hostinfo.h"
#include "fs/proc.h"
#include "platform/platform.h"
#include <sys/utsname.h>
#include "kernel/binfmt_misc.h"
#include "kernel/sysctl.h"
#include "kernel/net_ns.h"
#include "kernel/ns_ckpt.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/user_ns.h"
#include "kernel/ipc_ns.h"
#include "fs/fd.h"
#include "fs/net_vif.h"
#include "fs/tty.h"

void get_current_hostname(char *hostname, size_t size);

#import <ifaddrs.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <unistd.h>
#if defined(__APPLE__)
#import <net/if_var.h>
#endif

extern const char *proc_ish_version;

#pragma mark - /proc/sys

static bool sys_show_abi(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}


static bool sys_show_dev(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}

static bool sys_show_fscache(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}

static bool sys_show_sunrpc(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}

// A key that is a number, or a few. Most are read and set and nothing more:
// there is no paging, no routing and no TCP of AOK's own for them to steer, and
// what reads them only inspects a value or requires a least one (Elasticsearch
// and vm.max_map_count). The ones AOK does act on live in kernel/sysctl.h and
// are named by `at`. A key that would claim something AOK does not have
// (perf_event_paranoid, which perf takes to mean perf_event_open exists) is
// left out.
#define SYS_KEY_VALUES 4
struct sys_key {
    const char *name;
    _Atomic long value[SYS_KEY_VALUES];
    // How many numbers it is. 0 means one.
    int count;
    // The range Linux's proc_dointvec_minmax enforces for this key. A write
    // outside it is EINVAL and leaves the stored value alone. Left as {0,0}
    // the key takes any non-negative integer, which is what most of them do.
    long min, max;
    sysctl_t *at;
    // 0644 if 0.
    mode_t_ mode;
    // Whether the numbers go together.
    int (*check)(long *values);
    // What it is until something is written, where that is not `value`.
    void (*defaults)(long *values);
    _Atomic bool written;
    // What a new network namespace has, where that is not what the initial one has.
    long fresh;
    int (*show)(struct proc_data *buf);
    int (*update)(struct proc_data *data);
};

// Parse a sysctl write the way Linux does, into *out. Returns 0, or _EINVAL.
//
// There was no validation at all: strtol's return was stored whatever it had
// parsed, so "notanumber" became 0 and "-5" was kept verbatim -- and the write
// reported the full byte count either way. A program that sets a knob and
// reads it back to confirm got confirmation of a value the kernel had invented,
// which is worse than the write failing.
//
// Linux accepts leading whitespace and one optional sign, requires at least one
// digit, and allows trailing whitespace or a newline and nothing else.
static int proc_sys_scalar_parse(struct proc_data *data, long min, long max, long *out) {
    char tmp[64];
    size_t n = data->size < sizeof(tmp) - 1 ? data->size : sizeof(tmp) - 1;
    memcpy(tmp, data->data, n);
    tmp[n] = '\0';

    const char *p = tmp;
    while (*p == ' ' || *p == '\t')
        p++;
    const char *digits_start = p;
    if (*p == '-' || *p == '+')
        p++;
    if (*p < '0' || *p > '9')
        return _EINVAL;   // no digits at all: "notanumber", "", "-"

    errno = 0;
    char *end = NULL;
    long value = strtol(digits_start, &end, 10);
    if (errno == ERANGE)
        return _EINVAL;
    // Anything after the number that is not whitespace makes the whole write
    // invalid -- "12abc" is not 12.
    while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')
        end++;
    if (*end != '\0')
        return _EINVAL;

    if (max == 0 && min == 0) {
        // The default: non-negative. Every knob in these tables is a count, a
        // size or a boolean, and none of them is meaningful below zero.
        if (value < 0)
            return _EINVAL;
    } else if (value < min || value > max) {
        return _EINVAL;
    }
    *out = value;
    return 0;
}

// What Linux's proc_dointvec does with a write: as many numbers as the key
// has, and the ones not given stay as they were, which is what `values` is.
static int sys_key_parse(struct sys_key *key, struct proc_data *data, long *values) {
    int count = key->count != 0 ? key->count : 1;
    if (count == 1) {
        int err = proc_sys_scalar_parse(data, key->min, key->max, &values[0]);
        if (err < 0)
            return err;
    } else {
        char text[128];
        size_t n = data->size < sizeof(text) - 1 ? data->size : sizeof(text) - 1;
        memcpy(text, data->data, n);
        text[n] = '\0';
        char *save = NULL;
        char *word = strtok_r(text, " \t\r\n", &save);
        if (word == NULL)
            return _EINVAL;
        for (int i = 0; i < count && word != NULL; i++, word = strtok_r(NULL, " \t\r\n", &save)) {
            struct proc_data one = {.data = word, .size = strlen(word)};
            int err = proc_sys_scalar_parse(&one, key->min, key->max, &values[i]);
            if (err < 0)
                return err;
        }
    }
    return key->check != NULL ? key->check(values) : 0;
}

static void sys_key_values(struct sys_key *key, long *values) {
    int count = key->count != 0 ? key->count : 1;
    if (key->defaults != NULL && !atomic_load(&key->written))
        key->defaults(values);
    else if (key->at != NULL)
        values[0] = sysctl_get(key->at);
    else
        for (int i = 0; i < count; i++)
            values[i] = sysctl_get(&key->value[i]);
}

static int sys_key_write(struct sys_key *key, struct proc_data *data) {
    int count = key->count != 0 ? key->count : 1;
    long values[SYS_KEY_VALUES];
    sys_key_values(key, values);
    int err = sys_key_parse(key, data, values);
    if (err < 0)
        return err;
    if (key->at != NULL)
        atomic_store_explicit(key->at, values[0], memory_order_relaxed);
    else
        for (int i = 0; i < count; i++)
            atomic_store_explicit(&key->value[i], values[i], memory_order_relaxed);
    atomic_store(&key->written, true);
    return 0;
}

static int sys_key_update(struct sys_key *key, struct proc_data *data) {
    // (Asked of the mode when it is opened, by anyone but root.)
    if (!superuser())
        return _EPERM;
    return key->update != NULL ? key->update(data) : sys_key_write(key, data);
}

static int sys_values_show(struct sys_key *key, const long *values, struct proc_data *buf) {
    int count = key->count != 0 ? key->count : 1;
    for (int i = 0; i < count; i++)
        proc_printf(buf, "%s%ld", i > 0 ? "\t" : "", values[i]);
    proc_printf(buf, "\n");
    return 0;
}

static int sys_key_show(struct sys_key *key, struct proc_data *buf) {
    if (key->show != NULL)
        return key->show(buf);
    long values[SYS_KEY_VALUES];
    sys_key_values(key, values);
    return sys_values_show(key, values, buf);
}

// A directory's keys, from the array ident_keys: ident_next() is its readdir,
// for the indices from `base` up, and ident_entry is the entry each of them is.
#define SYS_KEYS(ident) \
    static void ident##_getname(struct proc_entry *entry, char *buf) { \
        snprintf(buf, MAX_NAME, "%s", ident##_keys[entry->fd].name); \
    } \
    static mode_t_ ident##_getmode(struct proc_entry *entry) { \
        mode_t_ mode = ident##_keys[entry->fd].mode; \
        return mode != 0 ? mode : 0644; \
    } \
    static int ident##_show(struct proc_entry *entry, struct proc_data *buf) { \
        return sys_key_show(&ident##_keys[entry->fd], buf); \
    } \
    static int ident##_update(struct proc_entry *entry, struct proc_data *data) { \
        return sys_key_update(&ident##_keys[entry->fd], data); \
    } \
    static struct proc_dir_entry ident##_entry = {NULL, S_IFREG | 0644, .getmode = ident##_getmode, \
        .getname = ident##_getname, .show = ident##_show, .update = ident##_update}; \
    static bool ident##_next(unsigned long base, unsigned long *index, struct proc_entry *next_entry) { \
        if (*index - base >= sizeof(ident##_keys) / sizeof(ident##_keys[0])) \
            return false; \
        *next_entry = (struct proc_entry) {&ident##_entry, .fd = (sdword_t) (*index - base)}; \
        (*index)++; \
        return true; \
    }
// One with nothing else in it.
#define SYS_KEYS_DIR(ident) \
    SYS_KEYS(ident) \
    static bool ident##_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, \
            struct proc_entry *next_entry) { \
        return ident##_next(0, index, next_entry); \
    }

// /proc/sys/net is the network namespace's own: a private one's values are kept
// with it (kernel/net_ns.h), and are the machine's until they are set. It is its
// maker's root that owns the files, and whoever has CAP_NET_ADMIN over it that may
// write them. (Which file is which there: a directory's keys, from its base up.)
#define NET_KEYS_MAX 144
#define NET_CORE_BASE 0
#define NET_IPV4_BASE 16
#define NET_IPV6_BASE 72
#define NET_IPV4_ALL_BASE 80
#define NET_IPV4_DEFAULT_BASE 96
#define NET_IPV6_ALL_BASE 112
#define NET_IPV6_DEFAULT_BASE 128
struct net_sysctls {
    _Atomic bool set[NET_KEYS_MAX];
    _Atomic long value[NET_KEYS_MAX][SYS_KEY_VALUES];
};

void net_sysctls_ckpt_save(const struct net_namespace *ns, struct ckpt_blob *blob) {
    const struct net_sysctls *own = atomic_load(&ns->sysctls);
    const uint32_t size = own != NULL ? sizeof(*own) : 0;
    ckpt_blob_put(blob, &size, sizeof(size));
    if (own != NULL)
        ckpt_blob_put(blob, own, sizeof(*own));
}

int net_sysctls_ckpt_restore(struct net_namespace *ns, struct ckpt_blob_rd *in) {
    uint32_t size = 0;
    ckpt_blob_get(in, &size, sizeof(size));
    if (in->bad || (size != 0 && size != sizeof(struct net_sysctls)))
        return _EINVAL;
    if (size == 0)
        return 0;
    struct net_sysctls *own = malloc(sizeof(*own));
    if (own == NULL)
        return _ENOMEM;
    ckpt_blob_get(in, own, sizeof(*own));
    if (in->bad) {
        free(own);
        return _EINVAL;
    }
    atomic_store(&ns->sysctls, own);
    return 0;
}

static void net_ns_key_values(struct net_namespace *ns, struct sys_key *key, unsigned slot, long *values) {
    struct net_sysctls *own = ns != NULL ? atomic_load(&ns->sysctls) : NULL;
    if (own == NULL || !atomic_load(&own->set[slot])) {
        if (ns != NULL && key->fresh != 0)
            values[0] = key->fresh;
        else
            sys_key_values(key, values);
        return;
    }
    int count = key->count != 0 ? key->count : 1;
    for (int i = 0; i < count; i++)
        values[i] = atomic_load(&own->value[slot][i]);
}

static void net_key_values(struct sys_key *key, unsigned slot, long *values) {
    net_ns_key_values(current_net_ns(), key, slot, values);
}

static int net_key_show(struct sys_key *key, unsigned slot, struct proc_data *buf) {
    if (key->show != NULL)
        return key->show(buf);
    long values[SYS_KEY_VALUES];
    net_key_values(key, slot, values);
    return sys_values_show(key, values, buf);
}

static bool net_key_may_write(void) {
    struct net_namespace *ns = current_net_ns();
    if (ns == NULL)
        return superuser();
    return ns_capable(ns->user_ns, CAP_NET_ADMIN_) || current->euid == user_ns_make_kuid(ns->user_ns, 0);
}

// Keep them.
static int net_key_set(struct sys_key *key, unsigned slot, const long *values) {
    struct net_namespace *ns = current_net_ns();
    if (ns == NULL) {
        int n = key->count != 0 ? key->count : 1;
        for (int i = 0; i < n; i++)
            atomic_store_explicit(&key->value[i], values[i], memory_order_relaxed);
        return 0;
    }
    struct net_sysctls *own = atomic_load(&ns->sysctls);
    if (own == NULL) {
        struct net_sysctls *fresh = calloc(1, sizeof(*fresh));
        if (fresh == NULL)
            return _ENOMEM;
        if (atomic_compare_exchange_strong(&ns->sysctls, &own, fresh))
            own = fresh;
        else
            free(fresh);
    }
    int count = key->count != 0 ? key->count : 1;
    for (int i = 0; i < count; i++)
        atomic_store(&own->value[slot][i], values[i]);
    atomic_store(&own->set[slot], true);
    return 0;
}

static int net_key_update(struct sys_key *key, unsigned slot, struct proc_data *data) {
    if (current_net_ns() == NULL)
        return sys_key_update(key, data);
    if (!net_key_may_write())
        return _EPERM;
    if (key->update != NULL)
        return key->update(data);
    long values[SYS_KEY_VALUES];
    net_key_values(key, slot, values);
    int err = sys_key_parse(key, data, values);
    return err < 0 ? err : net_key_set(key, slot, values);
}

static void net_key_getowner(struct proc_entry *UNUSED(entry), uid_t_ *uid, uid_t_ *gid) {
    struct net_namespace *ns = current_net_ns();
    if (ns == NULL)
        return;
    uid_t_ root = user_ns_make_kuid(ns->user_ns, 0), group = user_ns_make_kgid(ns->user_ns, 0);
    if (root != USER_NS_INVALID_ID)
        *uid = root;
    if (group != USER_NS_INVALID_ID)
        *gid = group;
}

#define NET_KEYS_DIR(ident, base) \
    _Static_assert((base) + sizeof(ident##_keys) / sizeof(ident##_keys[0]) <= NET_KEYS_MAX, #ident); \
    static void ident##_getname(struct proc_entry *entry, char *buf) { \
        snprintf(buf, MAX_NAME, "%s", ident##_keys[entry->fd].name); \
    } \
    static mode_t_ ident##_getmode(struct proc_entry *entry) { \
        mode_t_ mode = ident##_keys[entry->fd].mode; \
        return mode != 0 ? mode : 0644; \
    } \
    static int ident##_show(struct proc_entry *entry, struct proc_data *buf) { \
        return net_key_show(&ident##_keys[entry->fd], (base) + (unsigned) entry->fd, buf); \
    } \
    static int ident##_update(struct proc_entry *entry, struct proc_data *data) { \
        return net_key_update(&ident##_keys[entry->fd], (base) + (unsigned) entry->fd, data); \
    } \
    static struct proc_dir_entry ident##_entry = {NULL, S_IFREG | 0644, .getmode = ident##_getmode, \
        .getowner = net_key_getowner, .getname = ident##_getname, .show = ident##_show, .update = ident##_update}; \
    static bool ident##_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, \
            struct proc_entry *next_entry) { \
        if (*index >= sizeof(ident##_keys) / sizeof(ident##_keys[0])) \
            return false; \
        *next_entry = (struct proc_entry) {&ident##_entry, .fd = (sdword_t) *index}; \
        (*index)++; \
        return true; \
    }

// Linux drops caches it can read again. What AOK keeps of files is the host's,
// which drops it when it wants the memory.
static int sys_update_vm_drop_caches(struct proc_data *data) {
    long value;
    return proc_sys_scalar_parse(data, 1, 4, &value);
}
static int sys_update_vm_compact_memory(struct proc_data *data) {
    long value;
    return proc_sys_scalar_parse(data, 1, 1, &value);
}

static struct sys_key proc_sys_vm_keys[] = {
    {.name = "admin_reserve_kbytes", .value = {8192}},
    {.name = "compact_memory", .mode = 0200, .update = sys_update_vm_compact_memory},
    {.name = "dirty_background_bytes", .value = {0}},
    {.name = "dirty_background_ratio", .value = {10}, .max = 100},
    {.name = "dirty_bytes", .value = {0}},
    {.name = "dirty_expire_centisecs", .value = {3000}},
    {.name = "dirty_ratio", .value = {20}, .max = 100},
    {.name = "dirty_writeback_centisecs", .value = {500}},
    {.name = "drop_caches", .mode = 0200, .update = sys_update_vm_drop_caches},
    {.name = "laptop_mode", .value = {0}},
    {.name = "max_map_count", .value = {262144}},
    {.name = "min_free_kbytes", .value = {22528}},
    {.name = "mmap_min_addr", .value = {65536}},
    {.name = "nr_hugepages", .value = {0}, .mode = 0444},
    {.name = "nr_overcommit_hugepages", .value = {0}, .mode = 0444},
    {.name = "oom_dump_tasks", .value = {1}},
    {.name = "oom_kill_allocating_task", .value = {0}},
    {.name = "overcommit_kbytes", .value = {0}},
    {.name = "overcommit_memory", .value = {0}, .max = 2},
    {.name = "overcommit_ratio", .value = {50}},
    {.name = "page-cluster", .value = {3}, .max = 31},
    {.name = "panic_on_oom", .value = {0}, .max = 2},
    {.name = "stat_interval", .value = {1}},
    {.name = "swappiness", .value = {60}, .max = 200},
    {.name = "unprivileged_userfaultfd", .max = 1, .at = &sysctl_unprivileged_userfaultfd},
    {.name = "user_reserve_kbytes", .value = {131072}},
    {.name = "vfs_cache_pressure", .value = {100}},
};
SYS_KEYS_DIR(proc_sys_vm)

// /proc/sys/fs/binfmt_misc.
//
// EMPTY until the filesystem is mounted on it, which is exactly what Linux
// shows -- `register` and `status` come into existence with the mount.
//
// It used to present `register` and `status` unconditionally with NOTHING
// BEHIND THEM. `status` read "enabled" always; a `register` write returned the
// full byte count and was discarded, so no file for the format appeared and
// execve never consulted it; and writing 0 to `status` reported success and
// left it reading "enabled". update-binfmts and systemd-binfmt both check
// `status`, register their formats, and believe the success they are handed --
// so a guest configured to run foreign binaries through an interpreter looked
// configured and then silently ran nothing.
//
// That history is the constraint on this code: a registration visible here MUST
// affect execve. kernel/binfmt_misc.c holds the registrations and
// kernel/exec.c's format_exec consults them, so it does.
static int proc_binfmt_register_update(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    int err = binfmt_misc_register(data->data, data->size);
    return err < 0 ? err : 0;
}

static int proc_binfmt_status_show(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    // One word and a newline, as Linux prints.
    proc_printf(buf, "%s\n", binfmt_misc_enabled() ? "enabled" : "disabled");
    return 0;
}

static int proc_binfmt_status_update(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    char v[8] = "";
    size_t n = data->size < sizeof(v) - 1 ? data->size : sizeof(v) - 1;
    memcpy(v, data->data, n);
    while (n > 0 && (v[n - 1] == '\n' || v[n - 1] == '\r'))
        v[--n] = '\0';
    v[n] = '\0';
    if (strcmp(v, "-1") == 0) {
        // Linux: writing -1 to `status` removes EVERY registration.
        binfmt_misc_clear_all();
        return 0;
    }
    if (strcmp(v, "0") == 0) {
        binfmt_misc_set_enabled(false);
        return 0;
    }
    if (strcmp(v, "1") == 0) {
        binfmt_misc_set_enabled(true);
        return 0;
    }
    return _EINVAL;
}

// One registration. The name travels on the entry (proc_entry_cleanup frees
// it), rather than an index, so a registration removed between readdir and
// open cannot make this show a different one.
static void proc_binfmt_entry_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, MAX_NAME, "%s", entry->name != NULL ? entry->name : "");
}

static int proc_binfmt_entry_show(struct proc_entry *entry, struct proc_data *buf) {
    if (entry->name == NULL)
        return _ENOENT;
    char body[1024];
    size_t len = 0;
    int err = binfmt_misc_show(entry->name, body, sizeof(body), &len);
    if (err < 0)
        return err;
    proc_buf_append(buf, body, len);
    return 0;
}

static int proc_binfmt_entry_update(struct proc_entry *entry, struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    if (entry->name == NULL)
        return _ENOENT;
    return binfmt_misc_control(entry->name, data->data, data->size);
}

static struct proc_dir_entry proc_binfmt_register = {"register", S_IFREG | 0200,
    .update = proc_binfmt_register_update};
static struct proc_dir_entry proc_binfmt_status = {"status", S_IFREG | 0644,
    .show = proc_binfmt_status_show, .update = proc_binfmt_status_update};
static struct proc_dir_entry proc_binfmt_entry = {NULL, S_IFREG | 0644,
    .getname = proc_binfmt_entry_getname, .show = proc_binfmt_entry_show,
    .update = proc_binfmt_entry_update};

static bool proc_binfmt_misc_readdir(struct proc_entry *UNUSED(entry), unsigned long *index,
        struct proc_entry *next_entry) {
    // Nothing at all until it is mounted -- an empty directory is what Linux
    // shows, and what every kernel without CONFIG_BINFMT_MISC shows.
    if (!binfmt_misc_is_mounted())
        return false;
    if (*index == 0) {
        *next_entry = (struct proc_entry) {.meta = &proc_binfmt_register};
        (*index)++;
        return true;
    }
    if (*index == 1) {
        *next_entry = (struct proc_entry) {.meta = &proc_binfmt_status};
        (*index)++;
        return true;
    }
    char name[MAX_NAME];
    if (!binfmt_misc_name_at(*index - 2, name, sizeof(name)))
        return false;
    (*index)++;
    *next_entry = (struct proc_entry) {.meta = &proc_binfmt_entry};
    next_entry->name = strdup(name);
    return true;
}

// Set once written, computed from memory otherwise: a value nothing enforces,
// but one `sysctl -p` can set without aborting the rest of the file.
static _Atomic long fs_file_max_override = 0;

static int sys_update_fs_file_max(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, 1, INT64_MAX, &value);
    if (err < 0)
        return err;
    atomic_store_explicit(&fs_file_max_override, value, memory_order_relaxed);
    return 0;
}

static uint64_t fs_file_max(void) {
    long override = atomic_load_explicit(&fs_file_max_override, memory_order_relaxed);
    if (override != 0)
        return (uint64_t) override;
    // Real kernels size this roughly proportional to installed memory; iSH
    // enforces no such ceiling, so this is a plausible value for software
    // that only inspects it rather than one derived from a real limit.
    struct mem_usage usage = get_mem_usage();
    uint64_t file_max = usage.total / 10240;
    if (file_max < 8192)
        file_max = 8192;
    return file_max;
}

static int sys_show_fs_file_max(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%"PRIu64"\n", fs_file_max());
    return 0;
}

// The ceiling RLIMIT_NOFILE may be raised to. Stored and reported; the fd table
// grows on demand rather than being preallocated, so there is no separate
// structure to resize when it changes.
static _Atomic long fs_nr_open = 1048576;

long fs_nr_open_value(void) {
    return atomic_load_explicit(&fs_nr_open, memory_order_relaxed);
}

static int sys_show_fs_nr_open(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%ld\n", fs_nr_open_value());
    return 0;
}

static int sys_update_fs_nr_open(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, 1, INT32_MAX, &value);
    if (err < 0)
        return err;
    atomic_store_explicit(&fs_nr_open, value, memory_order_relaxed);
    return 0;
}

// fs.inotify.*. The queue cap is real and enforced (kernel/inotify.c drops
// events at it and appends IN_Q_OVERFLOW), so reporting it is reporting a
// fact. It was absent entirely although inotify has been implemented for a
// long time, and the absence is what a caller notices: inotifywait and
// watchman read max_user_watches to size their watch set, and a missing file
// makes them assume the smallest possible limit or fail outright.
static int sys_show_inotify_max_queued(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", INOTIFY_MAX_QUEUED_EVENTS);
    return 0;
}

// No per-user cap on instances or watches is enforced here; Linux's defaults
// are reported so a caller sizing itself against them behaves as it would
// there, and nothing is refused that Linux would have allowed.
static int sys_show_inotify_max_instances(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "128\n");
    return 0;
}

static int sys_show_inotify_max_watches(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "65536\n");
    return 0;
}

static struct proc_dir_entry proc_sys_fs_inotify_entries[] = {
    {"max_queued_events", S_IFREG | 0644, .show = sys_show_inotify_max_queued},
    {"max_user_instances", S_IFREG | 0644, .show = sys_show_inotify_max_instances},
    {"max_user_watches", S_IFREG | 0644, .show = sys_show_inotify_max_watches},
};

#define PROC_SYS_FS_INOTIFY_LEN \
    sizeof(proc_sys_fs_inotify_entries) / sizeof(proc_sys_fs_inotify_entries[0])

static bool proc_sys_fs_inotify_readdir(struct proc_entry *UNUSED(entry), unsigned long *index,
        struct proc_entry *next_entry) {
    if (*index < PROC_SYS_FS_INOTIFY_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_fs_inotify_entries[*index], .index = *index};
        (*index)++;
        return true;
    }
    return false;
}

// fs.mqueue.*: the POSIX message queue limits kernel/mqueue.c enforces, each
// IPC namespace's own, so a reader sees its namespace's values. The bounds are
// Linux's (ipc/mq_sysctl.c, measured on 6.12): the message counts 1..65536
// (HARD_MSGMAX), the message sizes 128..16 MiB (HARD_MSGSIZEMAX), and
// queues_max any int at all -- a negative one, stored unsigned, is no limit.
static const struct {
    const char *name;
    long min, max;
} proc_sys_fs_mqueue_bounds[] = {
    {"msg_default", 1, 65536},
    {"msg_max", 1, 65536},
    {"msgsize_default", 128, 16 * 1024 * 1024},
    {"msgsize_max", 128, 16 * 1024 * 1024},
    {"queues_max", INT32_MIN, INT32_MAX},
};
#define PROC_SYS_FS_MQUEUE_LEN \
    (sizeof(proc_sys_fs_mqueue_bounds) / sizeof(proc_sys_fs_mqueue_bounds[0]))

static struct proc_dir_entry proc_sys_fs_mqueue_entry;

static void proc_sys_fs_mqueue_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%s", proc_sys_fs_mqueue_bounds[entry->fd].name);
}
static int proc_sys_fs_mqueue_show(struct proc_entry *entry, struct proc_data *buf) {
    unsigned *value = mqueue_sysctl(proc_sys_fs_mqueue_bounds[entry->fd].name);
    if (value == NULL)
        return _ENOENT;
    proc_printf(buf, "%d\n", (int) *value);
    return 0;
}
static int proc_sys_fs_mqueue_update(struct proc_entry *entry, struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, proc_sys_fs_mqueue_bounds[entry->fd].min,
            proc_sys_fs_mqueue_bounds[entry->fd].max, &value);
    if (err < 0)
        return err;
    unsigned *slot = mqueue_sysctl(proc_sys_fs_mqueue_bounds[entry->fd].name);
    if (slot == NULL)
        return _ENOENT;
    *slot = (unsigned) (int) value;
    return 0;
}
static bool proc_sys_fs_mqueue_readdir(struct proc_entry *UNUSED(entry), unsigned long *index,
        struct proc_entry *next_entry) {
    if (*index >= PROC_SYS_FS_MQUEUE_LEN)
        return false;
    *next_entry = (struct proc_entry) {&proc_sys_fs_mqueue_entry, .fd = (sdword_t) *index};
    (*index)++;
    return true;
}
// fs.fanotify.*: the limits kernel/fanotify.c keeps to.
static int sys_show_fanotify_max_queued(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", FANOTIFY_MAX_QUEUED_EVENTS);
    return 0;
}

static int sys_show_fanotify_max_groups(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", FANOTIFY_MAX_USER_GROUPS);
    return 0;
}

static int sys_show_fanotify_max_marks(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", FANOTIFY_MAX_USER_MARKS);
    return 0;
}

static struct proc_dir_entry proc_sys_fs_fanotify_entries[] = {
    {"max_queued_events", S_IFREG | 0644, .show = sys_show_fanotify_max_queued},
    {"max_user_groups", S_IFREG | 0644, .show = sys_show_fanotify_max_groups},
    {"max_user_marks", S_IFREG | 0644, .show = sys_show_fanotify_max_marks},
};

static bool proc_sys_fs_fanotify_readdir(struct proc_entry *UNUSED(entry), unsigned long *index,
        struct proc_entry *next_entry) {
    if (*index >= sizeof(proc_sys_fs_fanotify_entries) / sizeof(proc_sys_fs_fanotify_entries[0]))
        return false;
    *next_entry = (struct proc_entry) {.meta = &proc_sys_fs_fanotify_entries[*index], .index = *index};
    (*index)++;
    return true;
}

static struct proc_dir_entry proc_sys_fs_mqueue_entry = {NULL, S_IFREG | 0644,
    .getname = proc_sys_fs_mqueue_getname, .show = proc_sys_fs_mqueue_show,
    .update = proc_sys_fs_mqueue_update};

sysctl_t sysctl_protected_symlinks = 0;
sysctl_t sysctl_protected_hardlinks = 0;
sysctl_t sysctl_protected_fifos = 0;
sysctl_t sysctl_protected_regular = 0;
sysctl_t sysctl_pipe_max_size = PIPE_MAX_SIZE_DEFAULT;

static int sys_show_fs_file_nr(struct proc_data *buf) {
    // The middle one is descriptions allocated and not in use: 0 since 2.6.
    proc_printf(buf, "%ld\t0\t%"PRIu64"\n", atomic_load_explicit(&open_files, memory_order_relaxed),
            fs_file_max());
    return 0;
}

// Linux rounds it up to a power of two pages.
static int sys_update_fs_pipe_max_size(struct proc_data *data) {
    long value, size = 4096;
    int err = proc_sys_scalar_parse(data, 0, 1L << 30, &value);
    if (err < 0)
        return err;
    while (size < value)
        size *= 2;
    atomic_store_explicit(&sysctl_pipe_max_size, size, memory_order_relaxed);
    return 0;
}

static struct sys_key proc_sys_fs_keys[] = {
    {.name = "file-nr", .mode = 0444, .show = sys_show_fs_file_nr},
    {.name = "lease-break-time", .at = &sysctl_lease_break_time},
    {.name = "leases-enable", .at = &sysctl_leases_enable},
    {.name = "overflowgid", .value = {65534}, .mode = 0444},
    {.name = "overflowuid", .value = {65534}, .mode = 0444},
    {.name = "pipe-max-size", .at = &sysctl_pipe_max_size, .update = sys_update_fs_pipe_max_size},
    // Nothing is held against them: 0 is no limit.
    {.name = "pipe-user-pages-hard", .value = {0}, .mode = 0444},
    {.name = "pipe-user-pages-soft", .value = {0}, .mode = 0444},
    {.name = "protected_fifos", .at = &sysctl_protected_fifos, .max = 2},
    {.name = "protected_hardlinks", .at = &sysctl_protected_hardlinks, .max = 1},
    {.name = "protected_regular", .at = &sysctl_protected_regular, .max = 2},
    {.name = "protected_symlinks", .at = &sysctl_protected_symlinks, .max = 1},
    {.name = "suid_dumpable", .value = {0}, .max = 2},
};
SYS_KEYS(proc_sys_fs)

static struct proc_dir_entry proc_sys_fs_entries[] = {
    {"binfmt_misc", S_IFDIR, .readdir = proc_binfmt_misc_readdir},
    {"fanotify", S_IFDIR, .readdir = proc_sys_fs_fanotify_readdir},
    {"inotify", S_IFDIR, .readdir = proc_sys_fs_inotify_readdir},
    {"mqueue", S_IFDIR, .readdir = proc_sys_fs_mqueue_readdir},
    {"file-max", S_IFREG | 0644, .show = sys_show_fs_file_max, .update = sys_update_fs_file_max},
    {"nr_open", S_IFREG | 0644, .show = sys_show_fs_nr_open, .update = sys_update_fs_nr_open},
};

#define PROC_SYS_FS_LEN sizeof(proc_sys_fs_entries) / sizeof(proc_sys_fs_entries[0])

static bool proc_sys_fs_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < PROC_SYS_FS_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_fs_entries[*index], .index = *index};
        (*index)++;
        return true;
    }
    return proc_sys_fs_next(PROC_SYS_FS_LEN, index, next_entry);
}

static struct sys_key proc_sys_net_core_keys[] = {
    {.name = "netdev_max_backlog", .value = {1000}},
    {.name = "optmem_max", .value = {131072}},
    {.name = "rmem_default", .value = {212992}, .min = 2304, .max = INT32_MAX},
    {.name = "rmem_max", .value = {212992}},
    {.name = "somaxconn", .value = {128}},
    {.name = "wmem_default", .value = {212992}, .min = 4608, .max = INT32_MAX},
    {.name = "wmem_max", .value = {212992}},
};
_Static_assert(sizeof(proc_sys_net_core_keys) / sizeof(proc_sys_net_core_keys[0]) <= NET_IPV4_BASE, "net.core");
NET_KEYS_DIR(proc_sys_net_core, NET_CORE_BASE)

sysctl_t sysctl_tcp_keepalive_time = 7200;
sysctl_t sysctl_tcp_keepalive_intvl = 75;
sysctl_t sysctl_tcp_keepalive_probes = 9;

// What TCP_CONGESTION takes. The host has one algorithm of its own choosing,
// and these are the two every Linux has.
static const char *const tcp_congestion_names[] = {"reno", "cubic"};
static _Atomic unsigned tcp_congestion_default = 1;

const char *sysctl_tcp_congestion(void) {
    struct net_namespace *ns = current_net_ns();
    unsigned own = ns != NULL ? atomic_load(&ns->tcp_congestion) : 0;
    return tcp_congestion_names[own != 0 ? own - 1 :
        atomic_load_explicit(&tcp_congestion_default, memory_order_relaxed)];
}
static int tcp_congestion_find(const char *name) {
    for (unsigned i = 0; i < sizeof(tcp_congestion_names) / sizeof(tcp_congestion_names[0]); i++)
        if (strcmp(tcp_congestion_names[i], name) == 0)
            return (int) i;
    return -1;
}
bool tcp_congestion_known(const char *name) {
    return tcp_congestion_find(name) >= 0;
}
static int sys_show_tcp_congestion(struct proc_data *buf) {
    proc_printf(buf, "%s\n", sysctl_tcp_congestion());
    return 0;
}
static int sys_update_tcp_congestion(struct proc_data *data) {
    char name[16];
    size_t n = data->size;
    while (n > 0 && (data->data[n - 1] == '\n' || data->data[n - 1] == ' '))
        n--;
    if (n >= sizeof(name))
        return _ENOENT;
    memcpy(name, data->data, n);
    name[n] = '\0';
    int found = tcp_congestion_find(name);
    if (found < 0)
        return _ENOENT;
    struct net_namespace *ns = current_net_ns();
    if (ns != NULL)
        atomic_store(&ns->tcp_congestion, (unsigned) found + 1);
    else
        atomic_store_explicit(&tcp_congestion_default, (unsigned) found, memory_order_relaxed);
    return 0;
}
static int sys_show_tcp_congestion_known(struct proc_data *buf) {
    proc_printf(buf, "reno cubic\n");
    return 0;
}

// The ports the host hands out, until something is written: nothing picks a
// port here, but a program that wants one nobody will be given reads this.
static void ip_local_port_range_defaults(long *values) {
    values[0] = 32768;
    values[1] = 60999;
#if defined(__APPLE__)
    int port;
    size_t size = sizeof(port);
    if (sysctlbyname("net.inet.ip.portrange.first", &port, &size, NULL, 0) == 0)
        values[0] = port;
    size = sizeof(port);
    if (sysctlbyname("net.inet.ip.portrange.last", &port, &size, NULL, 0) == 0)
        values[1] = port;
#else
    FILE *host = fopen("/proc/sys/net/ipv4/ip_local_port_range", "re");
    if (host != NULL) {
        long low, high;
        if (fscanf(host, "%ld %ld", &low, &high) == 2) {
            values[0] = low;
            values[1] = high;
        }
        fclose(host);
    }
#endif
}
static struct sys_key *net_ipv4_key(const char *name, unsigned *slot);
static int ip_local_port_range_check(long *values) {
    return values[0] > values[1] || values[0] < sysctl_unprivileged_port_start(current_net_ns()) ? _EINVAL : 0;
}

// net.ipv4.ip_unprivileged_port_start: the first port anybody may bind, below
// which it takes CAP_NET_BIND_SERVICE. runc 1.4 and Docker set it to 0 in a
// container's own network. It may not pass the first port handed out, nor a new
// namespace have any but 1024, whatever the initial one was set to.
#define UNPRIVILEGED_PORT_START 1024
static int ip_unprivileged_port_start_check(long *values) {
    unsigned slot;
    struct sys_key *range = net_ipv4_key("ip_local_port_range", &slot);
    long ports[SYS_KEY_VALUES];
    net_key_values(range, slot, ports);
    return values[0] > ports[0] ? _EINVAL : 0;
}
long sysctl_unprivileged_port_start(struct net_namespace *ns) {
    unsigned slot;
    struct sys_key *key = net_ipv4_key("ip_unprivileged_port_start", &slot);
    long values[SYS_KEY_VALUES];
    net_ns_key_values(ns, key, slot, values);
    return values[0];
}

// Who may make an ICMP socket without privilege: two group ids and the ones
// between, kept as kernel ids. AOK starts out letting everybody, as
// distributions set it, and not nobody, the kernel's own default, which a
// private network namespace has.
static _Atomic long ping_group_range[2] = {0, INT32_MAX};
static _Atomic long *ping_group(void) {
    struct net_namespace *ns = current_net_ns();
    return ns != NULL ? ns->ping_group : ping_group_range;
}
static void ping_group_get(long *values) {
    for (int i = 0; i < 2; i++)
        values[i] = user_ns_from_kgid_munged(current_user_ns(), (uid_t_) atomic_load(&ping_group()[i]));
}
static int sys_show_ping_group_range(struct proc_data *buf) {
    long values[2];
    ping_group_get(values);
    proc_printf(buf, "%ld\t%ld\n", values[0], values[1]);
    return 0;
}
static int sys_update_ping_group_range(struct proc_data *data) {
    long values[SYS_KEY_VALUES];
    ping_group_get(values);
    struct sys_key key = {.count = 2, .max = UINT32_MAX - 1};
    int err = sys_key_parse(&key, data, values);
    if (err < 0)
        return err;
    uid_t_ low = current_make_kgid((uid_t_) values[0]), high = current_make_kgid((uid_t_) values[1]);
    if (low == USER_NS_INVALID_ID || high == USER_NS_INVALID_ID)
        return _EINVAL;
    // An empty range is written so.
    if (values[0] > values[1] || low > high) {
        low = 1;
        high = 0;
    }
    atomic_store(&ping_group()[0], low);
    atomic_store(&ping_group()[1], high);
    return 0;
}
bool sysctl_ping_allowed(void) {
    long low = atomic_load(&ping_group()[0]), high = atomic_load(&ping_group()[1]);
    if (low == 0 && high >= INT32_MAX)
        return true;
    if (current->egid >= low && current->egid <= high)
        return true;
    for (unsigned i = 0; i < current->ngroups; i++)
        if (current->groups[i] >= low && current->groups[i] <= high)
            return true;
    return false;
}

static int sys_update_ip_forward(struct proc_data *data);
static struct sys_key proc_sys_net_ipv4_keys[] = {
    {.name = "icmp_echo_ignore_all", .value = {0}, .max = 1},
    {.name = "icmp_echo_ignore_broadcasts", .value = {1}, .max = 1},
    {.name = "ip_default_ttl", .value = {64}, .min = 1, .max = 255},
    {.name = "ip_forward", .value = {0}, .update = sys_update_ip_forward},
    {.name = "ip_local_port_range", .count = 2, .min = 1, .max = 65535, .check = ip_local_port_range_check,
        .defaults = ip_local_port_range_defaults},
    {.name = "ip_nonlocal_bind", .value = {0}, .max = 1},
    {.name = "ip_unprivileged_port_start", .value = {UNPRIVILEGED_PORT_START}, .max = 65535,
        .check = ip_unprivileged_port_start_check, .fresh = UNPRIVILEGED_PORT_START},
    {.name = "ping_group_range", .show = sys_show_ping_group_range, .update = sys_update_ping_group_range},
    {.name = "tcp_allowed_congestion_control", .mode = 0444, .show = sys_show_tcp_congestion_known},
    {.name = "tcp_available_congestion_control", .mode = 0444, .show = sys_show_tcp_congestion_known},
    {.name = "tcp_congestion_control", .show = sys_show_tcp_congestion, .update = sys_update_tcp_congestion},
    {.name = "tcp_ecn", .value = {2}, .max = 5},
    {.name = "tcp_fastopen", .value = {1}},
    {.name = "tcp_fin_timeout", .value = {60}},
    {.name = "tcp_keepalive_intvl", .at = &sysctl_tcp_keepalive_intvl, .min = 1, .max = 32767},
    {.name = "tcp_keepalive_probes", .at = &sysctl_tcp_keepalive_probes, .min = 1, .max = 127},
    {.name = "tcp_keepalive_time", .at = &sysctl_tcp_keepalive_time, .min = 1, .max = 32767},
    {.name = "tcp_max_syn_backlog", .value = {128}},
    {.name = "tcp_mtu_probing", .value = {0}, .max = 2},
    {.name = "tcp_retries1", .value = {3}, .max = 255},
    {.name = "tcp_retries2", .value = {15}, .max = 255},
    {.name = "tcp_rmem", .value = {4096, 131072, 6291456}, .count = 3, .min = 1, .max = INT32_MAX},
    {.name = "tcp_sack", .value = {1}, .max = 1},
    {.name = "tcp_slow_start_after_idle", .value = {1}, .max = 1},
    {.name = "tcp_syn_retries", .value = {6}, .min = 1, .max = 127},
    {.name = "tcp_synack_retries", .value = {5}, .max = 255},
    {.name = "tcp_syncookies", .value = {1}, .max = 2},
    {.name = "tcp_timestamps", .value = {1}, .max = 2},
    {.name = "tcp_tw_reuse", .value = {2}, .max = 2},
    {.name = "tcp_window_scaling", .value = {1}, .max = 1},
    {.name = "tcp_wmem", .value = {4096, 131072, 4194304}, .count = 3, .min = 1, .max = INT32_MAX},
};
_Static_assert(sizeof(proc_sys_net_ipv4_keys) / sizeof(proc_sys_net_ipv4_keys[0]) <= NET_IPV6_BASE - NET_IPV4_BASE, "net.ipv4");
NET_KEYS_DIR(proc_sys_net_ipv4, NET_IPV4_BASE)

static struct sys_key *net_ipv4_key(const char *name, unsigned *slot) {
    unsigned i = 0;
    while (strcmp(proc_sys_net_ipv4_keys[i].name, name) != 0)
        i++;
    *slot = NET_IPV4_BASE + i;
    return &proc_sys_net_ipv4_keys[i];
}

// net.ipv4.conf.all.forwarding is ip_forward by another name, and a write to
// either is one to every link's and to what a new one has.
static struct sys_key *ip_forward_key(unsigned *slot) {
    return net_ipv4_key("ip_forward", slot);
}
static int sys_update_ip_forward(struct proc_data *data) {
    unsigned slot;
    struct sys_key *key = ip_forward_key(&slot);
    long value;
    int err = sys_key_parse(key, data, &value);
    if (err < 0 || (err = net_key_set(key, slot, &value)) < 0)
        return err;
    (void) net_vif_conf_set(current_net_ns(), 0, NET_VIF_CONF4_FORWARDING, value != 0);
    return 0;
}
static int sys_show_ip_forwarding(struct proc_data *buf) {
    unsigned slot;
    struct sys_key *key = ip_forward_key(&slot);
    return net_key_show(key, slot, buf);
}
static int sys_update_ip_forwarding(struct proc_data *data) {
    unsigned slot;
    struct sys_key *key = ip_forward_key(&slot);
    return net_key_update(key, slot, data);
}

// net.ipv4.conf: what all links have, and what a new one gets. What is here is
// kept and told, as the rest of net.ipv4 is.
#define NET_IPV4_CONF_KEYS \
    {.name = "accept_redirects", .value = {1}}, \
    {.name = "accept_source_route", .value = {0}}, \
    {.name = "arp_announce", .value = {0}}, \
    {.name = "arp_filter", .value = {0}}, \
    {.name = "arp_ignore", .value = {0}}, \
    {.name = "arp_notify", .value = {0}}, \
    {.name = "forwarding", .show = sys_show_ip_forwarding, .update = sys_update_ip_forwarding}, \
    {.name = "proxy_arp", .value = {0}}, \
    {.name = "route_localnet", .value = {0}}, \
    {.name = "rp_filter", .value = {0}}, \
    {.name = "send_redirects", .value = {1}}, \
    {.name = "src_valid_mark", .value = {0}}
static struct sys_key proc_sys_net_ipv4_all_keys[] = {NET_IPV4_CONF_KEYS};
static struct sys_key proc_sys_net_ipv4_default_keys[] = {NET_IPV4_CONF_KEYS};
NET_KEYS_DIR(proc_sys_net_ipv4_all, NET_IPV4_ALL_BASE)
NET_KEYS_DIR(proc_sys_net_ipv4_default, NET_IPV4_DEFAULT_BASE)

// And of the links made here, each its own (fs/net_vif.c), which are in `ipv4` and in
// `ipv6`. (disable_ipv6, the first of the latter, is more than a number.)
static const struct { const char *name; enum net_vif_conf conf; } link_keys[2][13] = {
    {
        {"accept_redirects", NET_VIF_CONF4_ACCEPT_REDIRECTS},
        {"accept_source_route", NET_VIF_CONF4_ACCEPT_SOURCE_ROUTE},
        {"arp_announce", NET_VIF_CONF4_ARP_ANNOUNCE},
        {"arp_filter", NET_VIF_CONF4_ARP_FILTER},
        {"arp_ignore", NET_VIF_CONF4_ARP_IGNORE},
        {"arp_notify", NET_VIF_CONF4_ARP_NOTIFY},
        {"forwarding", NET_VIF_CONF4_FORWARDING},
        {"proxy_arp", NET_VIF_CONF4_PROXY_ARP},
        {"route_localnet", NET_VIF_CONF4_ROUTE_LOCALNET},
        {"rp_filter", NET_VIF_CONF4_RP_FILTER},
        {"send_redirects", NET_VIF_CONF4_SEND_REDIRECTS},
        {"src_valid_mark", NET_VIF_CONF4_SRC_VALID_MARK},
    }, {
        {"disable_ipv6", NET_VIF_CONFS},
        {"accept_dad", NET_VIF_CONF6_ACCEPT_DAD},
        {"accept_ra", NET_VIF_CONF6_ACCEPT_RA},
        {"accept_redirects", NET_VIF_CONF6_ACCEPT_REDIRECTS},
        {"autoconf", NET_VIF_CONF6_AUTOCONF},
        {"forwarding", NET_VIF_CONF6_FORWARDING},
        {"hop_limit", NET_VIF_CONF6_HOP_LIMIT},
        {"use_tempaddr", NET_VIF_CONF6_USE_TEMPADDR},
    },
};
#define LINK_KEYS (sizeof(link_keys[0]) / sizeof(link_keys[0][0]))

static int link_key_show(struct proc_entry *entry, struct proc_data *buf, bool v6) {
    const unsigned at = (unsigned) entry->fd % LINK_KEYS;
    const int link = entry->fd / (int) LINK_KEYS;
    int value, err;
    if (link_keys[v6][at].conf == NET_VIF_CONFS)
        err = value = net_vif_ipv6_disabled(current_net_ns(), link);
    else
        err = net_vif_conf_get(current_net_ns(), link, link_keys[v6][at].conf, &value);
    if (err == _ENODEV)
        return _ENOENT;
    proc_printf(buf, "%d\n", value);
    return 0;
}
static int link_key_update(struct proc_entry *entry, struct proc_data *data, bool v6) {
    const unsigned at = (unsigned) entry->fd % LINK_KEYS;
    const int link = entry->fd / (int) LINK_KEYS;
    long value;
    if (!net_key_may_write())
        return _EPERM;
    int err = proc_sys_scalar_parse(data, INT32_MIN, INT32_MAX, &value);
    if (err < 0)
        return err;
    if (link_keys[v6][at].conf == NET_VIF_CONFS)
        err = net_vif_disable_ipv6(current_net_ns(), link, (int) value);
    else
        err = net_vif_conf_set(current_net_ns(), link, link_keys[v6][at].conf, (int) value);
    return err == _ENODEV ? _ENOENT : err;
}
static void link_dir_getname(struct proc_entry *entry, char *buf) {
    struct net_vif_info info;
    if (net_vif_get(current_net_ns(), entry->fd, NULL, &info) == 0)
        snprintf(buf, MAX_NAME, "%s", info.name);
    else
        snprintf(buf, MAX_NAME, "if%d", entry->fd);
}
#define LINK_KEYS_DIR(ident, v6) \
    static void ident##_getname(struct proc_entry *entry, char *buf) { \
        snprintf(buf, MAX_NAME, "%s", link_keys[v6][(unsigned) entry->fd % LINK_KEYS].name); \
    } \
    static int ident##_show(struct proc_entry *entry, struct proc_data *buf) { \
        return link_key_show(entry, buf, v6); \
    } \
    static int ident##_update(struct proc_entry *entry, struct proc_data *data) { \
        return link_key_update(entry, data, v6); \
    } \
    static struct proc_dir_entry ident##_entry = {NULL, S_IFREG | 0644, .getname = ident##_getname, \
        .getowner = net_key_getowner, .show = ident##_show, .update = ident##_update}; \
    static bool ident##_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) { \
        if (*index >= LINK_KEYS || link_keys[v6][*index].name == NULL) \
            return false; \
        *next_entry = (struct proc_entry) {.meta = &ident##_entry, .fd = entry->fd * (int) LINK_KEYS + (int) *index}; \
        (*index)++; \
        return true; \
    } \
    static struct proc_dir_entry ident##_dir = {NULL, S_IFDIR, .getname = link_dir_getname, \
        .getowner = net_key_getowner, .readdir = ident##_readdir}
LINK_KEYS_DIR(ipv4_link, 0);
LINK_KEYS_DIR(ipv6_link, 1);

// The links after "all" and "default".
static bool link_dirs_readdir(struct proc_dir_entry *dir, unsigned long *index, struct proc_entry *next_entry) {
    int link = net_vif_after(current_net_ns(), (int) (*index - 2));
    if (link == 0)
        return false;
    *next_entry = (struct proc_entry) {.meta = dir, .fd = link};
    *index = (unsigned long) link + 2;
    return true;
}

static struct proc_dir_entry proc_sys_net_ipv4_confs[] = {
    {"all", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv4_all_readdir},
    {"default", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv4_default_readdir},
};
static bool proc_sys_net_ipv4_conf_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index >= 2)
        return link_dirs_readdir(&ipv4_link_dir, index, next_entry);
    *next_entry = (struct proc_entry) {.meta = &proc_sys_net_ipv4_confs[*index], .index = *index};
    (*index)++;
    return true;
}

// A directory's keys, and the directory in it.
static bool net_keys_and_dir(struct proc_dir_entry *dir, unsigned long keys, unsigned long *index, struct proc_entry *next_entry) {
    if (*index != keys)
        return false;
    *next_entry = (struct proc_entry) {.meta = dir, .index = *index};
    (*index)++;
    return true;
}
static struct proc_dir_entry proc_sys_net_ipv4_conf = {"conf", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv4_conf_readdir};
static bool proc_sys_net_ipv4_dir_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    return proc_sys_net_ipv4_readdir(entry, index, next_entry) ||
        net_keys_and_dir(&proc_sys_net_ipv4_conf, sizeof(proc_sys_net_ipv4_keys) / sizeof(proc_sys_net_ipv4_keys[0]), index, next_entry);
}

static struct sys_key proc_sys_net_ipv6_keys[] = {
    {.name = "bindv6only", .value = {0}, .max = 1},
};
NET_KEYS_DIR(proc_sys_net_ipv6, NET_IPV6_BASE)

bool sysctl_bindv6only(void) {
    long values[SYS_KEY_VALUES];
    net_key_values(&proc_sys_net_ipv6_keys[0], NET_IPV6_BASE, values);
    return values[0] != 0;
}

// net.ipv6.conf. Its disable_ipv6 does what it says: a link has no IPv6 address
// then (fs/net_vif.c).
static int sys_update_ipv6_disabled_all(struct proc_data *data);
static int sys_update_ipv6_forwarding_all(struct proc_data *data);
#define NET_IPV6_CONF_KEYS(...) \
    {.name = "disable_ipv6", .value = {0}, .min = INT32_MIN, .max = INT32_MAX, __VA_ARGS__}, \
    {.name = "accept_dad", .value = {1}, .min = INT32_MIN, .max = INT32_MAX}, \
    {.name = "accept_ra", .value = {1}, .min = INT32_MIN, .max = INT32_MAX}, \
    {.name = "accept_redirects", .value = {1}, .min = INT32_MIN, .max = INT32_MAX}, \
    {.name = "autoconf", .value = {1}, .min = INT32_MIN, .max = INT32_MAX}, \
    {.name = "hop_limit", .value = {64}, .min = 1, .max = 255}, \
    {.name = "use_tempaddr", .value = {0}, .min = INT32_MIN, .max = INT32_MAX}
static struct sys_key proc_sys_net_ipv6_all_keys[] = {
    NET_IPV6_CONF_KEYS(.update = sys_update_ipv6_disabled_all),
    {.name = "forwarding", .value = {0}, .min = INT32_MIN, .max = INT32_MAX, .update = sys_update_ipv6_forwarding_all},
};
static struct sys_key proc_sys_net_ipv6_default_keys[] = {
    NET_IPV6_CONF_KEYS(),
    {.name = "forwarding", .value = {0}, .min = INT32_MIN, .max = INT32_MAX},
};
#define NET_IPV6_CONF_FORWARDING (sizeof(proc_sys_net_ipv6_all_keys) / sizeof(proc_sys_net_ipv6_all_keys[0]) - 1)
NET_KEYS_DIR(proc_sys_net_ipv6_all, NET_IPV6_ALL_BASE)
NET_KEYS_DIR(proc_sys_net_ipv6_default, NET_IPV6_DEFAULT_BASE)

static int sys_update_ipv6_disabled_all(struct proc_data *data) {
    struct net_namespace *ns = current_net_ns();
    long value;
    int err = proc_sys_scalar_parse(data, INT32_MIN, INT32_MAX, &value);
    if (err < 0)
        return err;
    // The machine's own interfaces are iOS's, and keep what they have.
    if (ns == NULL && value != 0)
        return _EPERM;
    if ((err = net_key_set(&proc_sys_net_ipv6_all_keys[0], NET_IPV6_ALL_BASE, &value)) < 0 ||
            (err = net_key_set(&proc_sys_net_ipv6_default_keys[0], NET_IPV6_DEFAULT_BASE, &value)) < 0)
        return err;
    return net_vif_disable_ipv6(ns, 0, (int) value);
}
// (To "all" is to every link there is, and to what a new one has.)
static int sys_update_ipv6_forwarding_all(struct proc_data *data) {
    long value;
    int err = proc_sys_scalar_parse(data, INT32_MIN, INT32_MAX, &value);
    if (err < 0 ||
            (err = net_key_set(&proc_sys_net_ipv6_all_keys[NET_IPV6_CONF_FORWARDING], NET_IPV6_ALL_BASE + NET_IPV6_CONF_FORWARDING, &value)) < 0 ||
            (err = net_key_set(&proc_sys_net_ipv6_default_keys[NET_IPV6_CONF_FORWARDING], NET_IPV6_DEFAULT_BASE + NET_IPV6_CONF_FORWARDING, &value)) < 0)
        return err;
    (void) net_vif_conf_set(current_net_ns(), 0, NET_VIF_CONF6_FORWARDING, value != 0);
    return 0;
}
int sysctl_ipv6_disabled_default(struct net_namespace *ns) {
    long values[SYS_KEY_VALUES];
    net_ns_key_values(ns, &proc_sys_net_ipv6_default_keys[0], NET_IPV6_DEFAULT_BASE, values);
    return (int) values[0];
}
static long link_key_default(struct net_namespace *ns, bool v6, const char *name) {
    long values[SYS_KEY_VALUES] = {0};
    if (!v6 && strcmp(name, "forwarding") == 0) {
        unsigned slot;
        struct sys_key *key = ip_forward_key(&slot);
        net_ns_key_values(ns, key, slot, values);
        return values[0];
    }
    struct sys_key *keys = v6 ? proc_sys_net_ipv6_default_keys : proc_sys_net_ipv4_default_keys;
    const unsigned count = v6 ? sizeof(proc_sys_net_ipv6_default_keys) / sizeof(keys[0]) : sizeof(proc_sys_net_ipv4_default_keys) / sizeof(keys[0]);
    for (unsigned i = 0; i < count; i++)
        if (strcmp(keys[i].name, name) == 0)
            net_ns_key_values(ns, &keys[i], (v6 ? NET_IPV6_DEFAULT_BASE : NET_IPV4_DEFAULT_BASE) + i, values);
    return values[0];
}
void sysctl_link_defaults(struct net_namespace *ns, int *conf) {
    for (int v6 = 0; v6 < 2; v6++)
        for (unsigned i = 0; i < LINK_KEYS && link_keys[v6][i].name != NULL; i++)
            if (link_keys[v6][i].conf != NET_VIF_CONFS)
                conf[link_keys[v6][i].conf] = (int) link_key_default(ns, v6 != 0, link_keys[v6][i].name);
}
bool sysctl_main_forwards(bool v6) {
    unsigned slot;
    return sysctl_get(v6 ? &proc_sys_net_ipv6_all_keys[NET_IPV6_CONF_FORWARDING].value[0] : &ip_forward_key(&slot)->value[0]) != 0;
}

static struct proc_dir_entry proc_sys_net_ipv6_confs[] = {
    {"all", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv6_all_readdir},
    {"default", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv6_default_readdir},
};
static bool proc_sys_net_ipv6_conf_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < 2) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_net_ipv6_confs[*index], .index = *index};
        (*index)++;
        return true;
    }
    return link_dirs_readdir(&ipv6_link_dir, index, next_entry);
}
static struct proc_dir_entry proc_sys_net_ipv6_conf = {"conf", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv6_conf_readdir};
static bool proc_sys_net_ipv6_dir_readdir(struct proc_entry *entry, unsigned long *index, struct proc_entry *next_entry) {
    return proc_sys_net_ipv6_readdir(entry, index, next_entry) ||
        net_keys_and_dir(&proc_sys_net_ipv6_conf, sizeof(proc_sys_net_ipv6_keys) / sizeof(proc_sys_net_ipv6_keys[0]), index, next_entry);
}

// user.max_*_namespaces: how many one user may have made. Linux's default is
// half the threads there may be.
#define NS_LIMIT (MAX_PID / 2)
enum { NS_CGROUP, NS_IPC, NS_MNT, NS_NET, NS_PID, NS_TIME, NS_USER, NS_UTS };
static struct sys_key proc_sys_user_keys[] = {
    [NS_CGROUP] = {.name = "max_cgroup_namespaces", .value = {NS_LIMIT}},
    [NS_IPC] = {.name = "max_ipc_namespaces", .value = {NS_LIMIT}},
    [NS_MNT] = {.name = "max_mnt_namespaces", .value = {NS_LIMIT}},
    [NS_NET] = {.name = "max_net_namespaces", .value = {NS_LIMIT}},
    [NS_PID] = {.name = "max_pid_namespaces", .value = {NS_LIMIT}},
    [NS_TIME] = {.name = "max_time_namespaces", .value = {NS_LIMIT}},
    [NS_USER] = {.name = "max_user_namespaces", .value = {NS_LIMIT}},
    [NS_UTS] = {.name = "max_uts_namespaces", .value = {NS_LIMIT}},
};
SYS_KEYS_DIR(proc_sys_user)

int sysctl_ns_check(dword_t flags, bool new_time) {
    static const struct { dword_t flag; int key; } kinds[] = {
        {0x02000000, NS_CGROUP}, {0x08000000, NS_IPC}, {0x00020000, NS_MNT},
        {0x40000000, NS_NET}, {0x20000000, NS_PID}, {0x10000000, NS_USER}, {0x04000000, NS_UTS},
    };
    if (new_time && sysctl_get(&proc_sys_user_keys[NS_TIME].value[0]) == 0)
        return _ENOSPC;
    for (unsigned i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++)
        if ((flags & kinds[i].flag) && sysctl_get(&proc_sys_user_keys[kinds[i].key].value[0]) == 0)
            return _ENOSPC;
    return 0;
}

static bool sys_show_net_netfilter(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}

static bool sys_show_net_unix(struct proc_entry *UNUSED(entry), unsigned long *UNUSED(index), struct proc_entry *UNUSED(next_entry)) {
    return 0;
}

static int sys_show_net_debug_exception_trace(struct proc_entry * UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", 0);
    
    return 0;
}

struct proc_dir_entry proc_sys_debug[] = {
    {.name = "exception-trace", .show = sys_show_net_debug_exception_trace},
};

#define PROC_SYS_DEBUG_LEN sizeof(proc_sys_debug)/sizeof(proc_sys_debug[0])

static bool proc_sys_debug_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < PROC_SYS_DEBUG_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_debug[*index], .index = *index};
        (*index)++;
        return true;
    }
    
    return false;
}

static int sys_show_net_unix_hostname(struct proc_entry * UNUSED(entry), struct proc_data *buf) {
    struct uname uts;
    char hostname[sizeof(uts.hostname)];
    get_current_hostname(hostname, sizeof(hostname));
    proc_printf(buf, "%s\n", hostname);
    return 0;
}

// Writing /proc/sys/kernel/hostname sets the hostname, exactly as
// sethostname(2) does -- which is how `hostname foo` works on a system whose
// hostname(1) writes the file rather than making the syscall. The file was
// mode 0444 with no update handler at all, so those simply failed.
static int sys_update_kernel_hostname(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    struct uname uts;
    size_t len = data->size;
    // A trailing newline is what `echo foo > hostname` writes; it is not part
    // of the name.
    while (len > 0 && (data->data[len - 1] == '\n' || data->data[len - 1] == '\r'))
        len--;
    if (len >= sizeof(uts.hostname))
        return _EINVAL;
    char new_hostname[sizeof(uts.hostname)];
    memcpy(new_hostname, data->data, len);
    new_hostname[len] = '\0';
    struct uts_namespace *ns = uts_ns_current();
    lock(&ns->lock, 0);
    memcpy(ns->hostname, new_hostname, len + 1);
    unlock(&ns->lock);
    return 0;
}

// /proc/sys/kernel/domainname, the same for the NIS domain: what
// setdomainname(2) sets and uname(2) reports, per UTS namespace, "(none)"
// until something names it. The file was missing, and systemd makes it
// read-only (with hostname beside it) for every ProtectHostname=yes service
// that keeps the host's UTS namespace -- logind, udevd, userdbd -- and fails
// the service at step NAMESPACE when there is nothing there to bind.
static int sys_show_kernel_domainname(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    struct uts_namespace *ns = uts_ns_current();
    char domainname[sizeof(ns->domainname)];
    lock(&ns->lock, 0);
    memcpy(domainname, ns->domainname, sizeof(domainname));
    unlock(&ns->lock);
    domainname[sizeof(domainname) - 1] = '\0';
    // Unset reads "(none)", as uname(2) reports it.
    proc_printf(buf, "%s\n", domainname[0] != '\0' ? domainname : "(none)");
    return 0;
}

static int sys_update_kernel_domainname(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    struct uts_namespace *ns = uts_ns_current();
    size_t len = data->size;
    while (len > 0 && (data->data[len - 1] == '\n' || data->data[len - 1] == '\r'))
        len--;
    if (len >= sizeof(ns->domainname))
        return _EINVAL;
    lock(&ns->lock, 0);
    memcpy(ns->domainname, data->data, len);
    ns->domainname[len] = '\0';
    unlock(&ns->lock);
    return 0;
}

static int sys_show_kernel_osrelease(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    struct uname uts;
    do_uname(&uts);
    proc_printf(buf, "%s\n", uts.release);
    return 0;
}

static int sys_show_kernel_version(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    struct uname uts;
    do_uname(&uts);
    proc_printf(buf, "%s\n", uts.version);
    return 0;
}

static int sys_show_kernel_cap_last_cap(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    // CAP_LAST_CAP_ is the same number the full capability masks in
    // /proc/PID/status are built from, so the two cannot drift apart.
    proc_printf(buf, "%d\n", CAP_LAST_CAP_);
    return 0;
}

static int sys_show_kernel_random_poolsize(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", RANDOM_POOL_BITS);
    return 0;
}

static int sys_show_kernel_random_entropy_avail(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    // Randomness is host-backed, so the pool always reads as full.
    proc_printf(buf, "%d\n", RANDOM_POOL_BITS);
    return 0;
}

// RFC 4122 v4 (random) UUID, formatted as the canonical 8-4-4-4-12 hex string
// real Linux reports from these two files. Missing entirely was a real gap:
// bash >= 5.1's $RANDOM seeding and various distro profile/rc scripts (seen
// live on Arch Linux ARM's default bash) read /proc/sys/kernel/random/{uuid,
// boot_id} unconditionally and print "No such file or directory" to stderr
// on every new shell when it's absent.
static void format_random_uuid(struct proc_data *buf, const unsigned char *b) {
    proc_printf(buf, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static int sys_show_kernel_random_uuid(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    // A fresh random UUID on every read, matching real Linux.
    unsigned char b[16];
    get_random((char *) b, sizeof(b));
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    format_random_uuid(buf, b);
    return 0;
}

// A single UUID generated once per iSH launch and reused for every read,
// matching real Linux's "constant for this boot, changes across reboots"
// contract (systemd and friends use it to detect a reboot happened).
static bool boot_id_generated = false;
static unsigned char boot_id[16];

// A session that is restored is the boot it was saved in: Podman takes another ID to
// mean that the machine has restarted, and all that ran gone.
static const unsigned char *boot_id_get(void) {
    if (!boot_id_generated) {
        get_random((char *) boot_id, sizeof(boot_id));
        boot_id[6] = (boot_id[6] & 0x0f) | 0x40;
        boot_id[8] = (boot_id[8] & 0x3f) | 0x80;
        boot_id_generated = true;
    }
    return boot_id;
}
void boot_id_ckpt_save(unsigned char id[16]) {
    memcpy(id, boot_id_get(), sizeof(boot_id));
}
void boot_id_ckpt_restore(const unsigned char id[16]) {
    memcpy(boot_id, id, sizeof(boot_id));
    boot_id_generated = true;
}

static int sys_show_kernel_random_boot_id(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    format_random_uuid(buf, boot_id_get());
    return 0;
}

struct proc_dir_entry proc_sys_kernel_random[] = {
    {.name = "boot_id", .show = sys_show_kernel_random_boot_id},
    {.name = "entropy_avail", .show = sys_show_kernel_random_entropy_avail},
    {.name = "poolsize", .show = sys_show_kernel_random_poolsize},
    {.name = "uuid", .show = sys_show_kernel_random_uuid},
};

#define PROC_SYS_KERNEL_RANDOM_LEN sizeof(proc_sys_kernel_random)/sizeof(proc_sys_kernel_random[0])

static bool proc_sys_kernel_random_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < PROC_SYS_KERNEL_RANDOM_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_kernel_random[*index], .index = *index};
        (*index)++;
        return true;
    }

    return false;
}

// These four advertised mode 0644 and then refused every write with EPERM,
// even for root, because they had no .update at all. `sysctl -w
// kernel.pid_max=...` failed, and worse, `sysctl -p` aborts at the first
// failing key -- so one unwritable knob in /etc/sysctl.conf silently dropped
// every setting after it. A file that says it is writable has to either take
// the write or say why.
static int sys_show_kernel_pid_max(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%u\n", task_pid_max());
    return 0;
}

static int sys_update_kernel_pid_max(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    // Linux's range, 301..PID_MAX_LIMIT; out of it is EINVAL, as on Linux.
    // Allocation still wraps at MAX_PID, the table size (task_set_pid_max).
    int err = proc_sys_scalar_parse(data, 301, PID_MAX_LIMIT, &value);
    if (err < 0)
        return err;
    return task_set_pid_max((dword_t) value);
}

// AOK has no thread-count cap distinct from the pid space, so this reports and
// accepts a value without a separate limit behind it. Accepting the write is
// still the right answer: the alternative is failing `sysctl -p` over a knob
// whose only common use is being raised, and a raised ceiling AOK does not
// enforce refuses nothing that would otherwise have worked.
static _Atomic long kernel_threads_max = MAX_PID;

static int sys_show_kernel_threads_max(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%ld\n", atomic_load_explicit(&kernel_threads_max, memory_order_relaxed));
    return 0;
}

static int sys_update_kernel_threads_max(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, 1, INT32_MAX, &value);
    if (err < 0)
        return err;
    atomic_store_explicit(&kernel_threads_max, value, memory_order_relaxed);
    return 0;
}

static int sys_show_kernel_ngroups_max(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    // The real ceiling setgroups() enforces (kernel/task.h), not a number
    // chosen to look like Linux's. glibc reads this file for
    // sysconf(_SC_NGROUPS_MAX); musl answers from its own constant and never
    // asks, which is why the guest may still report 32.
    proc_printf(buf, "%d\n", MAX_GROUPS);
    return 0;
}

// The id a uid or gid reads as where it cannot be represented: across a user
// namespace boundary, or through a 16-bit uid call. AOK has neither, so this
// is Linux's default; bubblewrap reads both before anything else and refuses
// to start without them.
static int sys_show_kernel_overflowid(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", 65534);
    return 0;
}

static int sys_show_kernel_randomize_va_space(struct proc_entry *UNUSED(entry), struct proc_data *buf) {
    proc_printf(buf, "%d\n", aslr_randomize_va_space());
    return 0;
}

// Root only, 0 to 2, as on Linux; it applies from the next exec. Read-only
// in effect while the cache of translated code is on (kernel/personality.h):
// a write of the value already in force succeeds, any other is EPERM, which
// sysctl(8) reports and systemd-sysctl passes over.
static int sys_update_kernel_randomize_va_space(struct proc_entry *UNUSED(entry), struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, 0, 2, &value);
    if (err < 0)
        return err;
    if (aslr_randomize_va_space_locked())
        return (int) value == aslr_randomize_va_space() ? 0 : _EPERM;
    aslr_set_randomize_va_space((int) value);
    return 0;
}

// kernel.keys.*: what kernel/keys.c keeps to.
static struct proc_dir_entry proc_sys_kernel_keys_entry;

static void proc_sys_kernel_keys_getname(struct proc_entry *entry, char *buf) {
    snprintf(buf, 256, "%s", keys_limit_name((unsigned) entry->fd));
}
static int proc_sys_kernel_keys_show(struct proc_entry *entry, struct proc_data *buf) {
    proc_printf(buf, "%u\n", *keys_limit((unsigned) entry->fd));
    return 0;
}
static int proc_sys_kernel_keys_update(struct proc_entry *entry, struct proc_data *data) {
    if (!superuser())
        return _EPERM;
    long value;
    int err = proc_sys_scalar_parse(data, entry->fd == 0 ? 0 : 1, INT32_MAX, &value);
    if (err == 0)
        *keys_limit((unsigned) entry->fd) = (unsigned) value;
    return err;
}
static bool proc_sys_kernel_keys_readdir(struct proc_entry *UNUSED(entry), unsigned long *index,
        struct proc_entry *next_entry) {
    if (keys_limit_name((unsigned) *index) == NULL)
        return false;
    *next_entry = (struct proc_entry) {&proc_sys_kernel_keys_entry, .fd = (sdword_t) *index};
    (*index)++;
    return true;
}
static struct proc_dir_entry proc_sys_kernel_keys_entry = {NULL, S_IFREG | 0644,
    .getname = proc_sys_kernel_keys_getname, .show = proc_sys_kernel_keys_show,
    .update = proc_sys_kernel_keys_update};

// The limits of System V IPC, each namespace's own (kernel/ipc_ns.h).
enum { SYSV_MSGMAX, SYSV_MSGMNB, SYSV_MSGMNI, SYSV_SEM, SYSV_RMID_FORCED, SYSV_SHMALL, SYSV_SHMMAX, SYSV_SHMMNI };
#define SYSV_IDS_MAX 32768
static const int sysv_limit_max[] = {
    [SYSV_MSGMAX] = INT32_MAX, [SYSV_MSGMNB] = INT32_MAX, [SYSV_MSGMNI] = SYSV_IDS_MAX,
    [SYSV_RMID_FORCED] = 1, [SYSV_SHMMNI] = SYSV_IDS_MAX,
};
static _Atomic int *sysv_limit(struct ipc_namespace *ns, int which) {
    switch (which) {
        case SYSV_MSGMAX: return &ns->limits.msgmax;
        case SYSV_MSGMNB: return &ns->limits.msgmnb;
        case SYSV_MSGMNI: return &ns->limits.msgmni;
        case SYSV_RMID_FORCED: return &ns->limits.shm_rmid_forced;
        case SYSV_SHMMNI: return &ns->limits.shmmni;
    }
    return NULL;
}

static int sysv_limit_show(int which, struct proc_data *buf) {
    struct ipc_namespace *ns = ipc_ns_current();
    if (which == SYSV_SHMMAX || which == SYSV_SHMALL)
        proc_printf(buf, "%"PRIu64"\n", ipc_limit_shown(atomic_load(which == SYSV_SHMMAX ? &ns->limits.shmmax : &ns->limits.shmall)));
    else if (which == SYSV_SEM)
        proc_printf(buf, "%d\t%d\t%d\t%d\n", atomic_load(&ns->limits.sem[0]), atomic_load(&ns->limits.sem[1]),
                atomic_load(&ns->limits.sem[2]), atomic_load(&ns->limits.sem[3]));
    else
        proc_printf(buf, "%d\n", atomic_load(sysv_limit(ns, which)));
    return 0;
}

// A long without a sign: shmmax's default does not fit one with it.
static int sysv_limit_parse_size(struct proc_data *data, uint64_t *out) {
    char text[64], *end;
    size_t n = data->size < sizeof(text) - 1 ? data->size : sizeof(text) - 1;
    memcpy(text, data->data, n);
    text[n] = '\0';
    const char *digits = text + strspn(text, " \t");
    if (*digits < '0' || *digits > '9')
        return _EINVAL;
    errno = 0;
    *out = strtoull(digits, &end, 10);
    return errno != 0 || end[strspn(end, " \t\r\n")] != '\0' ? _EINVAL : 0;
}

static int sysv_limit_update(int which, struct proc_data *data) {
    struct ipc_namespace *ns = ipc_ns_current();
    // Root's, or the root's of the user namespace it was made in.
    if (!superuser() && !(ns->user_ns != NULL && current->euid == user_ns_make_kuid(ns->user_ns, 0)))
        return _EPERM;
    if (which == SYSV_SHMMAX || which == SYSV_SHMALL) {
        uint64_t value;
        int err = sysv_limit_parse_size(data, &value);
        if (err == 0)
            atomic_store(which == SYSV_SHMMAX ? &ns->limits.shmmax : &ns->limits.shmall, value);
        return err;
    }
    if (which != SYSV_SEM) {
        long value;
        // (proc_sys_scalar_parse reads 0 to 0 as no bounds.)
        int err = proc_sys_scalar_parse(data, 0, sysv_limit_max[which], &value);
        if (err < 0)
            return err;
        atomic_store(sysv_limit(ns, which), (int) value);
        if (which == SYSV_RMID_FORCED && value != 0)
            shm_destroy_orphaned(ns);
        return 0;
    }
    // Four numbers, of which a write may give the first few.
    char text[128], *save = NULL;
    size_t n = data->size < sizeof(text) - 1 ? data->size : sizeof(text) - 1;
    memcpy(text, data->data, n);
    text[n] = '\0';
    long values[4];
    int given = 0;
    for (char *word = strtok_r(text, " \t\r\n", &save); word != NULL && given < 4; word = strtok_r(NULL, " \t\r\n", &save)) {
        struct proc_data one = {.data = word, .size = strlen(word)};
        int err = proc_sys_scalar_parse(&one, 0, INT32_MAX, &values[given++]);
        if (err < 0)
            return err;
    }
    if (given == 4 && values[SEM_LIMIT_MNI] > SYSV_IDS_MAX)
        return _ERANGE;
    for (int i = 0; i < given; i++)
        atomic_store(&ns->limits.sem[i], (int) values[i]);
    return given > 0 ? 0 : _EINVAL;
}

#define SYSV_LIMIT(name, which) \
    static int sys_show_kernel_##name(struct proc_entry *UNUSED(entry), struct proc_data *buf) { \
        return sysv_limit_show(which, buf); \
    } \
    static int sys_update_kernel_##name(struct proc_entry *UNUSED(entry), struct proc_data *data) { \
        return sysv_limit_update(which, data); \
    }
SYSV_LIMIT(msgmax, SYSV_MSGMAX)
SYSV_LIMIT(msgmnb, SYSV_MSGMNB)
SYSV_LIMIT(msgmni, SYSV_MSGMNI)
SYSV_LIMIT(sem, SYSV_SEM)
SYSV_LIMIT(shm_rmid_forced, SYSV_RMID_FORCED)
SYSV_LIMIT(shmall, SYSV_SHMALL)
SYSV_LIMIT(shmmax, SYSV_SHMMAX)
SYSV_LIMIT(shmmni, SYSV_SHMMNI)

static int sys_show_kernel_ostype(struct proc_data *buf) {
    proc_printf(buf, "Linux\n");
    return 0;
}
static int sys_show_kernel_arch(struct proc_data *buf) {
    struct uname uts;
    do_uname(&uts);
    proc_printf(buf, "%s\n", uts.arch);
    return 0;
}

// What a core file is called, and what systemd-coredump and apport take over
// by writing here. Kept; AOK writes no core files.
#define CORE_PATTERN_MAX 128
static char core_pattern[CORE_PATTERN_MAX] = "core";
static lock_t core_pattern_lock = LOCK_INITIALIZER;
static int sys_show_kernel_core_pattern(struct proc_data *buf) {
    char text[CORE_PATTERN_MAX];
    lock(&core_pattern_lock, 0);
    memcpy(text, core_pattern, sizeof(text));
    unlock(&core_pattern_lock);
    proc_printf(buf, "%s\n", text);
    return 0;
}
static int sys_update_kernel_core_pattern(struct proc_data *data) {
    size_t n = data->size;
    const char *newline = memchr(data->data, '\n', n);
    if (newline != NULL)
        n = (size_t) (newline - data->data);
    if (n > CORE_PATTERN_MAX - 1)
        n = CORE_PATTERN_MAX - 1;
    lock(&core_pattern_lock, 0);
    memcpy(core_pattern, data->data, n);
    core_pattern[n] = '\0';
    unlock(&core_pattern_lock);
    return 0;
}

sysctl_t sysctl_dmesg_restrict = 0;

static struct sys_key proc_sys_kernel_keys[] = {
    {.name = "arch", .mode = 0444, .show = sys_show_kernel_arch},
    {.name = "core_pattern", .show = sys_show_kernel_core_pattern, .update = sys_update_kernel_core_pattern},
    {.name = "core_pipe_limit", .value = {0}},
    {.name = "core_uses_pid", .value = {0}},
    {.name = "dmesg_restrict", .at = &sysctl_dmesg_restrict, .max = 1},
    {.name = "kptr_restrict", .value = {0}, .max = 2},
    {.name = "ostype", .mode = 0444, .show = sys_show_kernel_ostype},
    {.name = "panic", .value = {0}},
    {.name = "panic_on_oops", .value = {0}},
    {.name = "printk", .value = {7, 4, 1, 7}, .count = 4},
    {.name = "printk_ratelimit", .value = {5}},
    {.name = "printk_ratelimit_burst", .value = {10}},
    {.name = "sched_rr_timeslice_ms", .value = {100}, .mode = 0444},
    {.name = "sysrq", .value = {0}},
    {.name = "tainted", .value = {0}, .mode = 0444},
};
SYS_KEYS(proc_sys_kernel)

static int sys_show_pty_nr(struct proc_data *buf) {
    proc_printf(buf, "%u\n", pty_count());
    return 0;
}
static struct sys_key proc_sys_kernel_pty_keys[] = {
    {.name = "max", .value = {MAX_PTYS}, .mode = 0444},
    {.name = "nr", .mode = 0444, .show = sys_show_pty_nr},
    {.name = "reserve", .value = {0}, .mode = 0444},
};
SYS_KEYS_DIR(proc_sys_kernel_pty)

static int sys_show_seccomp_actions(struct proc_data *buf) {
    // SECCOMP_GET_ACTION_AVAIL's (kernel/seccomp.c).
    proc_printf(buf, "kill_process kill_thread trap errno trace log allow\n");
    return 0;
}
static struct sys_key proc_sys_kernel_seccomp_keys[] = {
    {.name = "actions_avail", .mode = 0444, .show = sys_show_seccomp_actions},
};
SYS_KEYS_DIR(proc_sys_kernel_seccomp)

struct proc_dir_entry proc_sys_kernel[] = {
    {.name = "cap_last_cap", .show = sys_show_kernel_cap_last_cap},
    {"domainname", S_IFREG | 0644, .show = sys_show_kernel_domainname, .update = sys_update_kernel_domainname},
    {"hostname", S_IFREG | 0644, .show = sys_show_net_unix_hostname, .update = sys_update_kernel_hostname},
    {"keys", S_IFDIR, .readdir = proc_sys_kernel_keys_readdir},
    {"msgmax", S_IFREG | 0644, .show = sys_show_kernel_msgmax, .update = sys_update_kernel_msgmax},
    {"msgmnb", S_IFREG | 0644, .show = sys_show_kernel_msgmnb, .update = sys_update_kernel_msgmnb},
    {"msgmni", S_IFREG | 0644, .show = sys_show_kernel_msgmni, .update = sys_update_kernel_msgmni},
    {.name = "ngroups_max", .show = sys_show_kernel_ngroups_max},
    {.name = "osrelease", .show = sys_show_kernel_osrelease},
    {.name = "overflowgid", .show = sys_show_kernel_overflowid},
    {.name = "overflowuid", .show = sys_show_kernel_overflowid},
    {"pid_max", S_IFREG | 0644, .show = sys_show_kernel_pid_max, .update = sys_update_kernel_pid_max},
    {"pty", S_IFDIR, .readdir = proc_sys_kernel_pty_readdir},
    {"random", S_IFDIR, .readdir = proc_sys_kernel_random_readdir},
    {"randomize_va_space", S_IFREG | 0644, .show = sys_show_kernel_randomize_va_space,
        .update = sys_update_kernel_randomize_va_space},
    {"seccomp", S_IFDIR, .readdir = proc_sys_kernel_seccomp_readdir},
    {"sem", S_IFREG | 0644, .show = sys_show_kernel_sem, .update = sys_update_kernel_sem},
    {"shm_rmid_forced", S_IFREG | 0644, .show = sys_show_kernel_shm_rmid_forced, .update = sys_update_kernel_shm_rmid_forced},
    {"shmall", S_IFREG | 0644, .show = sys_show_kernel_shmall, .update = sys_update_kernel_shmall},
    {"shmmax", S_IFREG | 0644, .show = sys_show_kernel_shmmax, .update = sys_update_kernel_shmmax},
    {"shmmni", S_IFREG | 0644, .show = sys_show_kernel_shmmni, .update = sys_update_kernel_shmmni},
    {"threads-max", S_IFREG | 0644, .show = sys_show_kernel_threads_max, .update = sys_update_kernel_threads_max},
    {.name = "version", .show = sys_show_kernel_version},
};

#define PROC_SYS_KERNEL_LEN sizeof(proc_sys_kernel)/sizeof(proc_sys_kernel[0])

static bool proc_sys_kernel_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < PROC_SYS_KERNEL_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_kernel[*index], .index = *index};
        (*index)++;
        return true;
    }
    return proc_sys_kernel_next(PROC_SYS_KERNEL_LEN, index, next_entry);
}

struct proc_dir_entry proc_sys_net[] = {
    {"core", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_core_readdir},
    {"ipv4", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv4_dir_readdir},
    {"ipv6", S_IFDIR, .getowner = net_key_getowner, .readdir = proc_sys_net_ipv6_dir_readdir},
    {"netfilter", S_IFDIR, .readdir = sys_show_net_netfilter},
    {"unix", S_IFDIR, .readdir = sys_show_net_unix},
};

#define PROC_SYS_NET_LEN sizeof(proc_sys_net)/sizeof(proc_sys_net[0])

static bool proc_sys_net_readdir(struct proc_entry *UNUSED(entry), unsigned long *index, struct proc_entry *next_entry) {
    if (*index < PROC_SYS_NET_LEN) {
        *next_entry = (struct proc_entry) {.meta = &proc_sys_net[*index], .index = *index};
        (*index)++;
        return true;
    }
    
    return false;
}

struct proc_dir_entry proc_net = {NULL, S_IFDIR, .readdir = proc_sys_net_readdir};

struct proc_children proc_sys_children = PROC_CHILDREN({
    {"abi", S_IFDIR, .readdir = sys_show_abi},
    {"debug", S_IFDIR, .readdir = proc_sys_debug_readdir},
    {"dev", S_IFDIR, .readdir = sys_show_dev},
    {"fs", S_IFDIR, .readdir = proc_sys_fs_readdir},
    {"fscache", S_IFDIR, .readdir = sys_show_fscache},
    {"kernel", S_IFDIR, .readdir = &proc_sys_kernel_readdir},
    {"net", S_IFDIR, .readdir = &proc_sys_net_readdir},
    {"sunrpc", S_IFDIR, .readdir = sys_show_sunrpc},
    {"user", S_IFDIR, .readdir = proc_sys_user_readdir},
    {"vm", S_IFDIR, .readdir = proc_sys_vm_readdir},
   //{.name = "dev", .show = proc_show_dev},
});

void proc_sys_init(struct proc_dir_entry *root_entry) {
    struct proc_dir_entry *debug_dir;
    struct proc_dir_entry *fs_dir;
    struct proc_dir_entry *kernel_dir;
    struct proc_dir_entry *net_dir;
    struct proc_dir_entry *vm_dir;

    if (root_entry == NULL)
        return;

    proc_set_children_parent(&proc_sys_children, root_entry);

    debug_dir = proc_children_find(&proc_sys_children, "debug");
    if (debug_dir != NULL)
        proc_set_entries_parent(proc_sys_debug, PROC_SYS_DEBUG_LEN, debug_dir);

    fs_dir = proc_children_find(&proc_sys_children, "fs");
    if (fs_dir != NULL) {
        proc_set_entries_parent(proc_sys_fs_entries, PROC_SYS_FS_LEN, fs_dir);
        proc_sys_fs_entry.parent = fs_dir;
        proc_sys_fs_mqueue_entry.parent =
                proc_find_entry(proc_sys_fs_entries, PROC_SYS_FS_LEN, "mqueue");
    }

    kernel_dir = proc_children_find(&proc_sys_children, "kernel");
    if (kernel_dir != NULL) {
        proc_set_entries_parent(proc_sys_kernel, PROC_SYS_KERNEL_LEN, kernel_dir);
        proc_set_entries_parent(proc_sys_kernel_random, PROC_SYS_KERNEL_RANDOM_LEN,
                proc_find_entry(proc_sys_kernel, PROC_SYS_KERNEL_LEN, "random"));
        proc_sys_kernel_entry.parent = kernel_dir;
        proc_sys_kernel_pty_entry.parent = proc_find_entry(proc_sys_kernel, PROC_SYS_KERNEL_LEN, "pty");
        proc_sys_kernel_seccomp_entry.parent =
                proc_find_entry(proc_sys_kernel, PROC_SYS_KERNEL_LEN, "seccomp");
    }

    proc_sys_user_entry.parent = proc_children_find(&proc_sys_children, "user");
    vm_dir = proc_children_find(&proc_sys_children, "vm");
    if (vm_dir != NULL)
        proc_sys_vm_entry.parent = vm_dir;

    net_dir = proc_children_find(&proc_sys_children, "net");
    if (net_dir != NULL) {
        proc_set_entries_parent(proc_sys_net, PROC_SYS_NET_LEN, net_dir);
        proc_net.parent = net_dir;
        proc_sys_net_core_entry.parent = proc_find_entry(proc_sys_net, PROC_SYS_NET_LEN, "core");
        proc_sys_net_ipv4_entry.parent = proc_find_entry(proc_sys_net, PROC_SYS_NET_LEN, "ipv4");
        proc_sys_net_ipv6_entry.parent = proc_find_entry(proc_sys_net, PROC_SYS_NET_LEN, "ipv6");
        proc_sys_net_ipv4_conf.parent = proc_sys_net_ipv4_entry.parent;
        proc_sys_net_ipv6_conf.parent = proc_sys_net_ipv6_entry.parent;
        proc_set_entries_parent(proc_sys_net_ipv4_confs, 2, &proc_sys_net_ipv4_conf);
        proc_set_entries_parent(proc_sys_net_ipv6_confs, 2, &proc_sys_net_ipv6_conf);
        proc_sys_net_ipv4_all_entry.parent = &proc_sys_net_ipv4_confs[0];
        proc_sys_net_ipv4_default_entry.parent = &proc_sys_net_ipv4_confs[1];
        proc_sys_net_ipv6_all_entry.parent = &proc_sys_net_ipv6_confs[0];
        proc_sys_net_ipv6_default_entry.parent = &proc_sys_net_ipv6_confs[1];
        ipv6_link_dir.parent = &proc_sys_net_ipv6_conf;
        ipv6_link_entry.parent = &ipv6_link_dir;
    }
}
