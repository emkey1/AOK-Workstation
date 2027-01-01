#ifndef KERNEL_SYSCTL_H
#define KERNEL_SYSCTL_H
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include "misc.h"

// The /proc/sys keys something outside fs/proc/sys.c acts on. The rest are
// numbers a program may read and set (fs/proc/sys.c, struct sys_key).
typedef _Atomic long sysctl_t;
static inline long sysctl_get(sysctl_t *key) {
    return atomic_load_explicit(key, memory_order_relaxed);
}

extern sysctl_t sysctl_dmesg_restrict;       // kernel.
extern sysctl_t sysctl_protected_symlinks;   // fs., as are these
extern sysctl_t sysctl_protected_hardlinks;
extern sysctl_t sysctl_protected_fifos;
extern sysctl_t sysctl_protected_regular;
extern sysctl_t sysctl_pipe_max_size;
extern sysctl_t sysctl_leases_enable;        // (fs/lease.c)
extern sysctl_t sysctl_lease_break_time;
extern sysctl_t sysctl_unprivileged_userfaultfd; // vm. (kernel/userfaultfd.c)
extern sysctl_t sysctl_tcp_keepalive_time;   // net.ipv4., as are these
extern sysctl_t sysctl_tcp_keepalive_intvl;
extern sysctl_t sysctl_tcp_keepalive_probes;

// net.ipv6.bindv6only, of the calling task's network namespace.
bool sysctl_bindv6only(void);

struct net_namespace;
// net.ipv4.ip_unprivileged_port_start of a namespace: the ports below it take
// CAP_NET_BIND_SERVICE.
long sysctl_unprivileged_port_start(struct net_namespace *ns);

// net.ipv6.conf.default.disable_ipv6 of a namespace: what a new link has.
int sysctl_ipv6_disabled_default(struct net_namespace *ns);
// ...and of the rest of conf.default, by enum net_vif_conf (fs/net_vif.h).
void sysctl_link_defaults(struct net_namespace *ns, int *conf);
// Does the machine pass on what comes in by the host's interfaces: net.ipv4.ip_forward,
// or net.ipv6.conf.all.forwarding? (Every link made here has that of its own.)
bool sysctl_main_forwards(bool v6);

// net.ipv4.tcp_congestion_control: what a new TCP socket has, one of
// tcp_congestion_known's.
const char *sysctl_tcp_congestion(void);
bool tcp_congestion_known(const char *name);

// net.ipv4.ping_group_range: whether the caller may make an ICMP socket
// without being privileged.
bool sysctl_ping_allowed(void);

// What fs.pipe-max-size is until it is set: Linux's, 1 MiB.
#define PIPE_MAX_SIZE_DEFAULT 1048576

// user.max_*_namespaces: ENOSPC if a namespace of a kind in `flags` (CLONE_NEW*,
// and time apart, whose flag clone(2) spells otherwise) is not to be made. How
// many there are is not counted, so what is acted on is zero, which is how
// they are turned off.
int sysctl_ns_check(dword_t flags, bool new_time);

// What has been written under /proc/sys, for a checkpoint (fs/proc.c). The first
// allocates *data, NULL when nothing has been.
int sysctl_ckpt_save(char **data, size_t *size);
int sysctl_ckpt_restore(char *data, size_t size);
// /proc/sys/kernel/random/boot_id.
void boot_id_ckpt_save(unsigned char id[16]);
void boot_id_ckpt_restore(const unsigned char id[16]);

// Descriptions open, for /proc/sys/fs/file-nr.
extern _Atomic long open_files;

#endif
