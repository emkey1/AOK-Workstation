#ifndef KERNEL_BPF_H
#define KERNEL_BPF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "misc.h"
#include "fs/dev.h"

// bpf(2), as far as the devices a cgroup may use (BPF_PROG_TYPE_CGROUP_DEVICE):
// how a container runtime says it on cgroup v2. Every other kind of program, and
// maps, are EINVAL, as for a kernel built without them.

struct cgroup;
struct cgroup_devices;                  // the programs attached to one cgroup

int_t sys_bpf_guest(dword_t cmd, guest_addr_t attr, dword_t size);
int_t sys_bpf(dword_t cmd, addr_t attr, dword_t size);

// May the calling task do this with a device: open it for reading or writing, or
// make its node? EPERM if a program of its cgroup says not. One load while no
// cgroup has a program.
enum { DEVICE_MKNOD = 1, DEVICE_READ = 2, DEVICE_WRITE = 4 };
int cgroup_device_check(bool block, dev_t_ dev, unsigned access);

// kernel/cgroup.c keeps the pointer; what it leads to is kernel/bpf.c's.
struct cgroup_devices **cgroup_devices_slot(struct cgroup *cg);
// The cgroup is gone, or a restore is to put others there.
void cgroup_devices_drop(struct cgroup *cg);

// For a saved session: the programs attached to `cg` as bytes, malloc'ed (none:
// NULL and 0), and back.
int cgroup_devices_save(struct cgroup *cg, char **data, size_t *size);
int cgroup_devices_restore(struct cgroup *cg, const char *data, size_t size);
// And a descriptor of a program, which systemd keeps for each it has attached.
// Restored, it is the same program as the cgroup's, whichever comes back first.
struct fd;
bool bpf_prog_fd_is(struct fd *fd);
void *bpf_prog_ckpt_describe(struct fd *fd, size_t *len);
struct fd *bpf_prog_ckpt_new(const void *data, size_t len);

#endif
