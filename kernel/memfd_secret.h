#ifndef KERNEL_MEMFD_SECRET_H
#define KERNEL_MEMFD_SECRET_H

#include "misc.h"

struct fd;
struct mem;
struct pt_entry;
struct secret_map;
struct fd_ops;

// memfd_secret(2): memory only the processes that map it can read
// (kernel/memfd_secret.c, which says what that means here).
extern const struct fd_ops memfd_secret_ops;

int_t sys_memfd_secret(dword_t flags);

bool memfd_secret_fd_is(struct fd *fd);

// Is this page secret memory? Then nobody reaches it but through the page
// tables of a process that maps it: not a debugger, not process_vm_readv, not
// /proc/<pid>/mem, not the kernel holding on to the page (a shared futex,
// vmsplice).
bool mem_entry_is_secret(const struct pt_entry *entry);
// Is there any on the machine? What costs something to ask for asks this first.
bool memfd_secret_in_use(void);
// Is any page of [addr, addr + size)? The caller holds no lock on `mem`.
bool mem_range_is_secret(struct mem *mem, guest_addr_t addr, size_t size);
// Does the address space map any? Cheap when the machine has none.
bool mem_maps_secret(struct mem *mem);

// Called from emu/memory.c when a mapping's last page goes, BEFORE its host
// memory is given back.
void memfd_secret_unmapped(struct secret_map *map);

#endif
