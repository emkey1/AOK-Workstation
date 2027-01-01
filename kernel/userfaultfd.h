#ifndef KERNEL_USERFAULTFD_H
#define KERNEL_USERFAULTFD_H

#include "misc.h"

struct fd;
struct mm;

// userfaultfd(2), as far as telling which pages were written goes
// (kernel/userfaultfd.c, which says what that leaves out).
int_t sys_userfaultfd(dword_t flags);

// An address space is going: what watched it has nothing to watch.
void userfaultfd_mm_gone(struct mm *mm);
// A watched mapping grew where it is, by pages that have been given its marks.
// The caller holds the memory write lock.
void userfaultfd_grew(struct mm *mm, page_t start, pages_t pages);

#endif
