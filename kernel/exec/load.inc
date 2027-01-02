// Part of kernel/exec.c, which #includes it here: reading ELF headers, ASLR, the vdso and sigpage, loading the image.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

bool guest_abi_built(const char *name) {
    if (name == NULL)
        return false;
    static const struct { const char *name; bool built; } abis[] = {
        {"i386", ISH_GUEST_I386}, {"amd64", ISH_GUEST_AMD64}, {"arm64", ISH_GUEST_ARM64},
        {"riscv64", ISH_GUEST_RISCV64}, {"ppc64", ISH_GUEST_PPC64},
    };
    for (size_t i = 0; i < sizeof(abis) / sizeof(abis[0]); i++)
        if (strcmp(abis[i].name, name) == 0)
            return abis[i].built;
    return false;
}

// Guest arches can be compiled out with meson -Dguest_archs=... (the
// ISH_GUEST_* defines). This is the master gate: an ELF for a disabled arch
// is simply not recognized, so every exec of one fails with ENOEXEC and no
// downstream engine/syscall/signal path can ever see the ABI.
static bool elf_abi_detect(byte_t bitness, uint16_t machine, enum guest_abi *abi_out) {
    enum guest_abi abi;
    if (ISH_GUEST_AMD64 && bitness == ELF_64BIT && machine == ELF_X86_64) {
        abi = GUEST_ABI_AMD64;
    } else if (ISH_GUEST_ARM64 && bitness == ELF_64BIT && machine == ELF_AARCH64) {
        abi = GUEST_ABI_ARM64;
    } else if (ISH_GUEST_RISCV64 && bitness == ELF_64BIT && machine == ELF_RISCV) {
        abi = GUEST_ABI_RISCV64;
    } else if (ISH_GUEST_PPC64 && bitness == ELF_64BIT && machine == ELF_PPC64) {
        abi = GUEST_ABI_PPC64;
    } else if (ISH_GUEST_I386 && bitness == ELF_32BIT && machine == ELF_X86) {
        abi = GUEST_ABI_I386;
    } else {
        return false;
    }
    if (abi_out != NULL)
        *abi_out = abi;
    return true;
}

static bool elf_value_fits_addr(enum guest_abi abi, qword_t value) {
    return guest_abi_addr_valid(abi, value);
}

// Read the file being executed at `off`, leaving the description's position
// alone. The description can be the caller's own: open_exec shares it when no
// path reaches the file (a memfd, an unlinked file), and exec must leave the
// caller's offset where the caller put it. Every loader reads through here.
//
// Only a description of exec's own can lack pread (open_exec never shares one
// that does), so the lseek+read fallback moves nobody else's position. It is
// still needed: jumping through a NULL pread was a host EXC_BAD_ACCESS abort
// when execing a binary that lived on tmpfs, before tmpfs had one.
static ssize_t exec_read_at(struct fd *fd, void *buf, size_t size, off_t_ off) {
    if (fd->ops->pread != NULL)
        return fd->ops->pread(fd, buf, size, (off_t) off);
    if (fd->ops->lseek == NULL || fd->ops->read == NULL)
        return _EINVAL;
    off_t_ at = fd->ops->lseek(fd, off, LSEEK_SET);
    if (at < 0)
        return at;
    return fd->ops->read(fd, buf, size);
}

static int read_header(struct fd *fd, struct elf_info *header) {
    union {
        struct elf_header elf32;
        struct elf64_header elf64;
    } raw;

    ssize_t err;
    if ((err = exec_read_at(fd, &raw, sizeof(raw), 0)) < (ssize_t) sizeof(struct elf_header)) {
        if (err < 0)
            return _EIO;
        return _ENOEXEC;
    }

    struct elf_header *ident = &raw.elf32;
    enum guest_abi elf_abi;
    if (memcmp(&ident->magic, ELF_MAGIC, sizeof(ident->magic)) != 0
            || (ident->type != ELF_EXECUTABLE && ident->type != ELF_DYNAMIC)
            || ident->endian != ELF_LITTLEENDIAN
            || ident->elfversion1 != 1
            || !elf_abi_detect(ident->bitness, ident->machine, &elf_abi))
        return _ENOEXEC;

    if (ident->bitness == ELF_32BIT) {
        *header = (struct elf_info) {
            .abi = elf_abi,
            .bitness = ident->bitness,
            .type = raw.elf32.type,
            .machine = raw.elf32.machine,
            .entry_point = raw.elf32.entry_point,
            .prghead_off = raw.elf32.prghead_off,
            .phent_size = raw.elf32.phent_size,
            .phent_count = raw.elf32.phent_count,
        };
    } else if (ident->bitness == ELF_64BIT) {
        if (err < (ssize_t) sizeof(struct elf64_header))
            return _ENOEXEC;
        *header = (struct elf_info) {
            .abi = elf_abi,
            .bitness = ident->bitness,
            .type = raw.elf64.type,
            .machine = raw.elf64.machine,
            .entry_point = raw.elf64.entry_point,
            .prghead_off = raw.elf64.prghead_off,
            .phent_size = raw.elf64.phent_size,
            .phent_count = raw.elf64.phent_count,
        };
    } else {
        return _ENOEXEC;
    }
    return 0;
}

static int read_prg_headers(struct fd *fd, struct elf_info header, struct elf_prg_info **ph_out) {
    size_t ph_size = sizeof(struct elf_prg_info) * header.phent_count;
    struct elf_prg_info *ph = malloc(ph_size);
    if (ph == NULL)
        return _ENOMEM;

    memset(ph, 0, ph_size);
    // Each entry at its own offset (exec_read_at). A table the file is too
    // short to hold is EIO, as Linux's elf_read makes any short read; this
    // used to consult errno, which a short read does not set, so the answer
    // was whatever an earlier host call had left there.

    if (header.bitness == ELF_32BIT) {
        if (header.phent_size < sizeof(struct prg_header)) {
            free(ph);
            return _ENOEXEC;
        }
        for (uint16_t i = 0; i < header.phent_count; i++) {
            struct prg_header raw;
            off_t_ at = (off_t_) (header.prghead_off + (qword_t) i * header.phent_size);
            if (exec_read_at(fd, &raw, sizeof(raw), at) != sizeof(raw)) {
                free(ph);
                return _EIO;
            }
            ph[i] = (struct elf_prg_info) {
                .type = raw.type,
                .flags = raw.flags,
                .offset = raw.offset,
                .vaddr = raw.vaddr,
                .filesize = raw.filesize,
                .memsize = raw.memsize,
                .alignment = raw.alignment,
            };
        }
    } else if (header.bitness == ELF_64BIT) {
        if (header.phent_size < sizeof(struct prg_header64)) {
            free(ph);
            return _ENOEXEC;
        }
        for (uint16_t i = 0; i < header.phent_count; i++) {
            struct prg_header64 raw;
            off_t_ at = (off_t_) (header.prghead_off + (qword_t) i * header.phent_size);
            if (exec_read_at(fd, &raw, sizeof(raw), at) != sizeof(raw)) {
                free(ph);
                return _EIO;
            }
            ph[i] = (struct elf_prg_info) {
                .type = raw.type,
                .flags = raw.flags,
                .offset = raw.offset,
                .vaddr = raw.vaddr,
                .filesize = raw.filesize,
                .memsize = raw.memsize,
                .alignment = raw.alignment,
            };
        }
    } else {
        free(ph);
        return _ENOEXEC;
    }

    *ph_out = ph;
    return 0;
}

// ---- address space layout randomization --------------------------------------
//
// Every process was laid out the same way every time: the stack, the heap,
// the program, the loader and every library at the same addresses, run after
// run, so an exploit could use them as constants. exec now moves each by a
// random number of pages, as Linux does (arch_mmap_rnd, randomize_stack_top,
// arch_randomize_brk), within what the emulated address space holds:
//
//                    i386          amd64 / arm64       riscv64 (Sv39)
//   mmap base        8 bits        28 / 18 bits        18 bits (1 GiB)
//   PIE base         8 bits        28 / 18 bits        mmap
//   heap start       32 MiB        1 GiB               1 GiB
//   stack top        8 MiB         16 GiB / 1 GiB      1 GiB
//   stack in-page    up to 4 KiB, 16-byte aligned, everywhere
//
// These are Linux's defaults. arm64's mmap base moved by 28 bits here once, and
// ThreadSanitizer, which on arm64 looks for libraries in the top 4 GiB alone,
// does not start under that. The mmap base moves the loader, the libraries,
// the vDSO or sigpage, a dynamic riscv64 PIE and every mapping made without an
// address.
//
// Off for a process with ADDR_NO_RANDOMIZE (setarch -R; gdb sets it by
// default), which a set-id exec clears first, and per randomize_va_space.
static _Atomic int randomize_va_space = -1;

int aslr_randomize_va_space(void) {
    int v = atomic_load(&randomize_va_space);
    if (v < 0) {
        const char *env = getenv("ISH_RANDOMIZE_VA_SPACE");
        v = env != NULL && env[0] >= '0' && env[0] <= '2' && env[1] == '\0' ? env[0] - '0' : 2;
        int expected = -1;
        if (!atomic_compare_exchange_strong(&randomize_va_space, &expected, v))
            v = expected;
    }
    return v;
}

void aslr_set_randomize_va_space(int value) {
    atomic_store(&randomize_va_space, value);
}

static _Atomic bool randomize_va_space_locked;

void aslr_lock_randomize_va_space(bool locked) {
    atomic_store(&randomize_va_space_locked, locked);
}

bool aslr_randomize_va_space_locked(void) {
    return atomic_load(&randomize_va_space_locked);
}

// A uniformly random page count below 2^bits.
static pages_t aslr_pages(unsigned bits) {
    uint64_t r = 0;
    get_random((char *) &r, sizeof(r));
    return (pages_t) (r & (((uint64_t) 1 << bits) - 1));
}

struct exec_aslr {
    pages_t mmap_shift;   // taken off the mmap ceiling
    pages_t pie_shift;    // added to a fixed PIE base (i386, amd64)
    pages_t brk_shift;    // added to the heap's start
    pages_t brk_room;     // how far that shift can reach, for the headroom
    pages_t stack_shift;  // taken off the stack's top
    unsigned stack_offset; // bytes below that, 16-byte aligned, < PAGE_SIZE
};

// How many bits of pages the mmap base moves by.
static unsigned exec_mmap_rnd_bits(enum guest_abi abi) {
    return !guest_abi_is_64bit(abi) ? 8 :
            abi == GUEST_ABI_RISCV64 || abi == GUEST_ABI_ARM64 ? 18 : 28;
}

static void exec_aslr_plan(struct exec_aslr *a, enum guest_abi abi, dword_t personality) {
    *a = (struct exec_aslr) {};
    int va_space = aslr_randomize_va_space();
    if (va_space < 1 || (personality & ADDR_NO_RANDOMIZE_))
        return;
    bool is_64bit = guest_abi_is_64bit(abi);
    unsigned mmap_bits = exec_mmap_rnd_bits(abi);
    a->mmap_shift = aslr_pages(mmap_bits);
    a->pie_shift = aslr_pages(mmap_bits);
    a->stack_shift = aslr_pages(guest_abi_vm_layout(abi).stack_rnd_bits);
    uint32_t off = 0;
    get_random((char *) &off, sizeof(off));
    a->stack_offset = off & (PAGE_SIZE - 1) & ~0xfu;
    if (va_space >= 2) {
        a->brk_room = is_64bit ? (0x40000000 >> PAGE_BITS) : (0x2000000 >> PAGE_BITS);
        a->brk_shift = aslr_pages(is_64bit ? 18 : 13);
        if (a->brk_shift >= a->brk_room)
            a->brk_shift = a->brk_room - 1;
    }
}

// How much further below the stack than the layout already has it mappings
// start, for an RLIMIT_STACK that needs more room than the least gap: Linux's
// mmap_base, for the 64-bit guests. Unlimited there means the old layout,
// mappings going up from the middle; here it is as much as a sixth of the
// address space, which is where a finite limit stops counting too.
static pages_t exec_stack_gap(enum guest_abi abi) {
    if (!guest_abi_is_64bit(abi))
        return 0;
    rlim_t_ limit = rlimit(RLIMIT_STACK_);
    pages_t most = (guest_abi_user_addr_max(abi) >> PAGE_BITS) / 6;
    pages_t want = limit == RLIM_INFINITY_ || (limit >> PAGE_BITS) > most ? most :
            (pages_t) (limit >> PAGE_BITS) + 256;   // and stack_guard_gap
    return want > GUEST_STACK_GAP_MIN_PAGES ? want - GUEST_STACK_GAP_MIN_PAGES : 0;
}

// The page a 64-bit guest's signal handler returns through: the kernel's
// rt_sigreturn trampoline, read-only and executable, as Linux keeps one in
// the vDSO (__kernel_rt_sigreturn). A handler returns to it when the program
// gave no SA_RESTORER -- musl on aarch64 never does, and riscv64 has no such
// flag -- and it used to return to a copy written onto the signal stack,
// which cannot run now that the stack is not executable. The instructions
// are the ones libgcc's unwinder looks for to recognise a signal frame.
//
// Recorded in mm->vdso, which a 64-bit guest otherwise leaves 0 and which a
// checkpoint already carries (i386 keeps its real vDSO there, and no 64-bit
// guest is ever handed it in an aux vector). Private anonymous memory, so a
// process that mprotects and rewrites its own copy changes nobody else's.
static int map_sigpage(struct task *task, enum guest_abi abi) {
    page_t page = pt_find_hole(task->mem, 1);
    if (page == BAD_PAGE)
        return _ENOMEM;
    int err = pt_map_nothing(task->mem, page, 1, P_READ | P_EXEC);
    if (err < 0)
        return err;
    struct pt_entry *entry = mem_pt(task->mem, page);
    if (entry == NULL || entry->data == NULL || entry->data->data == NULL)
        return _ENOMEM;
    uint8_t *code = (uint8_t *) entry->data->data + pt_offset(entry);
    static const uint32_t arm64_code[] = {0xd2801168u, 0xd4000001u};  // movz x8, #139; svc #0
    static const uint32_t riscv64_code[] = {0x08b00893u, 0x00000073u}; // li a7, 139; ecall
    // Linux's ppc64 __kernel_start_sigtramp_rt64: signal delivery starts
    // here with CTR the handler, and the handler returns past the bctrl with
    // r1 __SIGNAL_FRAMESIZE below the frame; rt_sigreturn finds the frame at
    // r1. libgcc's unwinder matches the last three words.
    static const uint32_t ppc64_code[] = {0x4e800421u,  // bctrl
                                          0x38210080u,  // addi r1, r1, 128
                                          0x380000acu,  // li r0, 172
                                          0x44000002u}; // sc
    static const uint8_t amd64_code[] = {0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, // mov $15, %rax
                                         0x0f, 0x05};                            // syscall
    switch (abi) {
        case GUEST_ABI_ARM64: memcpy(code, arm64_code, sizeof(arm64_code)); break;
        case GUEST_ABI_RISCV64: memcpy(code, riscv64_code, sizeof(riscv64_code)); break;
        case GUEST_ABI_PPC64: memcpy(code, ppc64_code, sizeof(ppc64_code)); break;
        case GUEST_ABI_AMD64: memcpy(code, amd64_code, sizeof(amd64_code)); break;
        default: break;
    }
    entry->data->name = "[sigpage]";
    task->mm->vdso = (guest_addr_t) page << PAGE_BITS;
    return 0;
}

// Map a private copy of a vDSO image at [page, page + pages), read and
// executable, and name it [vdso].
//
// A COPY, per process, like the [sigpage]: a debugger planting a breakpoint in
// clock_gettime, or a program that mprotects the page and patches it, changes
// its own clock and nobody else's. The i386 vDSO used to be the one static
// array in kernel/vdso.c mapped straight into every 32-bit process, so any of
// them could mprotect it writable and rewrite the clock_gettime every other
// one ran -- root's included. tests/manual/vdso_clock.c has both routes.
static int map_vdso_copy(struct task *task, const void *image, size_t size,
                         page_t page, pages_t pages) {
    int err = pt_map_nothing(task->mem, page, pages, P_READ | P_EXEC);
    if (err < 0)
        return err;
    struct pt_entry *entry = mem_pt(task->mem, page);
    if (entry == NULL || entry->data == NULL || entry->data->data == NULL)
        return _ENOMEM;
    memcpy((char *) entry->data->data + pt_offset(entry), image, size);
    entry->data->name = "[vdso]";
    return 0;
}

// The vDSO a 64-bit guest's C library reads the clock through, from
// vdso/amd64, arm64, riscv64 or ppc64/vdso.S (the arm64 one says what it is for).
// Its address lives only in the aux vector, which is where the C library and
// gdb look for it; a checkpoint carries the pages and the aux vector like any
// others.
//
// ISH_VDSO=0 in the host environment leaves it out -- *base stays 0, no
// AT_SYSINFO_EHDR goes in the aux vector, and the C library makes the system
// calls the vDSO replaces -- to A/B a problem against them.
static int map_vdso64(struct task *task, enum guest_abi abi, guest_addr_t *base) {
    *base = 0;
    const char *image, *end;
    switch (abi) {
        case GUEST_ABI_AMD64: image = vdso_amd64_image; end = vdso_amd64_image_end; break;
        case GUEST_ABI_ARM64: image = vdso_arm64_image; end = vdso_arm64_image_end; break;
        case GUEST_ABI_RISCV64: image = vdso_riscv64_image; end = vdso_riscv64_image_end; break;
        case GUEST_ABI_PPC64: image = vdso_ppc64_image; end = vdso_ppc64_image_end; break;
        default: return 0;
    }
    const char *knob = getenv("ISH_VDSO");
    if (knob != NULL && strcmp(knob, "0") == 0)
        return 0;
    size_t size = (size_t) (end - image);
    pages_t pages = (pages_t) ((size + PAGE_SIZE - 1) >> PAGE_BITS);
    page_t page = pt_find_hole(task->mem, pages);
    if (page == BAD_PAGE)
        return _ENOMEM;
    int err = map_vdso_copy(task, image, size, page, pages);
    if (err < 0)
        return err;
    *base = (guest_addr_t) page << PAGE_BITS;
    return 0;
}

static int load_entry(enum guest_abi abi, struct elf_prg_info ph, guest_addr_t bias, struct fd *fd) {
    int err;

    if (!elf_value_fits_addr(abi, ph.vaddr) || !elf_value_fits_addr(abi, ph.offset) ||
            !elf_value_fits_addr(abi, ph.memsize) || !elf_value_fits_addr(abi, ph.filesize))
        return _EOVERFLOW;
    if (ph.vaddr > guest_abi_vm_layout(abi).user_addr_max - bias)
        return _EOVERFLOW;

    guest_addr_t addr = (guest_addr_t) ph.vaddr + bias;
    guest_addr_t offset = (guest_addr_t) ph.offset;
    guest_addr_t memsize = (guest_addr_t) ph.memsize;
    guest_addr_t filesize = (guest_addr_t) ph.filesize;

    int flags = P_READ;
    if (ph.flags & PH_W) flags |= P_WRITE;
    if (ph.flags & PH_X) flags |= P_EXEC;
    // Decided by elf_exec before the image is loaded; see READ_IMPLIES_EXEC_.
    if (current->group->personality & READ_IMPLIES_EXEC_)
        flags |= P_EXEC;

    guest_addr_t file_end = addr + filesize;
    guest_addr_t mem_end = addr + memsize;
    guest_addr_t map_file_start = offset - PGOFFSET(addr);  // file offset of PAGE(addr)
    guest_addr_t content_file_end = offset + filesize;      // file offset where p_filesz ends

    // Guest pages spanned by the segment's file content, counted from the
    // segment's first page. This is the full extent mapped from the file by
    // default.
    pages_t fb_pages = PAGE_ROUND_UP(filesize + PGOFFSET(addr));

    // Guard against a host page that extends past the backing file's EOF.
    //
    // iOS host pages (16K) are larger than guest pages (4K). When a writable
    // PT_LOAD's file content ends partway through the final host page of its
    // private file mapping, the rest of that host page lies beyond the file's
    // EOF. The first write into that page -- the BSS zero-fill below, or any
    // guest store at run time -- triggers a copy-on-write fault, and the host
    // must page in the whole 16K cluster from the file to copy it. The part
    // past EOF makes APFS fail the pagein ("cluster_pagein past EOF") and the
    // guest dies with SIGBUS. (On a host whose page size equals the guest's,
    // the tail of the final page reads as zero and COW works, so we leave the
    // mapping alone there.)
    //
    // So when the host page is larger than the guest page, map only the whole
    // host pages that lie entirely within the file, and back the remainder --
    // the file tail that shares EOF's host page, plus the BSS -- with anonymous
    // memory, copying the residual file bytes into it. Read-only segments are
    // never written, so they never trigger the COW pagein and stay fully
    // file-backed (and shareable).
    bool split_tail = false;
    guest_addr_t residual_file_start = 0;  // file offset of bytes to copy into anon
    guest_addr_t split_file_size = 0;      // backing file size, for the copy clamp
    if (real_page_size > PAGE_SIZE && (flags & P_WRITE) && filesize != 0) {
        struct statbuf st;
        if (fd->mount->fs->fstat(fd, &st) >= 0) {
            guest_addr_t host_mask = (guest_addr_t) real_page_size - 1;
            guest_addr_t mapping_host_end = (content_file_end + host_mask) & ~host_mask;
            if ((qword_t) st.size < mapping_host_end) {
                // The final host page of the file mapping straddles EOF.
                split_tail = true;
                split_file_size = (guest_addr_t) st.size;
                guest_addr_t safe_file_end = (guest_addr_t) st.size & ~host_mask; // floor to host page
                guest_addr_t fb_file_end = content_file_end < safe_file_end ?
                        content_file_end : safe_file_end;
                fb_file_end &= ~host_mask;          // keep only whole host pages
                if (fb_file_end < map_file_start)
                    fb_file_end = map_file_start;   // nothing is safely file-backed
                fb_pages = (pages_t) ((fb_file_end - map_file_start) >> PAGE_BITS);
                residual_file_start = fb_file_end;
            }
        }
    }

    // Map the file-backed portion of the segment.
    if (fb_pages > 0) {
        // See fd_ops.mmap_prepare: the filesystem fetches what the mapping
        // will need, and ->mmap is entitled to assume it has run. This is the
        // path that loads a program off a FUSE mount, so it is the one that
        // most needs it.
        //
        // The address-space write lock IS held here (elf_exec takes it before
        // calling this), which for any other caller would be the exact thing
        // mmap_prepare exists to avoid. It is harmless here alone: exec_de_thread
        // has already reaped this process's other threads, and the mem being
        // locked is the freshly created one no other thread has ever seen, so
        // the quiesce has nothing to stop.
        if (fd->ops->mmap_prepare != NULL &&
                (err = fd->ops->mmap_prepare(fd, map_file_start,
                        (size_t) fb_pages << PAGE_BITS)) < 0) {
            amd64_trace_exec_loader_failure("segment-mmap-prepare", NULL, abi, &ph, bias, fd, err, NULL);
            return err;
        }
        if ((err = fd->ops->mmap(fd, current->mem, PAGE(addr), fb_pages,
                        map_file_start, flags, MMAP_PRIVATE)) < 0) {
            amd64_trace_exec_loader_failure("segment-mmap", NULL, abi, &ph, bias, fd, err, NULL);
            return err;
        }
        // TODO find a better place for these to avoid code duplication
        mem_pt(current->mem, PAGE(addr))->data->fd = fd_retain(fd);
        mem_pt(current->mem, PAGE(addr))->data->file_offset = map_file_start;
    }

    if (!split_tail) {
        // The file content's final page is mapped from the file. ELF requires the
        // remainder of that page (the BSS that shares the last file page) to read
        // as zero. When the host page size is larger than the guest page size,
        // the mmap above can otherwise expose later file bytes in that
        // guest-visible tail.
        dword_t tail_size = PAGE_SIZE - PGOFFSET(file_end);
        if (tail_size == PAGE_SIZE)
            tail_size = 0;

        if (tail_size != 0 && (flags & P_WRITE)) {
            // Unlock and lock the mem because the user functions must be
            // called without locking mem.
            struct mem *mem = current->mem;
            write_unlock(&mem->lock);

            int memset_err = user_memset(file_end, 0, tail_size);
            write_lock(&mem->lock);
            if (memset_err) {
                amd64_trace_exec_loader_failure("segment-bss-tail", NULL, abi, &ph, bias, fd, _EFAULT, NULL);
                return _EFAULT;
            }
        }

        if (memsize > filesize) {
            dword_t bss_size = memsize - filesize;
            if (tail_size > bss_size)
                tail_size = bss_size;
            dword_t extra_bss_size = bss_size - tail_size;
            if (extra_bss_size != 0) {
                if ((err = pt_map_nothing(current->mem, PAGE_ROUND_UP(file_end),
                                PAGE_ROUND_UP(extra_bss_size), flags)) < 0) {
                    amd64_trace_exec_loader_failure("segment-bss-map", NULL, abi, &ph, bias, fd, err, NULL);
                    return err;
                }
            }
        }
    } else {
        // Anonymous (zeroed) backing for the file tail sharing EOF's host page
        // plus the BSS, so neither the zero-fill below nor later guest stores
        // ever fault a file page past EOF.
        guest_addr_t anon_start = (guest_addr_t) (PAGE(addr) + fb_pages) << PAGE_BITS;
        pages_t anon_pages = mem_end > anon_start ? PAGE_ROUND_UP(mem_end - anon_start) : 0;
        if (anon_pages != 0) {
            if ((err = pt_map_nothing(current->mem, PAGE(anon_start), anon_pages, flags)) < 0) {
                amd64_trace_exec_loader_failure("segment-bss-map", NULL, abi, &ph, bias, fd, err, NULL);
                return err;
            }
        }

        // Copy the residual file bytes (the file content that fell into the anon
        // region) to the start of it; the rest stays zero (the BSS). Clamp to the
        // backing file's real size so an over-declared/truncated p_filesz never
        // makes us read past EOF or allocate an absurd buffer -- those bytes don't
        // exist and are already zero in the anon mapping.
        guest_addr_t copy_end = content_file_end < split_file_size ? content_file_end : split_file_size;
        dword_t copy_len = (dword_t) (copy_end - residual_file_start);
        if (copy_len != 0) {
            char *buf = malloc(copy_len);
            if (buf == NULL)
                return _ENOMEM;
            ssize_t got = exec_read_at(fd, buf, copy_len, (off_t_) residual_file_start);
            if (got < 0) {
                free(buf);
                amd64_trace_exec_loader_failure("segment-tail-read", NULL, abi, &ph, bias, fd, _EIO, NULL);
                return _EIO;
            }
            // A short read leaves the remaining bytes zero, which is what ELF
            // wants for any content claimed past a truncated p_filesz.
            if ((dword_t) got < copy_len)
                memset(buf + got, 0, copy_len - (dword_t) got);

            // user functions must be called without holding the mem lock.
            struct mem *mem = current->mem;
            write_unlock(&mem->lock);
            int write_err = user_write(anon_start, buf, copy_len);
            write_lock(&mem->lock);
            free(buf);
            if (write_err) {
                amd64_trace_exec_loader_failure("segment-tail-copy", NULL, abi, &ph, bias, fd, _EFAULT, NULL);
                return _EFAULT;
            }
        }
    }

    return 0;
}

// headroom: extra free pages requested ABOVE the image (the hole is
// found for image+headroom and the image is placed at its bottom).
// Used for the arm64 main executable so start_brk — which sits directly
// after the image — has real room to grow: pt_find_hole hands back the
// top of the mmap window, and parking the image there capped the heap
// at (nearly) zero bytes. Same failure mode as the amd64 32-MiB-brk bug
// fixed by pinning that ABI's PIE low; arm64 keeps dynamic placement
// (see the V8 CodeRange note at the call site) and reserves instead.
static guest_addr_t find_hole_for_elf(struct elf_info *header, struct elf_prg_info *ph, struct fd *library, pages_t headroom) {
    bool found = false;
    page_t first_page = 0;
    page_t last_page = 0;
    for (int i = 0; i < header->phent_count; i++) {
        if (ph[i].type != PT_LOAD)
            continue;

        qword_t end_vaddr = ph[i].vaddr + ph[i].memsize;
        if (end_vaddr < ph[i].vaddr)
            return 0;
        if (!elf_value_fits_addr(header->abi, end_vaddr) || !elf_value_fits_addr(header->abi, ph[i].vaddr))
            return 0;

        page_t seg_first = PAGE(ph[i].vaddr);
        page_t seg_last = PAGE_ROUND_UP(end_vaddr);
        if (!found) {
            first_page = seg_first;
            last_page = seg_last;
            found = true;
            continue;
        }
        if (seg_first < first_page)
            first_page = seg_first;
        if (seg_last > last_page)
            last_page = seg_last;
    }
    pages_t size = 0;
    if (found) {
        if (last_page < first_page)
            return 0;
        size = last_page - first_page;
    }
    // The loader has one address in every program, as a library does.
    page_t hole = library == NULL ? BAD_PAGE : library_place(current->mm, library, header->abi, size);
    if (hole == BAD_PAGE)
        hole = pt_find_hole(current->mem, size + headroom);
    if (hole == BAD_PAGE)
        return 0;
    guest_addr_t base = ((guest_addr_t) hole - first_page) << PAGE_BITS;
    return base;
}

static int elf_load_addr_candidate(enum guest_abi abi, struct elf_prg_info ph, guest_addr_t bias,
        guest_addr_t *addr_out) {
    qword_t mapped_load_addr = (qword_t) bias + ph.vaddr;
    if (ph.offset > mapped_load_addr)
        return _EOVERFLOW;
    mapped_load_addr -= ph.offset;
    if (!elf_value_fits_addr(abi, mapped_load_addr))
        return _EOVERFLOW;
    *addr_out = (guest_addr_t) mapped_load_addr;
    return 0;
}

static void amd64_trace_exec_attempt(const char *file, const char *argv) {
    (void) file;
    (void) argv;
}

static void amd64_trace_exec_loader_failure(const char *stage, const char *file, enum guest_abi abi,
        struct elf_prg_info *ph, guest_addr_t bias, struct fd *fd, int err, const char *interp_name) {
    (void) stage;
    (void) file;
    (void) abi;
    (void) ph;
    (void) bias;
    (void) fd;
    (void) err;
    (void) interp_name;
}

static bool i386_force_safe_exec_comm(const char *comm) {
    return comm != NULL &&
        strcmp(comm, "pkcsslotd") == 0;
}
