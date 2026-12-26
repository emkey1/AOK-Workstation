// cachestat(2): how much of a range of a file is in the page cache.
//
// A file kept on the host is in the host's cache, and the host is asked page by
// page (mincore). A file of a tmpfs, or a memfd, is nowhere else, so all of it
// is cached. Neither host can say what is under writeback or was evicted; those
// are 0. Measured on Linux 6.18: tests/manual/process_mem_calls.c.

struct cachestat_range_ {
    qword_t off;
    qword_t len;
};

struct cachestat_ {
    qword_t cache;
    qword_t dirty;
    qword_t writeback;
    qword_t evicted;
    qword_t recently_evicted;
};

// Count the guest pages of [first, last] that lie in a host page in the cache.
static int cachestat_host(int real_fd, uint64_t first, uint64_t last, struct cachestat_ *out) {
    const uint64_t host_page = (uint64_t) real_page_size;
    unsigned char vec[4096];
    uint64_t at = (first << PAGE_BITS) & ~(host_page - 1);
    const uint64_t end = (last + 1) << PAGE_BITS;
    while (at < end) {
        uint64_t len = end - at;
        if (len > sizeof(vec) * host_page)
            len = sizeof(vec) * host_page;
        void *map = mmap(NULL, (size_t) len, PROT_READ, MAP_SHARED, real_fd, (off_t) at);
        if (map == MAP_FAILED)
            return errno_map();
        int err = mincore(map, (size_t) len, (void *) vec) < 0 ? errno_map() : 0;
        munmap(map, (size_t) len);
        if (err < 0)
            return err;
        for (uint64_t i = 0; i * host_page < len; i++) {
            if (!(vec[i] & 1))
                continue;
            uint64_t from = (at + i * host_page) >> PAGE_BITS;
            uint64_t to = ((at + (i + 1) * host_page) >> PAGE_BITS) - 1;
            from = from < first ? first : from;
            to = to > last ? last : to;
            out->cache += to - from + 1;
#ifdef MINCORE_MODIFIED
            if (vec[i] & MINCORE_MODIFIED)
                out->dirty += to - from + 1;
#endif
        }
        at += len;
    }
    return 0;
}

dword_t sys_cachestat_guest(fd_t f, guest_addr_t range_addr, guest_addr_t stat_addr, dword_t flags) {
    STRACE("cachestat(%d, %#llx, %#llx, %#x)", f, (unsigned long long) range_addr,
            (unsigned long long) stat_addr, flags);
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    struct cachestat_range_ range;
    if (user_get(range_addr, range))
        return _EFAULT;
    struct statbuf stat;
    int err = generic_fstat(fd, &stat);
    if (err < 0)
        return err;
    // It tells what others have read, so it is for the owner and for those who
    // may write.
    struct statbuf write_stat = stat;
    if ((fd_getflags(fd) & O_ACCMODE_) == O_RDONLY_ && current->fsuid != stat.uid &&
            !capable_wrt_inode(&stat, CAP_FOWNER_) &&
            access_check_file(&write_stat, AC_W, fd->mount, NULL, fd) < 0)
        return _EPERM;
    if (flags != 0)
        return _EINVAL;

    struct cachestat_ out = {};
    if (S_ISREG(stat.mode) && stat.size > 0) {
        uint64_t pages = ((uint64_t) stat.size + PAGE_SIZE - 1) >> PAGE_BITS;
        uint64_t first = range.off >> PAGE_BITS;
        // A length of 0 is to the end of the file.
        uint64_t end = range.off + range.len;
        uint64_t last = range.len == 0 || end < range.off ? pages - 1 : (end - 1) >> PAGE_BITS;
        if (last >= pages)
            last = pages - 1;
        if (first <= last) {
            if (memfd_fd_is(fd) || (fd->mount != NULL && fd->mount->fs == &tmpfs))
                out.cache = last - first + 1;
            // (fakefs has a table of its own, with realfs's calls in it.)
            else if (fd->ops->mmap == realfs_fdops.mmap && fd->real_fd >= 0)
                err = cachestat_host(fd->real_fd, first, last, &out);
        }
    }
    if (err < 0)
        return err;
    return user_put(stat_addr, out) ? _EFAULT : 0;
}

dword_t sys_cachestat(fd_t f, addr_t range, addr_t stat, dword_t flags) {
    return sys_cachestat_guest(f, range, stat, flags);
}

// posix_fadvise(2). The advice is only that, and the host's page cache is its own
// affair: but what is not advice, or is about something that has no pages, is
// refused as Linux refuses it.
dword_t sys_fadvise(fd_t f, sqword_t UNUSED(offset), sqword_t len, dword_t advice) {
    STRACE("fadvise64(%d, %lld, %d)", f, (long long) len, advice);
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    if (S_ISFIFO(fd->type))
        return _ESPIPE;
    // POSIX_FADV_NORMAL to POSIX_FADV_NOREUSE.
    return len < 0 || advice > 5 ? _EINVAL : 0;
}

// i386's two: 250, whose length is one word, and 272.
dword_t sys_fadvise64(fd_t f, dword_t off_low, dword_t off_high, dword_t len, dword_t advice) {
    return sys_fadvise(f, (sqword_t) ((qword_t) off_high << 32 | off_low), len, advice);
}
dword_t sys_fadvise64_64(fd_t f, dword_t off_low, dword_t off_high, dword_t len_low, dword_t len_high,
        dword_t advice) {
    return sys_fadvise(f, (sqword_t) ((qword_t) off_high << 32 | off_low),
            (sqword_t) ((qword_t) len_high << 32 | len_low), advice);
}
