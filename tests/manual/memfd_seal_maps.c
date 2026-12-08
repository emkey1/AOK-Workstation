// memfd_seal_maps.c -- a memfd's seals hold against mappings, and a mapping
// that may not write may not punch either. Linux: once F_SEAL_WRITE or
// F_SEAL_FUTURE_WRITE is set, a shared mapping cannot be made writable, at
// mmap (EPERM) or afterwards with mprotect (EACCES); F_SEAL_WRITE is EBUSY
// while a writable shared mapping exists; MADV_REMOVE needs a shared
// mapping that may write (EACCES otherwise, and the file is left alone); and a memfd
// made with MFD_NOEXEC_SEAL cannot be given execute bits (EPERM). Measured
// on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "test_common.h"

#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MADV_REMOVE
#define MADV_REMOVE 9
#endif

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#define WANT_ERR(what, call, want) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-44s %ld errno %d\n", what, r_, e_); \
    if (r_ != -1 || e_ != (want)) \
        bad("%s: returned %ld errno %d, want -1 errno %d", what, r_, e_, (int) (want)); \
} while (0)

#define WANT_OK(what, call) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-44s %ld errno %d\n", what, r_, e_); \
    if (r_ < 0) \
        bad("%s: errno %d, want success", what, e_); \
} while (0)

#define SZ 8192

static int new_memfd(const char *name, unsigned flags) {
    int fd = memfd_create(name, flags);
    if (fd < 0) {
        bad("memfd_create(%s): %s", name, strerror(errno));
        return -1;
    }
    char block[SZ];
    memset(block, 'm', sizeof(block));
    if (write(fd, block, sizeof(block)) != sizeof(block))
        bad("filling %s: %s", name, strerror(errno));
    return fd;
}

static int first_byte(int fd) {
    char c = 0;
    if (pread(fd, &c, 1, 0) != 1)
        return -1;
    return c;
}

static void write_seal(int seal, const char *label) {
    char what[96];
    int fd = new_memfd(label, MFD_ALLOW_SEALING);
    if (fd < 0)
        return;
    snprintf(what, sizeof(what), "%s: set", label);
    WANT_OK(what, fcntl(fd, F_ADD_SEALS, seal));

    snprintf(what, sizeof(what), "%s: write", label);
    WANT_ERR(what, write(fd, "x", 1), EPERM);
    snprintf(what, sizeof(what), "%s: pwrite", label);
    WANT_ERR(what, pwrite(fd, "x", 1, 0), EPERM);

    errno = 0;
    void *m = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m != MAP_FAILED || errno != EPERM)
        bad("%s: writable shared mmap: %p errno %d, want MAP_FAILED EPERM", label, m, errno);
    if (m != MAP_FAILED)
        munmap(m, SZ);

    m = mmap(NULL, SZ, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        bad("%s: read-only shared mmap: %s", label, strerror(errno));
    } else {
        snprintf(what, sizeof(what), "%s: mprotect to writable", label);
        WANT_ERR(what, mprotect(m, SZ, PROT_READ | PROT_WRITE), EACCES);
        snprintf(what, sizeof(what), "%s: MADV_REMOVE, read-only mapping", label);
        WANT_ERR(what, madvise(m, 4096, MADV_REMOVE), EACCES);
        if (((char *) m)[0] != 'm')
            bad("%s: the mapping no longer shows the contents", label);
        munmap(m, SZ);
    }

    // a private copy is the mapper's own
    m = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) {
        bad("%s: private writable mmap: %s", label, strerror(errno));
    } else {
        ((char *) m)[0] = 'p';
        munmap(m, SZ);
    }
    if (first_byte(fd) != 'm')
        bad("%s: the contents changed (first byte %d)", label, first_byte(fd));
    close(fd);
}

int main(int argc, char **argv) {
    test_init(argc, argv);

    write_seal(F_SEAL_WRITE, "F_SEAL_WRITE");
    write_seal(F_SEAL_FUTURE_WRITE, "F_SEAL_FUTURE_WRITE");

    // F_SEAL_WRITE waits for writable shared mappings to go; FUTURE_WRITE
    // lets the one that exists carry on
    {
        int fd = new_memfd("busy", MFD_ALLOW_SEALING);
        char *m = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (fd >= 0 && m != MAP_FAILED) {
            WANT_ERR("F_SEAL_WRITE with a writable mapping", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
            WANT_OK("F_SEAL_FUTURE_WRITE with one", fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
            m[0] = 'w';
            if (first_byte(fd) != 'w')
                bad("the existing mapping stopped writing through");
            munmap(m, SZ);
            WANT_OK("F_SEAL_WRITE once it is gone", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
        } else {
            bad("busy: setup: %s", strerror(errno));
        }
        if (fd >= 0)
            close(fd);
    }

    // MADV_REMOVE: a shared writable mapping punches, anything less does not
    {
        int fd = new_memfd("punch", 0);
        char *rw = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        char *ro = mmap(NULL, SZ, PROT_READ, MAP_SHARED, fd, 0);
        char *pv = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        if (fd < 0 || rw == MAP_FAILED || ro == MAP_FAILED || pv == MAP_FAILED) {
            bad("punch: setup: %s", strerror(errno));
        } else {
            WANT_ERR("MADV_REMOVE, private", madvise(pv, 4096, MADV_REMOVE), EACCES);
            if (first_byte(fd) != 'm')
                bad("a refused MADV_REMOVE changed the file (first byte %d)", first_byte(fd));
            WANT_OK("MADV_REMOVE, shared writable", madvise(rw, 4096, MADV_REMOVE));
            if (first_byte(fd) != 0 || rw[4096] != 'm')
                bad("MADV_REMOVE: first byte %d, byte 4096 %d; want 0 and 'm'", first_byte(fd), rw[4096]);
            // What counts is whether the mapping MAY write -- the file is
            // open for writing and unsealed -- not its protection now.
            WANT_OK("MADV_REMOVE, shared, mapped read-only", madvise(ro + 4096, 4096, MADV_REMOVE));
            if (rw[4096] != 0)
                bad("MADV_REMOVE through the read-only mapping: byte 4096 is %d, want 0", rw[4096]);
        }
        if (fd >= 0)
            close(fd);
    }

    // a file opened read-only, mapped shared: not punchable either
    {
        char path[] = "/tmp/memfd_seal_maps.XXXXXX";
        int w = mkstemp(path);
        char block[SZ];
        memset(block, 'f', sizeof(block));
        if (w < 0 || write(w, block, sizeof(block)) != sizeof(block)) {
            bad("temp file: %s", strerror(errno));
        } else {
            int r = open(path, O_RDONLY);
            char *m = mmap(NULL, SZ, PROT_READ, MAP_SHARED, r, 0);
            if (r < 0 || m == MAP_FAILED) {
                bad("read-only file mapping: %s", strerror(errno));
            } else {
                WANT_ERR("MADV_REMOVE, file open read-only", madvise(m, 4096, MADV_REMOVE), EACCES);
                WANT_ERR("mprotect to writable, file open read-only", mprotect(m, SZ, PROT_READ | PROT_WRITE), EACCES);
                if (first_byte(r) != 'f')
                    bad("the read-only file changed (first byte %d)", first_byte(r));
                munmap(m, SZ);
            }
            if (r >= 0)
                close(r);
        }
        if (w >= 0)
            close(w);
        unlink(path);
    }

    // MFD_NOEXEC_SEAL: no execute bits, ever
    {
        int fd = memfd_create("noexec", MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
        if (fd < 0) {
            bad("memfd_create(MFD_NOEXEC_SEAL): %s", strerror(errno));
        } else {
            struct stat st;
            int seals = fcntl(fd, F_GET_SEALS);
            if (!(seals & F_SEAL_EXEC))
                bad("MFD_NOEXEC_SEAL: seals %#x lack F_SEAL_EXEC", seals);
            WANT_ERR("fchmod 0777 under F_SEAL_EXEC", fchmod(fd, 0777), EPERM);
            if (fstat(fd, &st) < 0 || (st.st_mode & 0111))
                bad("MFD_NOEXEC_SEAL: mode %o", (unsigned) (st.st_mode & 07777));
            close(fd);
        }
    }
    return finish_suite("memfd_seal_maps");
}
