// /proc/ish/library_addresses, the switch behind the app's "Same Address for Each
// Library" setting: a library is at one address in every program, so that programs share
// its translation (kernel/exec/library.inc).
//
// With it on (the default) libc, and the loader, are where they were each time this
// program is started, while the stack, the heap's mappings and the program still move, and
// a program started beside another shares its translation. A loader's first mapping is
// told from any other: this maps its own file as musl and glibc do, both ways. What is in
// the way already sends it elsewhere. A set-id program lays its libraries out anew, and so
// does every program with the switch off. AOK only.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define SWITCH "/proc/ish/library_addresses"
#define RUNS 5
#ifndef AT_SECURE
#define AT_SECURE 23
#endif

static int failures;
#define CHECK(cond, ...) do { int ok_ = (cond); if (!ok_) failures++; \
    printf(ok_ ? "ok    " : "FAIL  "); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

struct report {
    uint64_t libc, loader, main, map, stack, file, room, again;
    long sharers;
    int secure, pie;
};

// How many more programs use a translated text than there are texts.
static long sharers(void) {
    char line[128];
    long texts = 0, uses = -1;
    FILE *f = fopen("/proc/ish/jit_idle", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        if (sscanf(line, "shared_texts %ld", &texts) != 1)
            sscanf(line, "shared_uses %ld", &uses);
    if (f != NULL)
        fclose(f);
    return uses < 0 ? -1 : uses - texts;
}

// What this program's file spans, and its segments' alignment.
static int span_of(int fd, size_t *span, size_t *align) {
    ElfW(Ehdr) e;
    ElfW(Phdr) p[32];
    if (pread(fd, &e, sizeof(e), 0) != sizeof(e) || e.e_type != ET_DYN || e.e_phnum > 32 ||
            pread(fd, p, e.e_phnum * sizeof(p[0]), (off_t) e.e_phoff) != (ssize_t) (e.e_phnum * sizeof(p[0])))
        return 0;
    size_t first = SIZE_MAX, last = 0;
    *align = 4096;
    for (int i = 0; i < e.e_phnum; i++) {
        if (p[i].p_type != PT_LOAD)
            continue;
        if (p[i].p_vaddr < first)
            first = p[i].p_vaddr;
        if (p[i].p_vaddr + p[i].p_memsz > last)
            last = p[i].p_vaddr + p[i].p_memsz;
        if (p[i].p_align > *align)
            *align = p[i].p_align;
    }
    *span = ((last + 4095) & ~(size_t) 4095) - (first & ~(size_t) 4095);
    return 1;
}

static int child_report(const char *self, int out) {
    struct report r = {.sharers = sharers(), .secure = (int) getauxval(AT_SECURE)};
    r.libc = (uint64_t) (uintptr_t) dlsym(RTLD_DEFAULT, "malloc");
    r.loader = (uint64_t) getauxval(AT_BASE);
    r.main = (uint64_t) (uintptr_t) &child_report;
    r.stack = (uint64_t) (uintptr_t) &r;
    r.map = (uint64_t) (uintptr_t) mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    size_t span, align;
    int fd = open(self, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && span_of(fd, &span, &align)) {
        r.pie = 1;
        // glibc's way for a library aligned to more than a page; then musl's, twice.
        if (align > 4096) {
            void *room = mmap(NULL, span >= align ? span + align : 2 * align, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            r.room = (uint64_t) (uintptr_t) room;
            munmap(room, span >= align ? span + align : 2 * align);
        }
        r.file = (uint64_t) (uintptr_t) mmap(NULL, span, PROT_READ, MAP_PRIVATE, fd, 0);
        r.again = (uint64_t) (uintptr_t) mmap(NULL, span, PROT_READ, MAP_PRIVATE, fd, 0);
        if (r.room == 0)
            r.room = r.file;
    }
    return write(out, &r, sizeof(r)) == (ssize_t) sizeof(r) ? 0 : 1;
}

static int collect(const char *path, struct report *out, int runs) {
    for (int i = 0; i < runs; i++) {
        int p[2], st;
        char arg[16];
        if (pipe(p) < 0)
            return 0;
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            snprintf(arg, sizeof(arg), "%d", p[1]);
            execl(path, path, "--report", arg, (char *) NULL);
            _exit(127);
        }
        close(p[1]);
        ssize_t n = read(p[0], &out[i], sizeof(out[i]));
        close(p[0]);
        waitpid(pid, &st, 0);
        if (n != (ssize_t) sizeof(out[i]))
            return 0;
    }
    return 1;
}

static int distinct(const struct report *r, int runs, size_t off) {
    int count = 0;
    for (int i = 0; i < runs; i++) {
        int seen = 0;
        for (int j = 0; j < i; j++)
            seen |= *(const uint64_t *) ((const char *) &r[i] + off) == *(const uint64_t *) ((const char *) &r[j] + off);
        count += !seen;
    }
    return count;
}
#define DISTINCT(r, field) distinct(r, RUNS, offsetof(struct report, field))

static int switch_read(const char *path) {
    int v = -1;
    FILE *f = fopen(path, "r");
    if (f != NULL) {
        if (fscanf(f, "%d", &v) != 1)
            v = -1;
        fclose(f);
    }
    return v;
}

static int switch_write(const char *v) {
    int fd = open(SWITCH, O_WRONLY);
    if (fd < 0)
        return -errno;
    int err = write(fd, v, strlen(v)) < 0 ? -errno : 0;
    close(fd);
    return err;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--report") == 0)
        return child_report(argv[0], atoi(argv[2]));
    test_init(argc, argv);
    int was = switch_read(SWITCH);
    if (was < 0) {
        printf("library_addresses: SKIP (no " SWITCH ")\n");
        return 77;
    }
    // Nothing moves with the cache of translated code on.
    int moving = switch_read("/proc/sys/kernel/randomize_va_space") > 0;
    int root = geteuid() == 0;
    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0)
        return 1;
    self[n] = '\0';
    if (root && was == 0)
        switch_write("1\n");
    struct report on[RUNS], off[RUNS];
    uint64_t before = 0;
    long sharing = -1;
    if (switch_read(SWITCH) == 1) {
        CHECK(collect(self, on, RUNS), "started %d times", RUNS);
        CHECK(DISTINCT(on, libc) == 1, "libc stays (%d)", DISTINCT(on, libc));
        CHECK(DISTINCT(on, loader) == 1, "the loader stays (%d)", DISTINCT(on, loader));
        if (moving) {
            CHECK(DISTINCT(on, stack) > 1, "the stack moves (%d)", DISTINCT(on, stack));
            CHECK(DISTINCT(on, map) > 1, "a mapping moves (%d)", DISTINCT(on, map));
            if (on[0].pie)
                CHECK(DISTINCT(on, main) > 1, "the program moves (%d)", DISTINCT(on, main));
        }
        if (on[0].pie) {
            CHECK(DISTINCT(on, file) == 1, "a library's file stays (%d)", DISTINCT(on, file));
            CHECK(DISTINCT(on, room) == 1, "room to align one stays (%d)", DISTINCT(on, room));
            CHECK(on[0].room == on[0].file, "and is the same place");
            CHECK(on[0].again != on[0].file && on[0].again + 4096 > 4096, "a second goes elsewhere");
        }
        before = on[0].libc;
        sharing = on[RUNS - 1].sharers;
    }
    // This program has libc where the ones it starts do only if it was started so itself.
    int shares = sharing >= 0 && was == 1;
    if (root) {
        // Set-id, and so secure; not where the file system says nosuid.
        char copy[600], cmd[1400];
        snprintf(copy, sizeof(copy), "%s.%d", self, (int) getpid());
        snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", self, copy);
        if (system(cmd) == 0 && chown(copy, 65534, 65534) == 0 && chmod(copy, 04755) == 0 &&
                collect(copy, off, RUNS) && off[0].secure) {
            if (moving)
                CHECK(DISTINCT(off, libc) > 1, "a set-id program's libc moves (%d)", DISTINCT(off, libc));
            CHECK(off[0].libc != before, "and is not where others have it");
        } else {
            printf("set-id: not asked\n");
        }
        unlink(copy);

        CHECK(switch_write("2\n") == -EINVAL && switch_write("yes\n") == -EINVAL, "1 and 0 are all it takes");
        CHECK(switch_write("0\n") == 0 && switch_read(SWITCH) == 0, "off");
        CHECK(collect(self, off, RUNS), "started %d times", RUNS);
        if (moving) {
            CHECK(DISTINCT(off, libc) > 1, "libc moves (%d)", DISTINCT(off, libc));
            CHECK(DISTINCT(off, loader) > 1, "the loader moves (%d)", DISTINCT(off, loader));
            // This one runs libc too, where the ones above had it.
            if (shares)
                CHECK(sharing > off[RUNS - 1].sharers, "fewer share its translation (%ld, and %ld with it on)",
                        off[RUNS - 1].sharers, sharing);
        }
        CHECK(switch_write("1\n") == 0 && switch_read(SWITCH) == 1, "on again");
        CHECK(collect(self, on, RUNS) && DISTINCT(on, libc) == 1, "libc stays");
        CHECK(on[0].libc != before, "at a new address");
        if (was == 0)
            switch_write("0\n");
    } else {
        printf("not root: the switch is not written\n");
    }
    printf("library_addresses: %s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
