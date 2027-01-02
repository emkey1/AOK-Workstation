// Memory that only this process has is put away whatever it was once shared with.
//
// Some kinds stayed in memory for as long as the process lived. A fork marks every
// private page copy-on-write on both sides, and the parent's stay so until they are
// written, long after the child has gone. And a private file page that was written, a
// program's data above all, is this process's own copy and still says which file it is
// of. And a host page that is not all in use was left alone. Together that was 74 MB of
// a browser's 530.
//
//   forked   written, then a fork whose child ends at once
//   copied   a private mapping of a file, every page written
//   sparse   the same with every other page written: the copies share host pages with
//            places for the pages between them, which are empty until those are written
//   holed    anonymous memory with one page in four unmapped
//
// Each has to go out (VmSwap, this process's own) and come back as it was. While they
// are out, some of the sparse one's other pages are written, which puts them beside ones
// that are out (before any fork: that makes a neighbour's page nobody's to join); each is
// forked and written by the child, which the parent may not see; and each is written.
//
//     ISH_GUEST_SWAP_MB=256 ISH_GUEST_ZSWAP_MB=128 \
//         ./build/ish -f <root> /AOK/tests/swap_cow_pages
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define PAGE 4096
#define PAGES 2048      // 8 MB of each
#define OUT_KB (PAGES * 4 * 3 / 4)

enum kind { FORKED, COPIED, SPARSE, HOLED, KINDS };
static const char *const names[] = {"forked", "copied", "sparse", "holed"};

// What is in `page`, whose `version` says who wrote it last; 0 is the file.
static unsigned value_at(unsigned page, unsigned word, unsigned version) {
    return (page * 2654435761u) ^ (word / 16 * 40503u) ^ (version * 0x01010101u);
}
static void fill(unsigned *m, unsigned page, unsigned version) {
    for (unsigned w = 0; w < PAGE / 4; w++)
        m[w] = value_at(page, w, version);
}
static int is(const unsigned *m, unsigned page, unsigned version) {
    for (unsigned w = 0; w < PAGE / 4; w++)
        if (m[w] != value_at(page, w, version))
            return 0;
    return 1;
}

static int there(enum kind kind, unsigned page) {
    return kind != HOLED || page % 4 != 2;
}
static int joined;      // one in four of the sparse one's other pages is written too
static unsigned first_version(enum kind kind, unsigned page) {
    return kind == SPARSE && page % 2 == 1 && !(joined && page % 8 == 1) ? 0 : 1;
}

static long status_kb(const char *name) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long kb = -1;
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, name, strlen(name)) == 0)
            kb = atol(line + strlen(name));
    if (f != NULL)
        fclose(f);
    return kb;
}

// 0, or why it could not be asked.
static int put_away(void) {
    for (int sweep = 0; sweep < 4; sweep++) {   // it has to look unused for a few
        FILE *f = fopen("/proc/ish/swap_evict", "w");
        if (f == NULL)
            return errno;
        fprintf(f, "%d\n", (int) getpid());
        if (fclose(f) != 0)
            return errno;
    }
    return 0;
}

static char *make(enum kind kind) {
    size_t size = (size_t) PAGES * PAGE;
    char *m;
    if (kind == COPIED || kind == SPARSE) {
        char name[] = "/tmp/swap_cow_pages.XXXXXX";
        int fd = mkstemp(name);
        unlink(name);
        unsigned buf[PAGE / 4];
        for (unsigned p = 0; p < PAGES; p++) {
            fill(buf, p, 0);
            if (write(fd, buf, PAGE) != PAGE)
                return NULL;
        }
        m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        close(fd);
    } else {
        m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (m == MAP_FAILED)
        return NULL;
    for (unsigned p = 0; p < PAGES; p++)
        if (first_version(kind, p) != 0)
            fill((unsigned *) (m + p * PAGE), p, 1);
    if (kind == HOLED)
        for (unsigned p = 0; p < PAGES; p++)
            if (!there(kind, p))
                munmap(m + p * PAGE, PAGE);
    if (kind == FORKED) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        waitpid(pid, NULL, 0);
    }
    return m;
}

static unsigned wrong(const char *m, enum kind kind, unsigned every, unsigned version) {
    unsigned count = 0;
    for (unsigned p = 0; p < PAGES; p++)
        if (there(kind, p))
            count += !is((const unsigned *) (m + p * PAGE), p,
                         every != 0 && p % every == 0 ? version : first_version(kind, p));
    return count;
}

static void check_kind(enum kind kind, const char *what, long got, long want) {
    test_check(got == want, "%s: %s: %ld, wanted %ld", names[kind], what, got, want);
}

static void test(enum kind kind) {
    char *m = make(kind);
    if (!test_check(m != NULL, "%s: made", names[kind]))
        return;
    long before = status_kb("VmSwap:");
    put_away();
    long out = status_kb("VmSwap:") - before;
    long want = kind == FORKED || kind == COPIED ? OUT_KB : kind == SPARSE ? OUT_KB / 2 : OUT_KB * 3 / 4;
    test_check(out >= want, "%s: %ld KB went out of memory, wanted %ld", names[kind], out, want);
    if (kind == SPARSE) {
        joined = 1;
        for (unsigned p = 1; p < PAGES; p += 8)
            fill((unsigned *) (m + p * PAGE), p, 1);
        check_kind(kind, "pages wrong beside the new ones", wrong(m, kind, 0, 0), 0);
        put_away();
    }
    // A child's writes are its own, and it sees the rest as it was.
    pid_t pid = fork();
    if (pid == 0) {
        for (unsigned p = 0; p < PAGES; p += 3)
            if (there(kind, p))
                fill((unsigned *) (m + p * PAGE), p, 2);
        _exit(wrong(m, kind, 3, 2) != 0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    check_kind(kind, "the child's pages", status, 0);
    check_kind(kind, "pages that came back wrong", wrong(m, kind, 0, 0), 0);
    // Out again, the child gone; and written while they are.
    put_away();
    for (unsigned p = 0; p < PAGES; p += 5)
        if (there(kind, p))
            fill((unsigned *) (m + p * PAGE), p, 3);
    check_kind(kind, "pages wrong after writes", wrong(m, kind, 5, 3), 0);
    put_away();
    check_kind(kind, "pages wrong after a third time", wrong(m, kind, 5, 3), 0);
    for (unsigned p = 0; p < PAGES; p++)
        if (there(kind, p))
            munmap(m + p * PAGE, PAGE);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    FILE *f = fopen("/proc/ish/swap", "r");
    char line[128] = "";
    if (f == NULL || fgets(line, sizeof(line), f) == NULL || strstr(line, "yes") == NULL) {
        printf("swap_cow_pages: SKIP (swap is off: set ISH_GUEST_SWAP_MB or ISH_GUEST_ZSWAP_MB)\n");
        return 0;
    }
    fclose(f);
    int err = put_away();
    if (err != 0) {
        printf("swap_cow_pages: SKIP (/proc/ish/swap_evict: %s)\n", strerror(err));
        return 0;
    }
    for (int kind = 0; kind < KINDS; kind++)
        test(kind);
    return finish_suite("swap_cow_pages");
}
