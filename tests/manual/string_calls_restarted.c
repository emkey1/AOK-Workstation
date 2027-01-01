// libc's string calls that meet a page they cannot write yet, and go on after it.
//
// After a fork every page is shared with the child until it is written. AOK runs
// some libc functions itself (jit/hle.c), and after the fault on such a page it runs
// them again from the start. What was written before the fault is there by then: a
// strcat had put its first bytes over the end of the string, looked for the end
// again, found an older one behind it and appended there; and a memmove within one
// buffer read bytes it had already written. Until build 583. Here each is done over
// a page boundary after a fork, and compared with the same done byte by byte.
//
// Build: gcc -O1 -fno-builtin -o string_calls_restarted string_calls_restarted.c
// (without -fno-builtin gcc may do some of it in line, which tests less)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static long ps;
static size_t all;
static int bad, calls;
static char *want;

// Called by pointer, so that it is libc's function and not the compiler's.
static char *(*volatile cat)(char *, const char *) = strcat;
static char *(*volatile ncat)(char *, const char *, size_t) = strncat;
static char *(*volatile ncpy)(char *, const char *, size_t) = strncpy;
static void *(*volatile move)(void *, const void *, size_t) = memmove;
static void *(*volatile copy)(void *, const void *, size_t) = memcpy;
static void *(*volatile set)(void *, int, size_t) = memset;

static char *fresh(void) {
    char *m = mmap(0, all + 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // On a boundary of the host's pages, which may be four of these.
    m = (char *) (((unsigned long) m + 4 * ps - 1) & -(4 * (unsigned long) ps));
    for (size_t i = 0; i < all; i++)
        m[i] = (char) (i * 7 + i / 251) | 1;
    m[all - 1] = 0;
    return m;
}

static void shared_by_fork(void) {
    pid_t child = fork();
    if (child == 0)
        _exit(0);
    waitpid(child, NULL, 0);
}

static void check(const char *what, const char *got) {
    calls++;
    if (memcmp(got, want, all) == 0)
        return;
    size_t i = 0;
    while (got[i] == want[i])
        i++;
    if (bad++ < 20)
        printf("  FAIL: %s: byte %zu is %#x, not %#x\n", what, i, (unsigned char) got[i], (unsigned char) want[i]);
}

static void strings(int fn, int before) {
    static const char text[] = "abcdefghijklmnopqrst";
    char *m = fresh(), *d = m + 4 * ps - before - 5;    // "start" ends `before` ahead of the boundary
    char what[100];
    shared_by_fork();
    memcpy(d, "start", 6);          // so this page is its own again, and the next is not
    for (size_t i = 0; i < all; i++)
        want[i] = m[i];
    char *w = want + (d + 5 - m);
    int n = fn == 0 ? 20 : 16;
    for (int i = 0; i < n; i++)
        w[i] = text[i];
    if (fn < 2)
        w[n] = 0;
    if (fn == 0)
        cat(d, text);
    else if (fn == 1)
        ncat(d, text, 16);
    else if (fn == 2)
        ncpy(d + 5, text, 16);
    snprintf(what, sizeof(what), "%s, %d before the boundary", fn == 0 ? "strcat" : fn == 1 ? "strncat" : "strncpy", before);
    check(what, m);
}

static void moves(long by, size_t len, int first_is_own) {
    char *m = fresh(), what[100];
    long s = 2 * ps + 77, d = s + by;
    for (size_t i = 0; i < all; i++)
        want[i] = m[i];
    for (size_t i = 0; i < len; i++)
        want[d + i] = m[s + i];
    shared_by_fork();
    // The page it writes first: the last one when it goes up.
    size_t own = by > 0 ? d + len - 1 : d;
    if (first_is_own)
        ((volatile char *) m)[own] = m[own];
    move(m + d, m + s, len);
    snprintf(what, sizeof(what), "memmove of %zu bytes by %ld%s", len, by, first_is_own ? "" : ", all shared");
    check(what, m);
}

static void plain(void) {
    char *m = fresh(), *from = fresh();
    for (size_t i = 0; i < all; i++)
        want[i] = i >= 1000 && i < 1000 + 9 * (size_t) ps ? from[i + 5] : m[i];
    shared_by_fork();
    copy(m + 1000, from + 1005, 9 * ps);
    check("memcpy", m);
    for (size_t i = 300; i < 300 + 9 * (size_t) ps; i++)
        want[i] = 'x';
    shared_by_fork();
    set(m + 300, 'x', 9 * ps);
    check("memset", m);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(60);
    ps = sysconf(_SC_PAGESIZE);
    all = 16 * ps;
    want = malloc(all);
    for (int fn = 0; fn < 3; fn++)
        for (int before = 1; before < 16; before++)
            strings(fn, before);
    static const long by[] = {1, 8, 100, 1000, 4096, 5000, -1, -8, -100, -1000, -4096, -5000};
    for (size_t i = 0; i < sizeof(by) / sizeof(by[0]); i++)
        for (int pages = 1; pages < 10; pages += 2)
            for (int own = 0; own < 2; own++)
                moves(by[i], pages * ps - 200, own);
    plain();
    printf("string_calls_restarted: %s (%d calls, %d wrong)\n", bad ? "FAIL" : "PASS", calls, bad);
    return bad != 0;
}
