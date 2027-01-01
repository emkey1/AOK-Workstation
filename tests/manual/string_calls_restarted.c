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
// Each of those faults also began a long copy again, one for every 16 KB of it: 64 MB
// after a fork took three seconds, where it takes ten milliseconds. Since then such a
// call goes on from where it was, and that has its own ways to be wrong: a signal's
// handler that runs in between may call the same function, or change what was copied
// already and jump away, after which the same call is a new one.
//
// Build: gcc -O1 -fno-builtin -o string_calls_restarted string_calls_restarted.c
// (without -fno-builtin gcc may do some of it in line, which tests less)
#define _GNU_SOURCE
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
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
    size_t own = by > 0 ? d + len - 1 : (size_t) d;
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

// ---- long ones, which meet many such pages

#define LONG (2u << 20)

static char *(*volatile cpy)(char *, const char *) = strcpy;
static char *(*volatile pcpy)(char *, const char *) = stpcpy;
static size_t (*volatile len)(const char *) = strlen;
static size_t (*volatile nlen)(const char *, size_t) = strnlen;
static int (*volatile cmp)(const void *, const void *, size_t) = memcmp;
static int (*volatile scmp)(const char *, const char *) = strcmp;
static int (*volatile sncmp)(const char *, const char *, size_t) = strncmp;
static void *(*volatile find)(const void *, int, size_t) = memchr;
static void *(*volatile rfind)(const void *, int, size_t) = memrchr;
static char *(*volatile sfind)(const char *, int) = strchr;
static char *(*volatile srfind)(const char *, int) = strrchr;
static size_t (*volatile span)(const char *, const char *) = strspn;
static size_t (*volatile cspan)(const char *, const char *) = strcspn;

static char *map(size_t n) {
    return mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static void is(const char *what, long got, long right) {
    calls++;
    if (got != right && bad++ < 20)
        printf("  FAIL: %s: %ld, not %ld\n", what, got, right);
}

static void same(const char *what, const char *got, const char *right, size_t n) {
    size_t i = 0;
    while (i < n && got[i] == right[i])
        i++;
    is(what, (long) i, (long) n);
}

static void text(char *m, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++)
        m[i] = (char) ('a' + (i * 7 + i / 251 + seed) % 20);
}

static void long_writes(void) {
    char *from = map(LONG + 65536), *to = map(LONG + 65536), *right = map(LONG + 65536);
    text(from, LONG + 65536, 1);
    for (int fn = 0; fn < 10; fn++) {
        static const char *const names[] = {"long memcpy", "long memset", "long memmove up", "long memmove down",
            "long memmove up by pages", "long strcpy", "long stpcpy", "long strncpy", "long strcat", "long strncat"};
        text(to, LONG + 65536, 9);
        text(right, LONG + 65536, 9);
        from[LONG - 100] = fn >= 5 ? 0 : 'x';
        if (fn >= 8)
            to[30000] = right[30000] = 0;
        size_t shift = fn == 4 ? 20480 : 300;
        for (size_t i = 0; i < LONG; i++) {
            if (fn == 0) right[i + 77] = from[i + 5];
            if (fn == 1) right[i + 77] = 'S';
            if (fn == 2 || fn == 4) right[i + shift] = to[i];
            if (fn == 3) right[i] = to[i + shift];
            if (fn == 5 || fn == 6) { if (i < LONG - 99) right[i + 77] = from[i]; }
            if (fn == 7) right[i + 77] = i < LONG - 100 ? from[i] : 0;
            if (fn == 8) { if (i < LONG - 99) right[i + 30000] = from[i]; }
            if (fn == 9 && i <= LONG - 9000) right[i + 30000] = i < LONG - 9000 ? from[i] : 0;
        }
        shared_by_fork();
        char *got = to;
        if (fn == 0) got = copy(to + 77, from + 5, LONG);
        if (fn == 1) got = set(to + 77, 'S', LONG);
        if (fn == 2 || fn == 4) got = move(to + shift, to, LONG);
        if (fn == 3) got = move(to, to + shift, LONG);
        if (fn == 5) got = cpy(to + 77, from);
        if (fn == 6) got = pcpy(to + 77, from);
        if (fn == 7) got = ncpy(to + 77, from, LONG);
        if (fn == 8) got = cat(to, from);
        if (fn == 9) got = ncat(to, from, LONG - 9000);
        static const long off[] = {77, 77, 300, 0, 20480, 77, 77 + LONG - 100, 77, 0, 0};
        is(names[fn], got - to, off[fn]);
        same(names[fn], to, right, LONG + 65536);
    }
    // A strncpy with much to fill.
    from[5000] = 0;
    text(to, LONG, 9);
    shared_by_fork();
    ncpy(to, from, LONG);
    same("strncpy, its text", to, from, 5001);
    size_t i = 5000;
    while (i < LONG && to[i] == 0)
        i++;
    is("strncpy, its fill", (long) i, LONG);
    munmap(from, LONG + 65536); munmap(to, LONG + 65536); munmap(right, LONG + 65536);
}

// Out to the swap file or compressed, where there is such a thing: then reading faults too.
static void put_away(void) {
    int fd = open("/proc/ish/swap_evict", O_WRONLY);
    char pid[20];
    int n = snprintf(pid, sizeof(pid), "%d", getpid());
    for (int i = 0; fd >= 0 && i < 3; i++)
        (void) !write(fd, pid, n);
    if (fd >= 0)
        close(fd);
}

static void long_reads(void) {
    char *m = map(LONG), *o = map(LONG);
    text(m, LONG, 3);
    m[200] = 'Q';           // the only one, and near the start
    m[LONG - 50] = 'Z';
    m[LONG - 9] = 0;
    for (size_t i = 0; i < LONG; i++)
        o[i] = m[i];
    const long z = LONG - 50, end = LONG - 9;
#define AWAY(what, call, right) (put_away(), is(what, (long) (call), right))
    AWAY("long strlen", len(m), end);
    AWAY("long strnlen", nlen(m, LONG), end);
    AWAY("long strnlen, its limit", nlen(m, LONG - 5000), LONG - 5000);
    AWAY("long memcmp", cmp(m, o, LONG), 0);
    AWAY("long strcmp", scmp(m, o), 0);
    AWAY("long strncmp", sncmp(m, o, LONG), 0);
    AWAY("long memchr", (char *) find(m, 'Z', LONG) - m, z);
    AWAY("long strchr", sfind(m, 'Z') - m, z);
    AWAY("long memrchr", (char *) rfind(m, 'Q', LONG) - m, 200);
    AWAY("long strrchr", srfind(m, 'Q') - m, 200);
    AWAY("long strspn", span(m, "abcdefghijklmnopqrstQ"), z);
    AWAY("long strcspn", cspan(m, "XYZ"), z);
    o[LONG - 60] = 'B';
    AWAY("long memcmp, a difference", cmp(m, o, LONG) > 0, 1);
    AWAY("long strcmp, a difference", scmp(m, o) > 0, 1);
    munmap(m, LONG); munmap(o, LONG);
}

// ---- and a handler in between

static jmp_buf back;
static char *volatile shut, *volatile source;
static volatile int how;

static void on_fault(int sig) {
    (void) sig;
    if (shut == NULL)
        _exit(3);
    mprotect(shut, 4 * ps, PROT_READ | PROT_WRITE);
    shut = NULL;
    if (how == 1)
        longjmp(back, 1);   // (no system call: nothing but the way here tells)
}

#define PAGES 64
static void handler(int away) {
    char *from = map(PAGES * ps), *to = map(PAGES * ps);
    char what[80];
    for (volatile int fn = 0; fn < 9; fn++) {
        if (fn == 7 && away)
            continue;   // (half done, its string may have no end)
        static const char *const names[] = {"memcpy", "memset", "strcpy", "strlen", "memchr", "strrchr", "memcmp", "strcat", "memmove"};
        text(from, PAGES * ps, 4);
        text(to, PAGES * ps, fn == 6 ? 4 : 9);
        from[PAGES * ps - 1] = 0;
        if (fn == 7)
            to[10] = from[(PAGES - 1) * ps] = 0;
        shared_by_fork();
        const int reads = fn >= 3 && fn <= 6;
        how = away;
        shut = (reads ? from : to) + 40 * ps;
        mprotect(shut, 4 * ps, PROT_NONE);
        volatile long got = 0;
        for (volatile int turn = 0; turn < 2; turn++) {
            if (setjmp(back) == 0) {
                // The same call from the same place, both times.
                switch (fn) {
                    case 0: copy(to, from, PAGES * ps); break;
                    case 1: set(to, 'M', PAGES * ps); break;
                    case 2: cpy(to, from); break;
                    case 3: got = (long) len(from); break;
                    case 4: got = (char *) find(from, 'W', PAGES * ps) - from; break;
                    case 5: got = srfind(from, 'V') - from; break;
                    case 6: got = cmp(from, to, PAGES * ps) != 0; break;
                    case 7: cat(to, from); break;
                    case 8: move(to, from, PAGES * ps); break;
                }
                if (!away)
                    break;
            } else {
                // What it had been through already is another now.
                from[100] = fn == 4 ? 'W' : fn == 5 ? 'V' : '!';
                from[9 * ps] = '?';
                if (fn == 3)
                    from[200] = 0;
                if (fn == 1)
                    to[100] = '!';
            }
        }
        snprintf(what, sizeof(what), "%s, after a handler that %s", names[fn], away ? "jumped away" : "came back");
        if (fn == 0 || fn == 2 || fn == 8)
            same(what, to, from, PAGES * ps);
        else if (fn == 1)
            for (long i = 0; i < PAGES * ps; i++) {
                if (to[i] != 'M' || i == PAGES * ps - 1) {
                    is(what, i, PAGES * ps - 1);
                    break;
                }
            }
        else if (fn == 7)
            same(what, to + 10, from, (PAGES - 1) * ps);
        else if (away)
            is(what, got, fn == 3 ? 200 : fn == 6 ? 1 : 100);
        else if (fn == 3 || fn == 6)
            is(what, got, fn == 3 ? PAGES * ps - 1 : 1);
    }
    munmap(from, PAGES * ps); munmap(to, PAGES * ps);
}

static char *volatile m_to, *volatile m_from;
static char own_from[9000], own_to[9000];
static volatile long rings;
static void on_alarm(int sig) {
    (void) sig;
    rings++;
    copy(own_to, own_from, sizeof(own_to));
    copy(m_to, m_from, 20000);
}

// Clocks that ring all the while.
static void rung(void) {
    char *from = map(LONG), *to = map(LONG);
    text(from, LONG, 5);
    m_to = to, m_from = from;
    signal(SIGALRM, on_alarm);
    struct itimerval often = {{0, 200}, {0, 200}}, never = {{0, 0}, {0, 0}};
    for (int i = 0; i < 12; i++) {
        text(to, LONG, 9);
        shared_by_fork();
        setitimer(ITIMER_REAL, &often, NULL);
        copy(to, from, LONG);
        move(to + 3000, to, LONG - 3000);
        setitimer(ITIMER_REAL, &never, NULL);
        same("memcpy and memmove under signals", to + 23000, from + 20000, LONG - 23000);
    }
    signal(SIGALRM, SIG_DFL);
    alarm(60);
    munmap(from, LONG); munmap(to, LONG);
}

// ---- what it costs

static double copied_in(size_t n) {
    char *from = map(n), *to = map(n);
    double best = 1e9;
    for (int i = 0; i < 3; i++) {
        struct timespec a, b;
        for (size_t at = 0; at < n; at += ps)
            from[at] = to[at] = 1;
        pid_t child = fork();
        if (child == 0) {
            pause();
            _exit(0);
        }
        clock_gettime(CLOCK_MONOTONIC, &a);
        copy(to, from, n);
        clock_gettime(CLOCK_MONOTONIC, &b);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        double ms = (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6;
        if (ms < best)
            best = ms;
    }
    munmap(from, n); munmap(to, n);
    return best;
}

static void cost(void) {
    double small = copied_in(2 << 20), big = copied_in(32 << 20);
    printf("after a fork: 2 MB in %.2f ms, 32 MB in %.2f ms\n", small, big);
    // 16 times as much. It took 250 times as long.
    is("a copy's time goes by its size", big < small * 80, 1);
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
    long_writes();
    long_reads();
    struct sigaction sa = {.sa_handler = on_fault, .sa_flags = SA_NODEFER};
    sigaction(SIGSEGV, &sa, NULL);
    handler(0);
    handler(1);
    rung();
    cost();
    printf("string_calls_restarted: %s (%d calls, %d wrong)\n", bad ? "FAIL" : "PASS", calls, bad);
    return bad != 0;
}
