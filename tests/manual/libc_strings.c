// libc_strings.c -- memcpy, strlen and the rest of libc's string functions give
// what they should, at every alignment, up to the last byte of a page and
// across two.
//
// On the arm64, riscv64 and ppc64 guests AOK does not run libc's code for
// these: jit/hle.c recognises the function and does its work itself. So each
// is held against a plain loop here, called through a pointer, so that the
// compiler puts nothing of its own in its place. And where one runs into a
// page that is not there, the fault has an address in that page.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include "test_common.h"

static void *(*volatile p_memcpy)(void *, const void *, size_t) = memcpy;
static void *(*volatile p_memmove)(void *, const void *, size_t) = memmove;
static void *(*volatile p_memset)(void *, int, size_t) = memset;
static size_t (*volatile p_strlen)(const char *) = strlen;
static int (*volatile p_memcmp)(const void *, const void *, size_t) = memcmp;
static int (*volatile p_strcmp)(const char *, const char *) = strcmp;
static int (*volatile p_strncmp)(const char *, const char *, size_t) = strncmp;
static void *(*volatile p_memchr)(const void *, int, size_t) = (void *(*)(const void *, int, size_t)) memchr;
static char *(*volatile p_strchr)(const char *, int) = (char *(*)(const char *, int)) strchr;
static char *(*volatile p_strcpy)(char *, const char *) = strcpy;
static char *(*volatile p_stpcpy)(char *, const char *) = stpcpy;
static char *(*volatile p_strncpy)(char *, const char *, size_t) = strncpy;
static char *(*volatile p_strcat)(char *, const char *) = strcat;
static char *(*volatile p_strrchr)(const char *, int) = (char *(*)(const char *, int)) strrchr;
static size_t (*volatile p_strnlen)(const char *, size_t) = strnlen;
static void *(*volatile p_memrchr)(const void *, int, size_t) = (void *(*)(const void *, int, size_t)) memrchr;
static char *(*volatile p_strncat)(char *, const char *, size_t) = strncat;
static char *(*volatile p_stpncpy)(char *, const char *, size_t) = stpncpy;
static size_t (*volatile p_strspn)(const char *, const char *) = strspn;
static size_t (*volatile p_strcspn)(const char *, const char *) = strcspn;
static char *(*volatile p_strpbrk)(const char *, const char *) = (char *(*)(const char *, const char *)) strpbrk;

static size_t page;
static unsigned char *src, *dst;    // two pages each, then one that is not there
static unsigned char want[3 * 65536];

static int sign(long v) {
    return (v > 0) - (v < 0);
}

static void fill(unsigned char *p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++)
        p[i] = (unsigned char) (1 + (i * 31 + seed * 7 + i / 251) % 250);
}

// What is in dst against `want`, from 16 before `at` to 16 after `at + n`, or
// to the end of what is mapped.
static int same(size_t at, size_t n) {
    size_t from = at >= 16 ? at - 16 : 0, to = at + n + 16;
    if (to > 2 * page)
        to = 2 * page;
    for (size_t i = from; i < to; i++)
        if (dst[i] != want[i])
            return 0;
    return 1;
}
static void reset(void) {
    for (size_t i = 0; i < 2 * page; i++)
        dst[i] = want[i] = 0xee;
}

static void one(size_t s, size_t d, size_t n) {
    unsigned char *from = src + s, *to = dst + d;
#define AT "at %zu from %zu to %zu", n, s, d
#define SAY(name, ok) test_check(ok, name ": wrong " AT)
    // The bytes.
    fill(from, n, (unsigned) n);
    reset();
    for (size_t i = 0; i < n; i++)
        want[d + i] = from[i];
    SAY("memcpy", p_memcpy(to, from, n) == to && same(d, n));
    SAY("memcmp, the same", p_memcmp(from, to, n) == 0);
    if (n != 0) {
        to[n - 1] ^= 0x80;
        SAY("memcmp, the last", sign(p_memcmp(from, to, n)) == sign((int) from[n - 1] - to[n - 1]));
        to[n - 1] ^= 0x80;
        SAY("memchr", p_memchr(from, from[n - 1], n) != NULL &&
            *(unsigned char *) p_memchr(from, from[n - 1], n) == from[n - 1]);
        unsigned char *first = from + n - 1;
        for (size_t i = n; i-- > 0;)
            if (from[i] == from[n / 2])
                first = from + i;
        SAY("memchr, the first", p_memchr(from, from[n / 2], n) == first);
        unsigned char *last = from;
        for (size_t i = 0; i < n; i++)
            if (from[i] == from[n / 2])
                last = from + i;
        SAY("memrchr", p_memrchr(from, from[n / 2], n) == last);
    }
    SAY("memchr, none", p_memchr(from, 0xff, n) == NULL);
    SAY("memrchr, none", p_memrchr(from, 0xff, n) == NULL);
    // memmove, over itself both ways
    if (n >= 8) {
        for (int up = 0; up < 2; up++) {
            size_t a = d + (up ? 0 : 5), b = d + (up ? 5 : 0), len = n - 5;
            reset();
            fill(dst + d, n, 3);
            fill(want + d, n, 3);
            unsigned char keep[2048];
            if (len > sizeof(keep))
                break;
            for (size_t i = 0; i < len; i++)
                keep[i] = want[a + i];
            for (size_t i = 0; i < len; i++)
                want[b + i] = keep[i];
            SAY("memmove", p_memmove(dst + b, dst + a, len) == dst + b && same(d, n));
        }
    }
    reset();
    for (size_t i = 0; i < n; i++)
        want[d + i] = 0x5a;
    SAY("memset", p_memset(to, 0x15a, n) == to && same(d, n));

    // The strings: n - 1 characters and the 0.
    if (n == 0)
        return;
    size_t len = n - 1;
    from[len] = 0;
    const char *str = (const char *) from;
    SAY("strlen", p_strlen(str) == len);
    SAY("strnlen", p_strnlen(str, n) == len && p_strnlen(str, len) == len && p_strnlen(str, len / 2) == len / 2);
    reset();
    for (size_t i = 0; i < n; i++)
        want[d + i] = from[i];
    SAY("strcpy", p_strcpy((char *) to, str) == (char *) to && same(d, n));
    reset();
    for (size_t i = 0; i < n; i++)
        want[d + i] = from[i];
    SAY("stpcpy", p_stpcpy((char *) to, str) == (char *) to + len && same(d, n));
    SAY("strcmp, the same", p_strcmp(str, (char *) to) == 0);
    SAY("strncmp, the same", p_strncmp(str, (char *) to, n + 9) == 0);
    if (len != 0) {
        to[len - 1] ^= 0x80;
        int s1 = sign((int) from[len - 1] - to[len - 1]);
        SAY("strcmp, the last", sign(p_strcmp(str, (char *) to)) == s1);
        SAY("strncmp, the last", sign(p_strncmp(str, (char *) to, len)) == s1);
        SAY("strncmp, short of it", p_strncmp(str, (char *) to, len - 1) == 0);
        SAY("strchr", *p_strchr(str, from[len - 1]) == (char) from[len - 1]);
        char accept[2] = { (char) from[len - 1], 0 };
        size_t to_it = 0;
        while (from[to_it] != from[len - 1])
            to_it++;
        SAY("strcspn", p_strcspn(str, accept) == to_it);
        SAY("strpbrk", p_strpbrk(str, accept) == str + to_it);
        size_t last = len - 1;
        SAY("strrchr", p_strrchr(str, from[len - 1]) == str + last);
    }
    SAY("strchr, the 0", p_strchr(str, 0) == str + len);
    SAY("strchr, none", p_strchr(str, 0xff) == NULL);
    SAY("strrchr, the 0", p_strrchr(str, 0) == str + len);
    SAY("strrchr, none", p_strrchr(str, 0xff) == NULL);
    SAY("strpbrk, none", p_strpbrk(str, "\xff\xfe") == NULL);
    SAY("strcspn, none", p_strcspn(str, "\xff\xfe") == len);
    char all[256];
    for (int i = 0; i < 255; i++)
        all[i] = (char) (i + 1);
    all[255] = 0;
    SAY("strspn", p_strspn(str, all) == len);
    // With a count: cut short, and filled up with zeros.
    for (int more = 0; more < 2; more++) {
        size_t count = more ? n : len;
        reset();
        for (size_t i = 0; i < count; i++)
            want[d + i] = i < len ? from[i] : 0;
        SAY("strncpy", p_strncpy((char *) to, str, count) == (char *) to && same(d, n));
        reset();
        for (size_t i = 0; i < count; i++)
            want[d + i] = i < len ? from[i] : 0;
        SAY("stpncpy", p_stpncpy((char *) to, str, count) == (char *) to + len && same(d, n));
    }
    if (len >= 4) {
        for (int counted = 0; counted < 2; counted++) {
            reset();
            to[0] = want[d] = 'a';
            to[1] = want[d + 1] = 'b';
            to[2] = 0;
            size_t add = counted ? len - 3 : len - 2;
            // The tail of the string is one of just that length.
            const char *tail = str + (len - (len - 2));
            for (size_t i = 0; i < add; i++)
                want[d + 2 + i] = (unsigned char) tail[i];
            want[d + 2 + add] = 0;
            char *r = counted ? p_strncat((char *) to, tail, add) : p_strcat((char *) to, tail);
            SAY("strcat", r == (char *) to && same(d, n));
        }
    }
}

static sigjmp_buf back;
static void *volatile fault_at;
static void on_fault(int sig, siginfo_t *info, void *context) {
    (void) sig;
    (void) context;
    fault_at = info->si_addr;
    siglongjmp(back, 1);
}
// In the 40 bytes of a missing page that were asked for: libc may do the far
// end of a block first.
static int missing(void *at) {
    unsigned char *p = at;
    return (p >= src + 2 * page && p < src + 2 * page + 40) ||
        (p >= dst + 2 * page && p < dst + 2 * page + 40);
}
#define FAULTS(name, call) do { \
    fault_at = NULL; \
    if (sigsetjmp(back, 1) == 0) { (void) (call); test_check(0, name " read past the end"); } \
    else test_check(missing(fault_at), name " faulted at %p", fault_at); \
} while (0)

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    page = (size_t) sysconf(_SC_PAGESIZE);
    unsigned char *all = mmap(NULL, 6 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!test_check(all != MAP_FAILED, "six pages"))
        return finish_suite("libc_strings");
    src = all;
    dst = all + 3 * page;
    mprotect(src + 2 * page, page, PROT_NONE);
    mprotect(dst + 2 * page, page, PROT_NONE);

    static const size_t sizes[] = { 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 63, 64, 65, 100, 129, 300, 1000 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes) && failures_total == 0; i++) {
        size_t n = sizes[i];
        for (size_t a = 0; a < 8; a++) {
            one(32 + a, 32 + (a * 3) % 8, n);
            one(page - n / 2 - a, page - n / 3 - (a * 5) % 8, n);       // across two pages
            one(2 * page - n, 2 * page - n - a * 8, n);                 // to the last byte
        }
    }

    struct sigaction sa = { .sa_sigaction = on_fault, .sa_flags = SA_SIGINFO };
    sigaction(SIGSEGV, &sa, NULL);
    unsigned char *s = src + 2 * page - 40, *d = dst + 2 * page - 40;
    fill(s, 40, 1);
    fill(d, 40, 1);
    FAULTS("memcpy, from", p_memcpy(dst, s, 80));
    FAULTS("memcpy, to", p_memcpy(d, src, 80));
    FAULTS("memset", p_memset(d, 1, 80));
    fill(d, 40, 1);
    FAULTS("strlen", p_strlen((char *) s));
    FAULTS("memcmp", p_memcmp(s, d, 80));
    FAULTS("strcmp", p_strcmp((char *) s, (char *) d));
    FAULTS("strcpy", p_strcpy((char *) dst, (char *) s));
    FAULTS("memchr", p_memchr(s, 0xff, 80));
    FAULTS("strchr", p_strchr((char *) s, 0xff));
    return finish_suite("libc_strings");
}
