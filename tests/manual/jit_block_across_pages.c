// A piece of code that starts in one page and ends in the next is run anew after a
// write to either, and after the second page is replaced.
//
// The translator remembers which pages its blocks are from, so that a write to one
// drops them, a write or the instruction that announces one. A block is listed under the page it starts in only, and a write to the
// next page has to look there too (jit_invalidate_page_locked). On x86 and riscv64 one
// instruction can lie across the two pages, with the number it loads in the second.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "test_common.h"

typedef uint32_t (*fn_t)(void);

// Code that returns answer(first, second): `first` is in what goes before the page's end,
// *split bytes, and `second` after it. Returns its length.
static size_t make(unsigned char *at, unsigned first, unsigned second, size_t *split) {
#if defined(__x86_64__) || defined(__i386__)
    // mov eax, first + (second << 8); ret
    unsigned char code[] = { 0xb8, (unsigned char) first, (unsigned char) second, 0, 0, 0xc3 };
    *split = 2;
#elif defined(__riscv)
    // addi a0, x0, first; addi a0, a0, second << 4; ret, and the pages meet in the middle
    // of the second, whose number is in its later half.
    uint32_t code[] = { 0x513 | first << 20, 0x50513 | (second << 4) << 20, 0x8067 };
    *split = 6;
#elif defined(__aarch64__)
    // mov w0, first; add w0, w0, second << 4; ret
    uint32_t code[] = { 0x52800000 | first << 5, 0x11000000 | (second << 4) << 10, 0xd65f03c0 };
    *split = 4;
#elif defined(__powerpc64__)
    // li r3, first; addi r3, r3, second << 4; blr
    uint32_t code[] = { 0x38600000 | first, 0x38630000 | second << 4, 0x4e800020 };
    *split = 4;
#else
    unsigned char code[1] = { 0 };
    *split = 0;
    (void) first; (void) second;
#endif
    if (*split != 0)
        memcpy(at, code, sizeof(code));
    return sizeof(code);
}

static void written(unsigned char *from, unsigned char *to) {
#if defined(__powerpc64__)
    // gcc's __builtin___clear_cache does nothing here.
    for (unsigned char *at = from; at < to; at += 4)
        __asm__ volatile ("dcbst 0,%0; sync; icbi 0,%0" :: "r" (at) : "memory");
    __asm__ volatile ("sync; isync" ::: "memory");
#else
    __builtin___clear_cache((char *) from, (char *) to);
#endif
}

static uint32_t answer(unsigned first, unsigned second) {
#if defined(__x86_64__) || defined(__i386__)
    return first + (second << 8);
#else
    return first + (second << 4);
#endif
}

#define PLACES 300
#define ROUNDS 6

int main(int argc, char **argv) {
    test_init(argc, argv);
    const size_t page = (size_t) sysconf(_SC_PAGESIZE);
    size_t split = 0;
    unsigned char scratch[32];
    size_t length = make(scratch, 1, 1, &split);
    if (split == 0) {
        printf("jit_block_across_pages: SKIP (no code for this architecture)\n");
        return 0;
    }
    unsigned char *map = mmap(NULL, (PLACES + 1) * 2 * page, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    test_check(map != MAP_FAILED, "mapping the code: %s", strerror(errno));
    if (map == MAP_FAILED)
        return finish_suite("jit_block_across_pages");
    fn_t fns[PLACES];
    unsigned wrong[4] = { 0, 0, 0, 0 };
    for (unsigned i = 0; i < PLACES; i++) {
        unsigned char *second = map + (2 * (size_t) i + 1) * page, *code = second - split;
        make(code, 1, 1, &split);
        void *at = code;
        memcpy(&fns[i], &at, sizeof(at));
    }
    written(map, map + (PLACES + 1) * 2 * page);
    for (unsigned i = 0; i < PLACES; i++)
        wrong[0] += fns[i]() != answer(1, 1) || fns[i]() != answer(1, 1);
    for (unsigned round = 2; round < 2 + ROUNDS; round++) {
        for (unsigned i = 0; i < PLACES; i++) {
            unsigned char *second = map + (2 * (size_t) i + 1) * page, *code = second - split;
            // Only what is in the second page, and then only what is in the first.
            make(scratch, round - 1, round, &split);
            memcpy(second, scratch + split, length - split);
            written(second, second + length - split);
            wrong[1] += fns[i]() != answer(round - 1, round);
            make(scratch, round, round, &split);
            memcpy(code, scratch, split);
            written(code, second);
            wrong[2] += fns[i]() != answer(round, round);
            if (i % 10 == 0) {
                void *fresh = mmap(second, page, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                make(scratch, round, 9, &split);
                if (fresh != MAP_FAILED)
                    memcpy(second, scratch + split, length - split);
                written(second, second + length - split);
                wrong[3] += fresh == MAP_FAILED || fns[i]() != answer(round, 9);
            }
        }
    }
    test_check(wrong[0] == 0, "%u of %d were wrong as they were written", wrong[0], PLACES);
    test_check(wrong[1] == 0, "%u were run as before after a write to the second page", wrong[1]);
    test_check(wrong[2] == 0, "%u were run as before after a write to the first page", wrong[2]);
    test_check(wrong[3] == 0, "%u were run as before after the second page was replaced", wrong[3]);
    return finish_suite("jit_block_across_pages");
}
