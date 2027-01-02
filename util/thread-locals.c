// A thread's own __thread variables, a page at a time (Darwin, arm64).
//
// Darwin gives a thread all of an image's __thread variables the first time it touches
// one of them: dyld takes the whole block from malloc, copies the initial values and
// zeroes the rest. The native programs are in this image (zsh, dash, vi, SmallCLUE),
// with every global they have made __thread, so the block is 178 KB in 1,954
// variables, and every guest thread had one for the sake of `current` and a few
// more: 43 MB for the 250 threads of a browser. An ELF system does not have this, its
// block being mapped and zero until touched.
//
// So the initial block is made once, and a thread's is a copy-on-write mapping of it.
// Reading costs nothing, and a page is the thread's own when the thread writes to it.
//
// How a variable is found is between the compiler and the linker, not dyld's secret:
// each has a descriptor of three words in __DATA,__thread_vars, and the code calls the
// first with the descriptor's address in x0, for the variable's in x0, every other
// register kept. The other two words are for whoever provides the function. dyld
// writes its own function there as it loads the image; this writes another over it
// before there is a second thread. What dyld keeps in those two words has changed over
// the years, so it is not read: the variables' places are what dyld's function answers.
//
// It also takes the heap out of it. The first touch used to be a malloc, which a signal
// handler that interrupted one could not do (util/sync.c).
#include "util/thread-locals.h"

#if defined(__APPLE__) && defined(__aarch64__) && !defined(__arm64e__)
// The sanitizers look for a thread's variables where dyld puts them.
#if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#define BY_PAGE 1
#endif
#endif

#if BY_PAGE
#include <mach/mach.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct descriptor {
    void *(*find)(struct descriptor *);
    uint32_t slot;          // of thread_locals_key, in bytes from the thread's base
    uint32_t unused;
    uint64_t offset;
};

extern const struct mach_header_64 __dso_handle;
extern void *thread_locals_find(struct descriptor *);

static pthread_key_t thread_locals_key;
static vm_address_t initial;            // the block every thread's is a copy of
static vm_size_t initial_size;
static void *first_block;               // dyld's, which the first thread keeps

// Known, and never written: it shows that the variables are where they are thought.
#define MARK 0x5ca1ab1e0ddba11ull
static __thread uint64_t mark = MARK;

static void thread_locals_free(void *block) {
    if (block != first_block)
        vm_deallocate(mach_task_self(), (vm_address_t) block, initial_size);
}

// A thread's first touch. Called with every register saved; no heap, no locks.
__attribute__((used)) void *thread_locals_make(void) {
    vm_address_t block = 0;
    vm_prot_t now, most;
    if (vm_remap(mach_task_self(), &block, initial_size, 0, VM_FLAGS_ANYWHERE,
                mach_task_self(), initial, TRUE, &now, &most, VM_INHERIT_COPY) != KERN_SUCCESS ||
            pthread_setspecific(thread_locals_key, (void *) block) != 0)
        abort();    // as dyld does
    return (void *) block;
}

// x16 and x17 belong to nobody across a call; everything else is kept.
__asm__(
"    .text\n"
"    .p2align 4\n"
"    .globl _thread_locals_find\n"
"_thread_locals_find:\n"
"    mrs x16, TPIDRRO_EL0\n"
"    and x16, x16, #0xfffffffffffffff8\n"
"    ldr w17, [x0, #8]\n"
"    ldr x16, [x16, x17]\n"
"    cbz x16, 1f\n"
"    ldr x17, [x0, #16]\n"
"    add x0, x16, x17\n"
"    ret\n"
"1:  stp x29, x30, [sp, #-16]!\n"
"    mov x29, sp\n"
"    sub sp, sp, #656\n"
"    stp x0, x1, [sp]\n"
"    stp x2, x3, [sp, #16]\n"
"    stp x4, x5, [sp, #32]\n"
"    stp x6, x7, [sp, #48]\n"
"    stp x8, x9, [sp, #64]\n"
"    stp x10, x11, [sp, #80]\n"
"    stp x12, x13, [sp, #96]\n"
"    stp x14, x15, [sp, #112]\n"
"    stp q0, q1, [sp, #128]\n"
"    stp q2, q3, [sp, #160]\n"
"    stp q4, q5, [sp, #192]\n"
"    stp q6, q7, [sp, #224]\n"
"    stp q8, q9, [sp, #256]\n"
"    stp q10, q11, [sp, #288]\n"
"    stp q12, q13, [sp, #320]\n"
"    stp q14, q15, [sp, #352]\n"
"    stp q16, q17, [sp, #384]\n"
"    stp q18, q19, [sp, #416]\n"
"    stp q20, q21, [sp, #448]\n"
"    stp q22, q23, [sp, #480]\n"
"    stp q24, q25, [sp, #512]\n"
"    stp q26, q27, [sp, #544]\n"
"    stp q28, q29, [sp, #576]\n"
"    stp q30, q31, [sp, #608]\n"
"    bl _thread_locals_make\n"
"    mov x16, x0\n"
"    ldp q30, q31, [sp, #608]\n"
"    ldp q28, q29, [sp, #576]\n"
"    ldp q26, q27, [sp, #544]\n"
"    ldp q24, q25, [sp, #512]\n"
"    ldp q22, q23, [sp, #480]\n"
"    ldp q20, q21, [sp, #448]\n"
"    ldp q18, q19, [sp, #416]\n"
"    ldp q16, q17, [sp, #384]\n"
"    ldp q14, q15, [sp, #352]\n"
"    ldp q12, q13, [sp, #320]\n"
"    ldp q10, q11, [sp, #288]\n"
"    ldp q8, q9, [sp, #256]\n"
"    ldp q6, q7, [sp, #224]\n"
"    ldp q4, q5, [sp, #192]\n"
"    ldp q2, q3, [sp, #160]\n"
"    ldp q0, q1, [sp, #128]\n"
"    ldp x14, x15, [sp, #112]\n"
"    ldp x12, x13, [sp, #96]\n"
"    ldp x10, x11, [sp, #80]\n"
"    ldp x8, x9, [sp, #64]\n"
"    ldp x6, x7, [sp, #48]\n"
"    ldp x4, x5, [sp, #32]\n"
"    ldp x2, x3, [sp, #16]\n"
"    ldp x0, x1, [sp]\n"
"    ldr x17, [x0, #16]\n"
"    add x0, x16, x17\n"
"    mov sp, x29\n"
"    ldp x29, x30, [sp], #16\n"
"    ret\n"
);

static bool writable(const void *at, size_t size) {
    vm_address_t start = (vm_address_t) at;
    vm_size_t length;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object;
    return vm_region_64(mach_task_self(), &start, &length, VM_REGION_BASIC_INFO_64,
                (vm_region_info_t) &info, &count, &object) == KERN_SUCCESS &&
        start <= (vm_address_t) at && start + length >= (vm_address_t) at + size &&
        (info.protection & VM_PROT_WRITE);
}

// Where the key's value is kept, in bytes from the thread's base: looked for, since
// only its being at a fixed place is certain. 0 if it is not found.
static uint32_t key_slot(void) {
    uintptr_t base;
    __asm__("mrs %0, TPIDRRO_EL0" : "=r" (base));
    const uintptr_t *slots = (const uintptr_t *) (base & ~(uintptr_t) 7);
    for (int round = 0; round < 2; round++) {
        uintptr_t value = MARK + (uintptr_t) round * 16;
        if (pthread_setspecific(thread_locals_key, (void *) value) != 0 ||
                ((volatile const uintptr_t *) slots)[thread_locals_key] != value)
            return 0;
    }
    return (uint32_t) (thread_locals_key * sizeof(uintptr_t));
}

void thread_locals_by_page(void) {
    unsigned long vars_size = 0, data_size = 0, zero_size = 0;
    struct descriptor *vars = (struct descriptor *)
        getsectiondata(&__dso_handle, "__DATA", "__thread_vars", &vars_size);
    const char *data = (const char *)
        getsectiondata(&__dso_handle, "__DATA", "__thread_data", &data_size);
    const char *zero = (const char *)
        getsectiondata(&__dso_handle, "__DATA", "__thread_bss", &zero_size);
    size_t count = vars_size / sizeof(*vars);
    const char *switched_off = getenv("ISH_THREAD_LOCALS");
    if (vars == NULL || data == NULL || count == 0 || !writable(vars, vars_size) ||
            (switched_off != NULL && strcmp(switched_off, "whole") == 0))
        return;
    // The block is what the two sections are in the file, one behind the other.
    size_t size = data_size;
    if (zero != NULL) {
        if (zero < data + data_size)
            return;
        size = (size_t) (zero - data) + zero_size;
    }

    uintptr_t lowest = UINTPTR_MAX, highest = 0;
    for (size_t i = 0; i < count; i++) {
        if (vars[i].find != vars[0].find)
            return;
        uintptr_t at = (uintptr_t) vars[i].find(&vars[i]);
        lowest = at < lowest ? at : lowest;
        highest = at > highest ? at : highest;
    }
    size_t marked = (uintptr_t) &mark - lowest;
    if (highest - lowest >= size || marked + sizeof(MARK) > data_size ||
            memcmp(data + marked, &(uint64_t) {MARK}, sizeof(MARK)) != 0)
        return;

    if (pthread_key_create(&thread_locals_key, thread_locals_free) != 0)
        return;
    uint32_t slot = key_slot();
    initial_size = (size + vm_page_size - 1) & ~(vm_page_size - 1);
    first_block = (void *) lowest;
    if (slot == 0 || vm_allocate(mach_task_self(), &initial, initial_size,
                VM_FLAGS_ANYWHERE) != KERN_SUCCESS ||
            pthread_setspecific(thread_locals_key, first_block) != 0) {
        pthread_setspecific(thread_locals_key, NULL);
        pthread_key_delete(thread_locals_key);
        return;
    }
    memcpy((void *) initial, data, data_size);
    for (size_t i = 0; i < count; i++) {
        uint64_t offset = (uintptr_t) vars[i].find(&vars[i]) - lowest;
        vars[i] = (struct descriptor) {thread_locals_find, slot, 0, offset};
    }
}
#else
void thread_locals_by_page(void) {}
#endif
