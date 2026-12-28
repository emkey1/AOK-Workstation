// Asking whether a system call is there never ends the program.
//
// A kernel without a call answers ENOSYS whatever its arguments are, and programs
// find out by calling it. AOK does so for the calls it lacks, but not on a 64-bit
// guest if an argument was an address: perf_event_open and bpf, which take a
// pointer, killed the caller with SIGSYS.
//
// Only that each call comes back is checked, not what it says: a kernel that has
// it has an error of its own for these arguments.
//
// Build: gcc -O2 -o call_not_there call_not_there.c
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct { const char *name; long nr; } calls[] = {
#define CALL(name) {#name, SYS_##name}
#ifdef SYS_perf_event_open
        CALL(perf_event_open),
#endif
#ifdef SYS_bpf
        CALL(bpf),
#endif
#ifdef SYS_io_uring_setup
        CALL(io_uring_setup), CALL(io_uring_register),
#endif
#ifdef SYS_get_mempolicy
        CALL(get_mempolicy), CALL(move_pages), CALL(migrate_pages),
#endif
#ifdef SYS_remap_file_pages
        CALL(remap_file_pages),
#endif
#ifdef SYS_userfaultfd
        CALL(userfaultfd),
#endif
#ifdef SYS_pkey_mprotect
        CALL(pkey_mprotect), CALL(pkey_free),
#endif
        {"map_shadow_stack", 453}, {"lsm_get_self_attr", 459}, {"lsm_list_modules", 461},
        {"number 2000", 2000}, {"number 70000", 70000},
    };
    // Addresses, on the stack: in the upper half of what a 64-bit guest can have.
    char room[256];
    memset(room, 0xff, sizeof(room));
    long high = (long) room;
    int failures = 0;
    for (unsigned i = 0; i < sizeof(calls) / sizeof(*calls); i++) {
        pid_t pid = fork();
        if (pid == 0) {
            errno = 0;
            long got = syscall(calls[i].nr, high, high + 64, high + 128, high, high, high);
            _exit(got == -1 && errno != 0 ? 0 : 1);
        }
        int status;
        if (waitpid(pid, &status, 0) != pid || status != 0) {
            printf("  FAIL: %s: the caller ended with %#x\n", calls[i].name, status);
            failures++;
        }
    }
    printf("call_not_there: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
