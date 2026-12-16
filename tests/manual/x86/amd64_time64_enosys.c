// x86_64 has no system calls 403-423.
//
//   Those numbers are the *_time64 calls a 32-bit ABI gained in Linux 5.1
//   (clock_gettime64 at 403 through futex_time64 at 422) so that 32-bit
//   programs could use a 64-bit time_t. x86_64's time_t was always 64-bit,
//   its table skips from 334 to 424, and Linux answers ENOSYS. AOK's amd64
//   table had fourteen of them, copied from i386's in April 2026; 417
//   (recvmmsg_time64) even read its messages in the i386 layout. glibc and
//   musl never make these calls on x86_64, so the harm was only to a program
//   that probes for them and believes the answer.
//
// Measured on Linux 6.12 (x86_64): every number from 403 to 423 is ENOSYS,
// with the same arguments as here.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../test_common.h"

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    for (long n = 403; n <= 423; n++) {
        // Arguments that no implemented call could act on: a bad fd, clock
        // and pointer, so even a wrongly wired number returns at once.
        errno = 0;
        long r = syscall(n, -1L, 0L, 0L, 0L, 0L, 0L);
        int e = errno;
        char label[48];
        snprintf(label, sizeof(label), "syscall %ld is ENOSYS", n);
        if (r != -1 || e != ENOSYS)
            failf(label, (uint64_t) r, (uint64_t) e, 0, (uint64_t) -1, ENOSYS, 0);
        test_logf("  %-48s r=%ld errno=%d\n", label, r, e);
    }
    return finish_suite("amd64_time64_enosys");
}
