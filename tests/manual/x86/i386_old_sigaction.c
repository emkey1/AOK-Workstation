// i386's original sigaction(2), system call 67, and its struct old_sigaction:
// {handler, 32-bit mask, flags, restorer}, the mask before the flags.
//
//   The slot was the ENOSYS stub. musl and glibc never call it -- they use
//   rt_sigaction -- but static binaries from older libcs do, and could not
//   install a handler at all.
//
//   Setting replaces the whole mask with the one word, so the real-time half
//   that rt_sigaction can set is cleared; reading gives back the low half.
//   The handler is installed with its own restorer, which makes the old
//   sigreturn (119) the way Linux's i386 vDSO does.
//
// Measured with this file built static in the Alpine i386 root and run on
// Linux 6.14 (x86_64, i386 compat).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../test_common.h"

struct old_sa { uint32_t handler, mask, flags, restorer; };
struct rt_sa { uint32_t handler, flags, restorer; uint32_t mask[2]; };
#define K_SA_RESTORER 0x04000000
#define K_SA_RESTART  0x10000000

void my_restore(void);
__asm__(".text\n.globl my_restore\nmy_restore:\n popl %eax\n movl $119, %eax\n int $0x80\n");

static volatile int ran, usr2_blocked_inside;
static void handler(int sig) {
    sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
    usr2_blocked_inside = sigismember(&cur, SIGUSR2);
    ran = sig;
}
static long s67(int sig, void *act, void *old) { return syscall(67, sig, act, old); }
static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-46s got=%ld want=%ld\n", label, got, want);
}
int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    struct old_sa act = { (uint32_t)(uintptr_t)handler, 1u << (SIGUSR2 - 1),
                          K_SA_RESTORER | K_SA_RESTART, (uint32_t)(uintptr_t)my_restore };
    ck("set SIGUSR1", s67(SIGUSR1, &act, NULL), 0);
    struct old_sa old; memset(&old, 0xa5, sizeof old);
    ck("read back", s67(SIGUSR1, NULL, &old), 0);
    ck("  handler", old.handler == act.handler, 1);
    ck("  mask", old.mask, act.mask);
    ck("  flags", old.flags, act.flags);
    ck("  restorer", old.restorer, act.restorer);
    struct rt_sa rt; memset(&rt, 0xa5, sizeof rt);
    ck("rt_sigaction sees it", syscall(174, SIGUSR1, NULL, &rt, 8), 0);
    ck("  rt flags", rt.flags, act.flags);
    ck("  rt mask low", rt.mask[0], act.mask);
    ck("  rt mask high", rt.mask[1], 0);
    rt.mask[1] = 0x100; /* a real-time signal */
    ck("rt_sigaction sets a high mask bit", syscall(174, SIGUSR1, &rt, NULL, 8), 0);
    memset(&old, 0, sizeof old);
    ck("old sigaction reads it", s67(SIGUSR1, NULL, &old), 0);
    ck("  mask is the low half", old.mask, act.mask);
    ck("set again (clears the high half)", s67(SIGUSR1, &act, NULL), 0);
    memset(&rt, 0xa5, sizeof rt);
    syscall(174, SIGUSR1, NULL, &rt, 8);
    ck("  rt mask high now", rt.mask[1], 0);
    raise(SIGUSR1);
    ck("handler ran", ran, SIGUSR1);
    ck("  SIGUSR2 blocked inside", usr2_blocked_inside, 1);
    ck("returned to main", 1, 1);
    long r = s67(SIGKILL, &act, NULL); ck("SIGKILL: EINVAL", r < 0 ? errno : r, EINVAL);
    r = s67(0, NULL, &old); ck("signal 0: EINVAL", r < 0 ? errno : r, EINVAL);
    r = s67(65, NULL, &old); ck("signal 65: EINVAL", r < 0 ? errno : r, EINVAL);
    void *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    r = s67(SIGUSR2, none, NULL); ck("unreadable act: EFAULT", r < 0 ? errno : r, EFAULT);
    r = s67(SIGUSR2, NULL, none); ck("unwritable oldact: EFAULT", r < 0 ? errno : r, EFAULT);
    return finish_suite("i386_old_sigaction");
}
