// i386's futimesat(2), system call 299: utimes with a directory fd.
//
//   The slot was empty, so it answered ENOSYS, although sys_futimesat was
//   written and its amd64 twin was wired. Linux has it on i386 (and on
//   x86_64, not on the asm-generic arches); glibc's futimesat() and lutimes()
//   fallbacks reach it.
//
// Measured with this file built static in the Alpine i386 root and run on
// Linux 6.14 (x86_64, i386 compat).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../test_common.h"

struct tv32 { int32_t sec, usec; };
static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-48s got=%ld want=%ld\n", label, got, want);
}
static long fut(int dfd, const char *p, struct tv32 *t) { return syscall(299, dfd, p, t); }
int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    char dir[] = "/tmp/futXXXXXX";
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 2;
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    char path[64]; snprintf(path, sizeof path, "%s/f", dir);
    close(open(path, O_CREAT | O_WRONLY, 0644));
    struct stat st;
    struct tv32 t[2] = { { 1000000, 250000 }, { 2000000, 500000 } };
    ck("relative to a directory fd", fut(dfd, "f", t), 0);
    stat(path, &st);
    ck("  atime", st.st_atim.tv_sec, 1000000);
    ck("  atime usec", st.st_atim.tv_nsec / 1000, 250000);
    ck("  mtime", st.st_mtim.tv_sec, 2000000);
    ck("  mtime usec", st.st_mtim.tv_nsec / 1000, 500000);
    t[0].sec = 3000000; t[1].sec = 4000000;
    ck("AT_FDCWD with an absolute path", fut(AT_FDCWD, path, t), 0);
    stat(path, &st);
    ck("  mtime", st.st_mtim.tv_sec, 4000000);
    ck("NULL times: now", fut(dfd, "f", NULL), 0);
    stat(path, &st);
    ck("  mtime is recent", st.st_mtim.tv_sec > 1700000000, 1);
    struct tv32 bad[2] = { { 1, 1000000 }, { 1, 0 } };
    long r = fut(dfd, "f", bad); ck("usec of a second: EINVAL", r < 0 ? errno : r, EINVAL);
    bad[0].usec = -1;
    r = fut(dfd, "f", bad); ck("negative usec: EINVAL", r < 0 ? errno : r, EINVAL);
    r = fut(dfd, "missing", t); ck("missing file: ENOENT", r < 0 ? errno : r, ENOENT);
    r = fut(12345, "f", t); ck("bad dirfd: EBADF", r < 0 ? errno : r, EBADF);
    r = fut(dfd, "f", (void *) 16); ck("unreadable times: EFAULT", r < 0 ? errno : r, EFAULT);
    r = syscall(271, path, bad); ck("utimes, negative usec (control)", r < 0 ? errno : r, EINVAL);
    unlink(path); rmdir(dir);
    return finish_suite("i386_futimesat");
}
