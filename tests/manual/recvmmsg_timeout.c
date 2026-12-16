// recvmmsg(2)'s timeout, and when it stops waiting for more messages.
//
//   AOK ignored the timeout altogether and, after the first message, always
//   went on with MSG_DONTWAIT, so every call behaved as if MSG_WAITFORONE had
//   been passed. A timeout that could not be read or was out of range was not
//   refused, the time left was never written back, and a call with flags 0
//   returned one message where Linux keeps waiting for the rest of vlen.
//
//   Linux looks at the timeout only after each message: it never cuts short
//   the wait for the first one, and a wait for a later one ends only when that
//   message comes and the time is found to have run out (the BUGS entry in
//   recvmmsg(2)). Nothing here waits for a message that never comes, because
//   on Linux that call would block for ever.
//
//   musl's recvmmsg() hands the kernel a temporary copy of the timeout and
//   does not copy the time left back, so the write-back is checked with the
//   raw system call in each layout: the 64-bit timespec, and on i386 also the
//   old recvmmsg's 32-bit one.
//
// Measured against x86_64 glibc on Linux 6.14.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#if defined(__i386__) && !defined(SYS_recvmmsg_time64)
#define SYS_recvmmsg_time64 417
#endif

static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-52s got=%ld want=%ld\n", label, got, want);
}

static char bufs[3][16];
static struct iovec iovs[3];
static struct mmsghdr msgs[3];

static struct mmsghdr *fresh_msgs(void) {
    memset(msgs, 0, sizeof msgs);
    for (int i = 0; i < 3; i++) {
        iovs[i].iov_base = bufs[i];
        iovs[i].iov_len = sizeof bufs[i];
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    return msgs;
}

// A datagram socket pair with `queued` messages already waiting.
static void pair_with(int sv[2], int queued) {
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
        perror("socketpair");
        _exit(2);
    }
    for (int i = 0; i < queued; i++)
        send(sv[1], "q", 1, 0);
}

// Send `n` more messages from a child after `ms` milliseconds.
static pid_t send_later(int fd, int ms, int n) {
    pid_t pid = fork();
    if (pid == 0) {
        usleep(ms * 1000);
        for (int i = 0; i < n; i++)
            send(fd, "l", 1, 0);
        _exit(0);
    }
    return pid;
}

static void close_pair(int sv[2], pid_t child) {
    if (child > 0)
        waitpid(child, NULL, 0);
    close(sv[0]);
    close(sv[1]);
}

static long raw(int fd, unsigned vlen, int flags, void *timeout) {
    return syscall(SYS_recvmmsg, fd, fresh_msgs(), vlen, flags, timeout);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    int sv[2];
    long r;

    // ---- a bad timeout is refused before anything is received ------------
    {
        pair_with(sv, 1);
        struct timespec ts = { 0, 2000000000L };
        r = recvmmsg(sv[0], fresh_msgs(), 1, 0, &ts);
        ck("tv_nsec of two seconds is EINVAL", r < 0 ? errno : r, EINVAL);
        ts.tv_sec = -1;
        ts.tv_nsec = 0;
        r = recvmmsg(sv[0], fresh_msgs(), 1, 0, &ts);
        ck("a negative tv_sec is EINVAL", r < 0 ? errno : r, EINVAL);
        void *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        r = raw(sv[0], 1, 0, none);
        ck("an unreadable timeout is EFAULT", r < 0 ? errno : r, EFAULT);
        r = recvmmsg(sv[0], fresh_msgs(), 1, MSG_DONTWAIT, NULL);
        ck("the message is still there afterwards", r, 1);
        close_pair(sv, 0);
    }

    // ---- without MSG_WAITFORONE it waits for the rest of vlen ------------
    {
        pair_with(sv, 1);
        pid_t child = send_later(sv[1], 200, 2);
        r = recvmmsg(sv[0], fresh_msgs(), 3, 0, NULL);
        ck("flags 0, no timeout: all three", r, 3);
        close_pair(sv, child);

        pair_with(sv, 1);
        child = send_later(sv[1], 200, 2);
        r = recvmmsg(sv[0], fresh_msgs(), 3, MSG_WAITFORONE, NULL);
        ck("MSG_WAITFORONE: only the one waiting", r, 1);
        close_pair(sv, child);

        pair_with(sv, 2);
        r = recvmmsg(sv[0], fresh_msgs(), 3, MSG_DONTWAIT, NULL);
        ck("MSG_DONTWAIT: the two waiting", r, 2);
        close_pair(sv, 0);
    }

    // ---- the timeout is looked at after each message ----------------------
    {
        // The second message comes after the timeout has run out: Linux is
        // still waiting for it, takes it, then finds the time gone.
        pair_with(sv, 1);
        pid_t child = send_later(sv[1], 300, 1);
        struct timespec ts = { 0, 100000000L };
        r = recvmmsg(sv[0], fresh_msgs(), 3, 0, &ts);
        ck("timeout 100 ms, second message at 300 ms: two", r, 2);
        close_pair(sv, child);

        // A zero timeout has run out as soon as the first message is in.
        pair_with(sv, 2);
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
        r = recvmmsg(sv[0], fresh_msgs(), 3, 0, &ts);
        ck("zero timeout, two waiting: one", r, 1);
        close_pair(sv, 0);
    }

    // ---- the time left is written back -------------------------------------
    {
#if defined(__i386__)
        int64_t ts64[2] = { 5, 0 };
        pair_with(sv, 1);
        r = syscall(SYS_recvmmsg_time64, sv[0], fresh_msgs(), 3, MSG_WAITFORONE, ts64);
        ck("recvmmsg_time64 receives", r, 1);
        ck("recvmmsg_time64 writes the time left back", ts64[0] < 5 && ts64[1] >= 0 && ts64[1] < 1000000000, 1);
        close_pair(sv, 0);

        int32_t ts32[2] = { 5, 0 };
        pair_with(sv, 1);
        r = raw(sv[0], 3, MSG_WAITFORONE, ts32);
        ck("32-bit recvmmsg receives", r, 1);
        ck("32-bit recvmmsg writes the time left back", ts32[0] < 5 && ts32[1] >= 0 && ts32[1] < 1000000000, 1);
        close_pair(sv, 0);

        ts32[0] = 0;
        ts32[1] = 2000000000;
        pair_with(sv, 1);
        r = raw(sv[0], 1, 0, ts32);
        ck("32-bit recvmmsg: tv_nsec of two seconds is EINVAL", r < 0 ? errno : r, EINVAL);
        close_pair(sv, 0);
#else
        struct timespec ts = { 5, 0 };
        pair_with(sv, 1);
        r = raw(sv[0], 3, MSG_WAITFORONE, &ts);
        ck("recvmmsg receives", r, 1);
        ck("recvmmsg writes the time left back", ts.tv_sec < 5 && ts.tv_nsec >= 0 && ts.tv_nsec < 1000000000, 1);
        close_pair(sv, 0);
#endif
        // Nothing received, nothing written.
        struct timespec untouched = { 7, 7 };
        pair_with(sv, 0);
        r = recvmmsg(sv[0], fresh_msgs(), 1, MSG_DONTWAIT, &untouched);
        ck("nothing waiting: EAGAIN", r < 0 ? errno : r, EAGAIN);
        ck("and the timeout is left alone", untouched.tv_sec == 7 && untouched.tv_nsec == 7, 1);
        close_pair(sv, 0);
    }

    return finish_suite("recvmmsg_timeout");
}
