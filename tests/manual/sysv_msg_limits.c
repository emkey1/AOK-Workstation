// sysv_msg_limits.c -- what bounds a System V message queue. msg_qbytes
// bounds the bytes queued, and the same number bounds the messages: an empty
// message costs the kernel a header and no bytes, and without the second
// bound a queue takes as many as memory holds. Raising msg_qbytes past the
// system's default (MSGMNB, 16384) takes CAP_SYS_RESOURCE; lowering it does
// not. Runs as uid 1000, in a child. Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int fails;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)

struct empty_msg { long mtype; };
struct byte_msg { long mtype; char text[64]; };

static int in_child(void) {
    if (geteuid() == 0 && (setgroups(0, NULL) < 0 || setgid(1000) < 0 || setuid(1000) < 0)) {
        CBAD("becoming uid 1000: %s", strerror(errno));
        return 1;
    }
    int q = msgget(IPC_PRIVATE, 0600);
    if (q < 0) {
        if (errno == ENOSYS) {
            printf("SKIP no System V message queues\n");
            return 77;
        }
        CBAD("msgget: %s", strerror(errno));
        return 1;
    }
    struct msqid_ds ds;
    if (msgctl(q, IPC_STAT, &ds) < 0)
        CBAD("IPC_STAT: %s", strerror(errno));
    unsigned long qbytes = ds.msg_qbytes;
    test_logf("msg_qbytes %lu\n", qbytes);
    if (qbytes != 16384)
        CBAD("a new queue's msg_qbytes is %lu, want 16384", qbytes);

    // lower it, so that filling the queue is quick
    ds.msg_qbytes = 512;
    if (msgctl(q, IPC_SET, &ds) < 0)
        CBAD("lowering msg_qbytes: %s", strerror(errno));

    // empty messages: as many as msg_qbytes, and no more
    struct empty_msg e = {1};
    long sent = 0;
    int err = 0;
    for (long i = 0; i < 100000; i++) {
        if (msgsnd(q, &e, 0, IPC_NOWAIT) < 0) {
            err = errno;
            break;
        }
        sent++;
    }
    test_logf("%ld empty messages before errno %d\n", sent, err);
    if (sent != 512 || err != EAGAIN)
        CBAD("%ld empty messages queued (then errno %d) with msg_qbytes 512, want 512 then EAGAIN", sent, err);
    if (msgctl(q, IPC_STAT, &ds) < 0 || ds.msg_qnum != (unsigned long) sent || ds.msg_cbytes != 0)
        CBAD("IPC_STAT: qnum %lu cbytes %lu", (unsigned long) ds.msg_qnum, (unsigned long) ds.msg_cbytes);
    // taking one makes room for one
    if (msgrcv(q, &e, 0, 0, IPC_NOWAIT) != 0)
        CBAD("msgrcv of an empty message: %s", strerror(errno));
    if (msgsnd(q, &e, 0, IPC_NOWAIT) < 0)
        CBAD("msgsnd after one was taken: %s", strerror(errno));
    if (msgsnd(q, &e, 0, IPC_NOWAIT) != -1 || errno != EAGAIN)
        CBAD("msgsnd into the full queue: errno %d, want EAGAIN", errno);
    while (msgrcv(q, &e, 0, 0, IPC_NOWAIT) == 0)
        ;

    // bytes still bound it as they did: 64-byte messages, 8 of them in 512
    struct byte_msg b = {1, {0}};
    sent = 0;
    while (sent < 100 && msgsnd(q, &b, sizeof(b.text), IPC_NOWAIT) == 0)
        sent++;
    if (sent != 8 || errno != EAGAIN)
        CBAD("%ld 64-byte messages queued with msg_qbytes 512 (errno %d), want 8", sent, errno);

    // back up to the default is anyone's; past it takes the capability
    msgctl(q, IPC_STAT, &ds);
    ds.msg_qbytes = 16384;
    if (msgctl(q, IPC_SET, &ds) < 0)
        CBAD("raising msg_qbytes back to 16384: %s", strerror(errno));
    ds.msg_qbytes = 16385;
    errno = 0;
    int r = msgctl(q, IPC_SET, &ds);
    test_logf("IPC_SET msg_qbytes 16385: %d errno %d\n", r, errno);
    if (r != -1 || errno != EPERM)
        CBAD("raising msg_qbytes past the default without CAP_SYS_RESOURCE: %d errno %d, want -1 EPERM", r, errno);
    ds.msg_qbytes = 1u << 30;
    errno = 0;
    r = msgctl(q, IPC_SET, &ds);
    if (r != -1 || errno != EPERM)
        CBAD("msg_qbytes of 1G: %d errno %d, want -1 EPERM", r, errno);
    if (msgctl(q, IPC_STAT, &ds) < 0 || ds.msg_qbytes != 16384)
        CBAD("msg_qbytes after the refused sets: %lu", (unsigned long) ds.msg_qbytes);
    msgctl(q, IPC_RMID, NULL);
    return fails ? 1 : 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int f = in_child();
        fflush(stdout);
        _exit(f);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        bad("fork/waitpid: %s", strerror(errno));
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 77)
        test_logf("skipped\n");
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    return finish_suite("sysv_msg_limits");
}
