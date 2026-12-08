// scm_creds_sent_values.c -- a sender may say who a message is from: an
// SCM_CREDENTIALS control message carries a pid, uid and gid of its choosing,
// which Linux checks (scm_check_creds) and then hands to a reader that asked
// with SO_PASSCRED in place of the ones it would have filled in. That is how
// `systemd-notify --pid=` speaks for another process. Here a process with
// CAP_SYS_ADMIN over its own pid namespace names pid 1 instead of itself,
// over a datagram and a seqpacket pair. Over a stream only the sending is
// looked at: AOK tells a stream's reader the connection's credentials, not
// each message's.
// Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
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

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t) strlen(text) ? 0 : -1;
}

// send one byte, with `cred` as SCM_CREDENTIALS when it is not NULL
static int send_as(int s, const struct ucred *cred) {
    char byte = 'x';
    struct iovec iov = {&byte, 1};
    union {
        char buf[CMSG_SPACE(sizeof(struct ucred))];
        struct cmsghdr align;
    } u;
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (cred != NULL) {
        memset(&u, 0, sizeof(u));
        msg.msg_control = u.buf;
        msg.msg_controllen = sizeof(u.buf);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_CREDENTIALS;
        c->cmsg_len = CMSG_LEN(sizeof(struct ucred));
        memcpy(CMSG_DATA(c), cred, sizeof(*cred));
    }
    return sendmsg(s, &msg, 0) == 1 ? 0 : errno;
}

// receive one byte and the credentials that came with it; 0, or -1 for none
static int recv_cred(int s, struct ucred *cred) {
    char byte;
    struct iovec iov = {&byte, 1};
    union {
        char buf[CMSG_SPACE(sizeof(struct ucred)) + 64];
        struct cmsghdr align;
    } u;
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof(u.buf)};
    if (recvmsg(s, &msg, MSG_DONTWAIT) != 1)
        return -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
            memcpy(cred, CMSG_DATA(c), sizeof(*cred));
            return 0;
        }
    return -1;
}

static void read_all(int s, const char *name, pid_t pid);

static void one_type(int type, const char *name, int read_them) {
    int sv[2];
    if (socketpair(AF_UNIX, type, 0, sv) < 0) {
        bad("%s: socketpair: %s", name, strerror(errno));
        return;
    }
    int on = 1;
    setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
    // the sender says when it has sent, and stays until the reader has read
    int sent[2], done[2];
    if (pipe(sent) < 0 || pipe(done) < 0) {
        bad("%s: pipe: %s", name, strerror(errno));
        return;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        // the sender: not pid 1
        close(sv[0]);
        close(sent[0]);
        close(done[1]);
        int r = 0;
        struct ucred me = {getpid(), getuid(), getgid()};
        struct ucred init = {1, getuid(), getgid()};
        struct ucred nobody = {999999, getuid(), getgid()};
        if (send_as(sv[1], NULL) != 0)
            r |= 1;
        if (send_as(sv[1], &me) != 0)
            r |= 2;
        if (send_as(sv[1], &init) != 0)
            r |= 4;
        if (send_as(sv[1], &nobody) != ESRCH)
            r |= 8;
        char byte = 0;
        if (write(sent[1], &byte, 1) != 1)
            r |= 16;
        if (read(done[0], &byte, 1) < 0)
            r |= 16;
        _exit(r);
    }
    close(sv[1]);
    close(sent[1]);
    close(done[0]);
    char byte;
    if (read(sent[0], &byte, 1) != 1)
        bad("%s: the sender ended before it had sent", name);
    if (read_them)
        read_all(sv[0], name, pid);
    close(done[1]);
    close(sent[0]);
    close(sv[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        bad("%s: the sender's status is %#x; bit 0x100 plain send, 0x200 own pid, 0x400 pid 1, 0x800 a pid nobody has was not ESRCH", name, status);
}

static void read_all(int s, const char *name, pid_t pid) {
    struct ucred got;
    const int want[3] = {pid, pid, 1};
    const char *what[3] = {"no credentials sent", "its own pid sent", "pid 1 sent"};
    for (int i = 0; i < 3; i++) {
        memset(&got, 0xff, sizeof(got));
        if (recv_cred(s, &got) < 0)
            bad("%s, %s: no credentials came with the message", name, what[i]);
        else if (got.pid != want[i] || got.uid != getuid() || got.gid != getgid())
            bad("%s, %s: read pid %d uid %d gid %d; wanted pid %d uid %d gid %d", name, what[i],
                (int) got.pid, (int) got.uid, (int) got.gid, want[i], (int) getuid(), (int) getgid());
    }
}

// pid 1 of a pid namespace it holds CAP_SYS_ADMIN over
static int inner(void) {
    one_type(SOCK_DGRAM, "datagram", 1);
    one_type(SOCK_STREAM, "stream", 0);
    one_type(SOCK_SEQPACKET, "seqpacket", 1);
    return failures_total ? 1 : 0;
}

static int child(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0) {
        printf("FAIL unshare(CLONE_NEWUSER|CLONE_NEWPID): %s\n", strerror(errno));
        return 1;
    }
    char map[64];
    snprintf(map, sizeof(map), "0 %u 1", (unsigned) uid);
    write_file("/proc/self/setgroups", "deny");
    if (write_file("/proc/self/uid_map", map) < 0) {
        printf("FAIL uid_map: %s\n", strerror(errno));
        return 1;
    }
    snprintf(map, sizeof(map), "0 %u 1", (unsigned) gid);
    write_file("/proc/self/gid_map", map);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int r = getpid() == 1 ? inner() : 2;
        fflush(stdout);
        _exit(r);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 2)
        printf("FAIL the first child of the new pid namespace is not pid 1\n");
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int r = child();
        fflush(stdout);
        _exit(r);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        failures_total++;
    return finish_suite("scm_creds_sent_values");
}
