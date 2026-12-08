// scm_creds_real_ids.c -- which of a process's ids a reader is told. A
// process has three user ids and three group ids, and the two ways a unix
// socket names its peer do not pick the same ones: SO_PEERCRED reports the
// EFFECTIVE ids of whoever connected, and the credentials that come with a
// message to a reader that asked with SO_PASSCRED are the sender's REAL ids
// unless it sent others (Linux's scm_send: current_uid(), current_gid()).
// A sender may name its effective or saved id instead, and no other without
// CAP_SETUID / CAP_SETGID.
//
// Needs two ids at once, so it runs as root and passes with a note when it
// is not. Measured on Linux 6.14 as root.
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define REAL 1001
#define EFFECTIVE 2001
#define OTHER 3001

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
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

// real REAL, effective EFFECTIVE, saved 0, for both kinds of id
static int become(void) {
    if (setresgid(REAL, EFFECTIVE, 0) < 0 || setresuid(REAL, EFFECTIVE, 0) < 0)
        return -1;
    return 0;
}

static void messages(int type, const char *name) {
    int sv[2], sent[2], done[2];
    if (socketpair(AF_UNIX, type, 0, sv) < 0 || pipe(sent) < 0 || pipe(done) < 0) {
        bad("%s: socketpair or pipe: %s", name, strerror(errno));
        return;
    }
    int on = 1;
    setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(sv[0]);
        close(sent[0]);
        close(done[1]);
        int r = 0;
        if (become() < 0)
            _exit(64);
        struct ucred effective = {getpid(), EFFECTIVE, EFFECTIVE};
        struct ucred saved = {getpid(), 0, 0};
        struct ucred mixed = {getpid(), REAL, EFFECTIVE};
        struct ucred other_uid = {getpid(), OTHER, REAL};
        struct ucred other_gid = {getpid(), REAL, OTHER};
        if (send_as(sv[1], NULL) != 0)
            r |= 1;
        if (send_as(sv[1], &effective) != 0)
            r |= 2;
        if (send_as(sv[1], &saved) != 0)
            r |= 4;
        if (send_as(sv[1], &mixed) != 0)
            r |= 8;
        if (send_as(sv[1], &other_uid) != EPERM)
            r |= 16;
        if (send_as(sv[1], &other_gid) != EPERM)
            r |= 32;
        char byte = 0;
        if (write(sent[1], &byte, 1) != 1 || read(done[0], &byte, 1) < 0)
            r |= 64;
        _exit(r);
    }
    close(sv[1]);
    close(sent[1]);
    close(done[0]);
    char byte;
    if (read(sent[0], &byte, 1) != 1)
        bad("%s: the sender ended before it had sent", name);
    const struct ucred want[4] = {{pid, REAL, REAL}, {pid, EFFECTIVE, EFFECTIVE}, {pid, 0, 0}, {pid, REAL, EFFECTIVE}};
    const char *what[4] = {"nothing sent", "its effective ids sent", "its saved ids sent", "its real uid and effective gid sent"};
    for (int i = 0; i < 4; i++) {
        struct ucred got;
        memset(&got, 0xff, sizeof(got));
        if (recv_cred(sv[0], &got) < 0)
            bad("%s, %s: no credentials came with the message", name, what[i]);
        else if (got.pid != want[i].pid || got.uid != want[i].uid || got.gid != want[i].gid)
            bad("%s, %s: read pid %d uid %d gid %d; wanted pid %d uid %d gid %d", name, what[i],
                (int) got.pid, (int) got.uid, (int) got.gid, (int) want[i].pid, (int) want[i].uid, (int) want[i].gid);
    }
    close(done[1]);
    close(sent[0]);
    close(sv[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        bad("%s: the sender's status is %#x; bits <<8: 1 plain, 2 effective, 4 saved, 8 mixed were refused, 16 another uid and 32 another gid were not EPERM, 64 setup",
            name, status);
}

// what SO_PEERCRED says of a client that connected with those ids
static void peercred(void) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/scm_real_ids.%d", (int) getpid());
    unlink(path);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    strcpy(addr.sun_path, path);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (struct sockaddr *) &addr, sizeof(addr)) < 0 || chmod(path, 0777) < 0 || listen(l, 2) < 0) {
        bad("a listener on %s: %s", path, strerror(errno));
        return;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (become() < 0)
            _exit(64);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(c, (struct sockaddr *) &addr, sizeof(addr)) < 0)
            _exit(1);
        char byte;
        (void) !read(c, &byte, 1);     // until the listener has looked
        _exit(0);
    }
    int a = accept(l, NULL, NULL);
    struct ucred got = {-1, -1, -1};
    socklen_t len = sizeof(got);
    if (a < 0 || getsockopt(a, SOL_SOCKET, SO_PEERCRED, &got, &len) < 0)
        bad("accept or SO_PEERCRED: %s", strerror(errno));
    else if (got.pid != pid || got.uid != EFFECTIVE || got.gid != EFFECTIVE)
        bad("SO_PEERCRED of the client: pid %d uid %d gid %d; wanted pid %d and its effective ids %d %d",
            (int) got.pid, (int) got.uid, (int) got.gid, (int) pid, EFFECTIVE, EFFECTIVE);
    if (a >= 0)
        close(a);
    close(l);
    unlink(path);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        bad("the connecting client's status is %#x", status);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("scm_creds_real_ids: not root, nothing asked\n");
        return finish_suite("scm_creds_real_ids");
    }
    messages(SOCK_DGRAM, "datagram");
    messages(SOCK_SEQPACKET, "seqpacket");
    peercred();
    return finish_suite("scm_creds_real_ids");
}
