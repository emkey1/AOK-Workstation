// netlink_opener_caps.c -- a request to change the network's configuration
// arrives on a netlink socket, and a socket is easily handed on or kept
// across a change of privilege. Linux asks CAP_NET_ADMIN of two parties
// (netlink_ns_capable): the task that sends the request and the one that
// opened the socket; neither lends the other what it lacks. Here one process,
// the root of a user and network namespace of its own, puts its effective
// capabilities down and takes them up again around the socket() and the
// send, and asks for lo to be brought up each way.
// Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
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

static struct __user_cap_data_struct full[2];

static int caps_set(int effective) {
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {full[0], full[1]};
    if (!effective)
        d[0].effective = d[1].effective = 0;
    return syscall(SYS_capset, &hdr, d);
}

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t) strlen(text) ? 0 : -1;
}

static int lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    int e = ioctl(s, SIOCGIFFLAGS, &r);
    close(s);
    return e < 0 ? -1 : !!(r.ifr_flags & IFF_UP);
}

// ask for lo's IFF_UP to be `up` on a socket opened with the effective set
// as `open_caps` says and sent with it as `send_caps` says; the errno the
// kernel acknowledged with, or -1 when no answer came
static int set_lo(int open_caps, int send_caps, int up) {
    if (caps_set(open_caps) < 0)
        return -1;
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0)
        return -1;
    struct {
        struct nlmsghdr hdr;
        struct ifinfomsg info;
    } req = {.hdr = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_type = RTM_NEWLINK,
                     .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK, .nlmsg_seq = 1},
             .info = {.ifi_family = AF_UNSPEC, .ifi_index = 1, .ifi_flags = up ? IFF_UP : 0, .ifi_change = IFF_UP}};
    int result = -1;
    if (caps_set(send_caps) == 0 && send(nl, &req, req.hdr.nlmsg_len, 0) == (ssize_t) req.hdr.nlmsg_len) {
        char buf[4096];
        ssize_t n = recv(nl, buf, sizeof(buf), 0);
        struct nlmsghdr *h = (struct nlmsghdr *) buf;
        if (n >= (ssize_t) NLMSG_LENGTH(sizeof(struct nlmsgerr)) && h->nlmsg_type == NLMSG_ERROR)
            result = -((struct nlmsgerr *) NLMSG_DATA(h))->error;
    }
    close(nl);
    caps_set(1);
    return result;
}

static int child(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf("FAIL unshare(CLONE_NEWUSER|CLONE_NEWNET): %s\n", strerror(errno));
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

    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    if (syscall(SYS_capget, &hdr, full) < 0 || !(full[0].permitted & (1u << CAP_NET_ADMIN))) {
        printf("FAIL no CAP_NET_ADMIN in the new namespace\n");
        return 1;
    }

    int e;
    // the control: both sides hold the capability
    e = set_lo(1, 1, 1);
    if (e != 0 || lo_up() != 1)
        bad("opened and sent with CAP_NET_ADMIN: errno %d, lo up %d; wanted 0 and up", e, lo_up());
    e = set_lo(1, 1, 0);
    if (e != 0 || lo_up() != 0)
        bad("lo down, opened and sent with CAP_NET_ADMIN: errno %d, lo up %d; wanted 0 and down", e, lo_up());

    // the sender lacks it
    e = set_lo(1, 0, 1);
    if (e != EPERM || lo_up() != 0)
        bad("opened with CAP_NET_ADMIN, sent without: errno %d, lo up %d; wanted EPERM and down", e, lo_up());

    // the opener lacked it
    e = set_lo(0, 1, 1);
    if (e != EPERM || lo_up() != 0)
        bad("opened without CAP_NET_ADMIN, sent with: errno %d, lo up %d; wanted EPERM and down", e, lo_up());

    // neither
    e = set_lo(0, 0, 1);
    if (e != EPERM || lo_up() != 0)
        bad("opened and sent without CAP_NET_ADMIN: errno %d, lo up %d; wanted EPERM and down", e, lo_up());

    // and the namespace still answers its owner afterwards
    e = set_lo(1, 1, 1);
    if (e != 0 || lo_up() != 1)
        bad("after the refusals, opened and sent with CAP_NET_ADMIN: errno %d, lo up %d; wanted 0 and up", e, lo_up());
    return failures_total ? 1 : 0;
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
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        if (!WIFEXITED(status))
            bad("the child ended with status %#x", status);
        else
            failures_total++;
    }
    return finish_suite("netlink_opener_caps");
}
