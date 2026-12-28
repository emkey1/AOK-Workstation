// ping_sockets.c -- ping sockets, socket(SOCK_DGRAM, IPPROTO_ICMP or ICMPV6).
//
// They send echo requests and nothing else, with an id and a checksum of the
// kernel's own, and hear the replies to those alone: what the program put in
// either field does not matter, and the id is the port getsockname gives. AOK
// passed messages on as they were, so a request with no checksum was never
// answered, and a socket heard other programs' replies and, on the loopback,
// its own requests. Who may have one is net.ipv4.ping_group_range, which is
// each network namespace's own, nobody's in a new one, and its root's to set:
// pasta does, and `ping` in what it starts did not work.
//
// Expectations measured on Linux 6.12 (x86-64, and -m32), as root and not.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RANGE "/proc/sys/net/ipv4/ping_group_range"
#ifndef IP_RECVTTL
#define IP_RECVTTL 12
#endif

static int failures;

static void ck(const char *where, const char *what, long got, long want) {
    if (got != want) {
        printf("%s: %s: got %ld, want %ld\n", where, what, got, want);
        failures++;
    }
}

static long res(long r) {
    return r < 0 ? -errno : r;
}

static long set_range(const char *text) {
    int fd = open(RANGE, O_WRONLY);
    if (fd < 0)
        return -errno;
    long r = res(write(fd, text, strlen(text)));
    close(fd);
    return r;
}

static void get_range(char *text, size_t size) {
    int fd = open(RANGE, O_RDONLY);
    ssize_t n = fd < 0 ? 0 : read(fd, text, size - 1);
    text[n > 0 ? n : 0] = '\0';
    if (fd >= 0)
        close(fd);
}

static unsigned port_of(int s) {
    struct sockaddr_storage a = {0};
    socklen_t len = sizeof(a);
    if (getsockname(s, (struct sockaddr *) &a, &len) < 0)
        return 99999;
    return ntohs(((struct sockaddr_in *) &a)->sin_port);
}

static unsigned long now_ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return (unsigned long) now.tv_nsec;
}

static bool readable(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

static void sockets(const char *where, int v6) {
    char name[64];
    snprintf(name, sizeof(name), "%s, IPv%d", where, v6 ? 6 : 4);
    const int family = v6 ? AF_INET6 : AF_INET, protocol = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    int s = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, protocol);
    ck(name, "socket", s < 0 ? -errno : 0, 0);
    if (s < 0)
        return;
    struct sockaddr_storage to = {.ss_family = family}, from;
    const socklen_t to_len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (v6)
        ((struct sockaddr_in6 *) &to)->sin6_addr = in6addr_loopback;
    else
        ((struct sockaddr_in *) &to)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ck(name, "its port at first", port_of(s), 0);

    unsigned char ask[12] = {v6 ? 128 : 8, 0, 9, 9, 0x12, 0x34, 0, 7, 'd', 'a', 't', 'a'}, got[128];
    ck(name, "recv with nothing sent", res(recv(s, got, sizeof(got), 0)), -EAGAIN);
    ck(name, "send", res(sendto(s, ask, sizeof(ask), 0, (struct sockaddr *) &to, to_len)), 12);
    const unsigned id = port_of(s);
    ck(name, "it has an id now", id != 0 && id != 99999, 1);
    ck(name, "readable", readable(s, 3000), 1);
    socklen_t len = sizeof(from);
    ck(name, "the reply", res(recvfrom(s, got, sizeof(got), 0, (struct sockaddr *) &from, &len)), 12);
    ck(name, "is one", got[0] == (v6 ? 129 : 0) && got[1] == 0, 1);
    ck(name, "with the socket's id", got[4] << 8 | got[5], id);
    ck(name, "the sequence number sent", got[6] << 8 | got[7], 7);
    ck(name, "and what was sent", memcmp(got + 8, "data", 4), 0);
    ck(name, "from port", ntohs(((struct sockaddr_in *) &from)->sin_port), 0);
    ck(name, "from the address asked", v6 ?
            memcmp(&((struct sockaddr_in6 *) &from)->sin6_addr, &in6addr_loopback, 16) :
            ((struct sockaddr_in *) &from)->sin_addr.s_addr != htonl(INADDR_LOOPBACK), 0);
    ck(name, "and nothing else", readable(s, 30), 0);
    ck(name, "recv then", res(recv(s, got, sizeof(got), 0)), -EAGAIN);

    ask[0] = v6 ? 129 : 0;
    ck(name, "sending a reply", res(sendto(s, ask, 12, 0, (struct sockaddr *) &to, to_len)), -EINVAL);
    ask[0] = v6 ? 128 : 8;
    ask[1] = 1;
    ck(name, "a request with a code", res(sendto(s, ask, 12, 0, (struct sockaddr *) &to, to_len)), -EINVAL);
    ask[1] = 0;
    ck(name, "a short one", res(sendto(s, ask, 7, 0, (struct sockaddr *) &to, to_len)), -EINVAL);
    ck(name, "one to nobody", res(send(s, ask, 12, 0)), -EDESTADDRREQ);

    // By name: bound to an id, connected, in pieces, with the TTL asked for.
    // (Not one other copies of this test choose: on macOS and iOS each would hear
    // the others' replies.)
    const unsigned chosen = 1000 + (unsigned) (now_ns() % 60000);
    int t = socket(family, SOCK_DGRAM, protocol);
    struct sockaddr_storage mine = to;
    ((struct sockaddr_in *) &mine)->sin_port = htons(chosen);
    ck(name, "bind to an id", res(bind(t, (struct sockaddr *) &mine, to_len)), 0);
    ck(name, "which it has", port_of(t), chosen);
    ck(name, "bind again", res(bind(t, (struct sockaddr *) &mine, to_len)), -EINVAL);
    ck(name, "connect", res(connect(t, (struct sockaddr *) &to, to_len)), 0);
    len = sizeof(from);
    ck(name, "getpeername", res(getpeername(t, (struct sockaddr *) &from, &len)), -ENOTCONN);
    int on = 1;
    setsockopt(t, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_RECVHOPLIMIT : IP_RECVTTL, &on, sizeof(on));
    struct iovec parts[3] = {{ask, 3}, {ask + 3, 2}, {ask + 5, 7}};
    struct msghdr m = {.msg_iov = parts, .msg_iovlen = 3};
    ck(name, "sendmsg in three parts", res(sendmsg(t, &m, 0)), 12);
    struct iovec room = {got, sizeof(got)};
    union { struct cmsghdr align; char bytes[64]; } control;
    m = (struct msghdr) {.msg_iov = &room, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = 64};
    alarm(20);
    ck(name, "a recvmsg that waits", res(recvmsg(t, &m, 0)), 12);
    ck(name, "has its id", got[4] << 8 | got[5], chosen);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    int ttl = -1;
    if (c != NULL && c->cmsg_level == (v6 ? IPPROTO_IPV6 : IPPROTO_IP) && c->cmsg_type == (v6 ? IPV6_HOPLIMIT : IP_TTL))
        memcpy(&ttl, CMSG_DATA(c), sizeof(ttl));
    ck(name, "and the TTL", ttl, 64);
    ck(name, "write", res(write(t, ask, 12)), 12);
    ck(name, "read", res(read(t, got, sizeof(got))), 12);
    ck(name, "of its reply", got[0] == (v6 ? 129 : 0) && (got[4] << 8 | got[5]) == chosen, 1);
    ck(name, "which the first did not hear", readable(s, 30), 0);
    alarm(0);
    close(t);
    close(s);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        (void) !write(fd, text, strlen(text));
        close(fd);
    }
}

// In a user and network namespace of its own. 77 if there is none to be had.
static int private_one(void) {
    char map[64], text[64];
    const unsigned uid = geteuid(), gid = getegid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0)
        return 77;
    put("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "0 %u 1", uid);
    put("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "0 %u 1", gid);
    put("/proc/self/gid_map", map);
    if (geteuid() != 0)
        return 77;
    const char *w = "in a new network namespace";
    ck(w, "a ping socket", res(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)), -EACCES);
    ck(w, "an IPv6 one", res(socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)), -EACCES);
    struct stat st;
    ck(w, "stat", res(stat(RANGE, &st)), 0);
    ck(w, "the file's owner", st.st_uid, 0);
    ck(w, "a range with a group that is not there", set_range("0 2000000000"), -EINVAL);
    ck(w, "one that is no number", set_range("0 x"), -EINVAL);
    ck(w, "one below nothing", set_range("-1 0"), -EINVAL);
    ck(w, "a range of its own group", set_range("0 0"), 3);
    get_range(text, sizeof(text));
    ck(w, "is kept", strcmp(text, "0\t0\n"), 0);
    int fd = open("/proc/sys/net/ipv4/ip_forward", O_RDWR);
    ck(w, "ip_forward can be written", res(write(fd, "1", 1)), 1);
    close(fd);

    struct ifreq lo = {0};
    strcpy(lo.ifr_name, "lo");
    lo.ifr_flags = IFF_UP;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    ck(w, "bringing lo up", res(ioctl(s, SIOCSIFFLAGS, &lo)), 0);
    close(s);
    sockets(w, 0);
    sockets(w, 1);
    return failures != 0;
}

int main(void) {
    char before[64], after[64], forward[8] = "", forward_after[8] = "";
    get_range(before, sizeof(before));
    int fd = open("/proc/sys/net/ipv4/ip_forward", O_RDONLY);
    (void) !read(fd, forward, sizeof(forward) - 1);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int r = private_one();
        fflush(stdout);
        _exit(r);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
        printf("ping_sockets: note: no user namespaces here, so only the machine's network\n");
    else if (status != 0)
        failures++;
    get_range(after, sizeof(after));
    ck("the machine's", "range is as it was", strcmp(before, after), 0);
    (void) !pread(fd, forward_after, sizeof(forward_after) - 1, 0);
    close(fd);
    ck("the machine's", "ip_forward is as it was", strcmp(forward, forward_after), 0);

    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (s < 0 && errno == EACCES) {
        printf("ping_sockets: note: this user may not ping on the machine's network\n");
    } else {
        close(s);
        sockets("on the machine's network", 0);
        s = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 lo = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback, .sin6_port = htons(9)};
        if (connect(s, (struct sockaddr *) &lo, sizeof(lo)) == 0)
            sockets("on the machine's network", 1);
        close(s);
    }
    printf("ping_sockets: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
