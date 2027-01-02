// A socket filter (SO_ATTACH_FILTER) on raw ICMP and ping sockets, as iputils' ping
// puts one on its raw socket, to be woken by its own replies alone. AOK refused it, and
// ping warned ("failed to install socket filter").
//
// A raw IPv4 socket's filter starts at the IP header and the others' at the ICMP
// message; what it returns is how much of that is received. Measured on Linux 6.12 (x86-64 and
// -m32), on the machine's loopback and a new network namespace's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SO_GET_FILTER
#define SO_GET_FILTER SO_ATTACH_FILTER
#endif

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int attach(int s, struct sock_filter *ops, size_t count) {
    struct sock_fprog prog = {.len = (unsigned short) count, .filter = ops};
    return setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0 ? -errno : 0;
}
static int readable(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms);
}
static void drain(int s) {
    char buf[256];
    while (readable(s, 30) == 1 && recv(s, buf, sizeof(buf), MSG_DONTWAIT) >= 0) {}
}
// The id its requests have: on the machine's network other programs' replies are heard.
static unsigned short own_id;

static int ask(int s, int v6, unsigned seq) {
    unsigned char m[16] = {v6 ? 128 : 8, 0, 0, 0, (unsigned char) (own_id >> 8), (unsigned char) own_id, 0, (unsigned char) seq, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};
    struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr_in four = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    unsigned sum = 0;
    for (int i = 0; i < 16; i += 2)
        sum += (unsigned) m[i] << 8 | m[i + 1];
    sum = (sum & 0xffff) + (sum >> 16);
    sum = ~(sum + (sum >> 16));
    if (!v6)
        m[2] = (unsigned char) (sum >> 8), m[3] = (unsigned char) sum;
    return (int) sendto(s, m, sizeof(m), 0, v6 ? (void *) &six : (void *) &four, v6 ? sizeof(six) : sizeof(four));
}

static void one(const char *where, int v6, int type) {
    const int raw = type == SOCK_RAW;
    int s = socket(v6 ? AF_INET6 : AF_INET, type, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    if (s < 0) {
        printf("no %s IPv%d socket %s (%s)\n", raw ? "raw" : "ping", v6 ? 6 : 4, where, strerror(errno));
        return;
    }
    printf("-- %s, IPv%d, %s\n", where, v6 ? 6 : 4, raw ? "raw" : "ping");
    // The ICMP message is after the IP header on a raw IPv4 socket, and first on the others.
    const int head = raw && !v6 ? 20 : 0, all = head + 16;
    unsigned char buf[256];
    if (getrandom(&own_id, sizeof(own_id), 0) != sizeof(own_id))
        own_id = (unsigned short) getpid();
    if (!raw) {
        // Its id is the kernel's choice, and is its port.
        struct sockaddr_in6 name;
        socklen_t name_len = sizeof(name);
        memset(&name, 0, sizeof(name));
        (void) ask(s, v6, 1);
        drain(s);
        CHECK(getsockname(s, (struct sockaddr *) &name, &name_len) == 0 && name.sin6_port != 0, "it has an id");
        own_id = ntohs(name.sin6_port);
    }

    // The reply, by its type and its sequence number.
#define OWN(no) BPF_STMT(BPF_LD | BPF_H | BPF_ABS, (unsigned) head + 4), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, own_id, 0, no)
    struct sock_filter reply[] = {
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),     // (the IP header's length, where there is one)
        OWN(5),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (unsigned) head),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, v6 ? 129 : 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, (unsigned) head + 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, reply, COUNT(reply)) == 0, "a program is taken");
    CHECK(ask(s, v6, 6) == 16, "asked");
    CHECK(readable(s, 100) == 0, "another reply does not wake a poll");
    CHECK(recv(s, buf, sizeof(buf), MSG_DONTWAIT) < 0 && errno == EAGAIN, "nor is it there");
    CHECK(ask(s, v6, 5) == 16 && ask(s, v6, 7) == 16 && ask(s, v6, 8) == 16, "asked thrice");
    CHECK(readable(s, 1000) == 1, "its own does");
    int n = (int) recv(s, buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(n == all && buf[head] == (v6 ? 129 : 0) && buf[head + 7] == 7, "and is received (%d of %d)", n, all);
    CHECK(readable(s, 50) == 0, "alone");

    // How long it is, less three.
    struct sock_filter cut[] = {
        OWN(3), BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0), BPF_STMT(BPF_ALU | BPF_SUB | BPF_K, 3), BPF_STMT(BPF_RET | BPF_A, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, cut, COUNT(cut)) == 0 && ask(s, v6, 1) == 16 && readable(s, 1000) == 1, "one that cuts");
    n = (int) read(s, buf, sizeof(buf));
    CHECK(n == all - 3, "leaves %d (%d)", all - 3, n);
    drain(s);

    // The IP header, for all of them.
    struct sock_filter net[] = {
        OWN(3),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (unsigned) SKF_NET_OFF + (v6 ? 6 : 9)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, v6 ? 58 : 1, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    CHECK(attach(s, net, COUNT(net)) == 0 && ask(s, v6, 2) == 16 && readable(s, 1000) == 1, "by the IP header's protocol");
    struct sockaddr_storage from;
    struct iovec iov = {buf, sizeof(buf)};
    struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1};
    n = (int) recvmsg(s, &msg, 0);
    CHECK(n == all && from.ss_family == (v6 ? AF_INET6 : AF_INET), "all of it, and who sent it (%d)", n);
    drain(s);

    struct sock_filter back[16];
    socklen_t len = COUNT(back);
    CHECK(getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &len) == 0 && len == COUNT(net) && memcmp(back, net, sizeof(net)) == 0,
            "SO_GET_FILTER gives it back (%u)", (unsigned) len);
    struct sock_filter none[] = {BPF_STMT(BPF_RET | BPF_K, 0)};
    int on = 1;
    CHECK(attach(s, none, 1) == 0 && ask(s, v6, 3) == 16 && readable(s, 100) == 0, "one that lets nothing in");
    CHECK(setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &on, sizeof(on)) == 0, "taken off");
    CHECK(ask(s, v6, 4) == 16 && readable(s, 1000) == 1, "they come again");
    // With no filter a raw socket gets the machine's, of any length.
    do {
        n = readable(s, 1000) == 1 ? (int) recv(s, buf, sizeof(buf), 0) : -1;
    } while (n >= 0 && (n != all || (buf[head + 4] << 8 | buf[head + 5]) != own_id));
    CHECK(n == all && buf[head + 7] == 4, "(and not the one before)");
    CHECK(setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &on, sizeof(on)) < 0 && errno == ENOENT, "none to take off (%s)", strerror(errno));
    struct sock_filter bad[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0)};
    CHECK(attach(s, bad, 1) == -EINVAL, "one that does not return is not taken");
    close(s);
}

static void every(const char *where) {
    for (int v6 = 0; v6 < 2; v6++) {
        one(where, v6, SOCK_RAW);
        one(where, v6, SOCK_DGRAM);
    }
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return;
    if (write(fd, text, strlen(text)) < 0)
        printf("%s: %s\n", path, strerror(errno));
    close(fd);
}

int main(void) {
    every("the machine's network");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        fails = 0;
        char map[64];
        unsigned uid = geteuid(), gid = getegid();
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
            printf("no private network (%s)\n", strerror(errno));
            _exit(0);
        }
        put("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        put("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %u 1", gid);
        put("/proc/self/gid_map", map);
        put("/proc/sys/net/ipv4/ping_group_range", "0 0");
        struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(ioctl(s, SIOCSIFFLAGS, &lo) == 0, "the loopback is up");
        close(s);
        usleep(100000);
        every("a private network");
        fflush(stdout);
        _exit(fails > 255 ? 255 : fails);
    }
    int status = 0;
    waitpid(child, &status, 0);
    fails += WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    printf("icmp_filter: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
