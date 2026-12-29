// /dev/net/tun: an interface whose far end is a program.
//
// The names it takes and refuses, what each call says before there is an
// interface and after it is gone, what a write and a poll say of one that is
// down, and packets both ways. Every answer here was taken from Linux 6.12.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures, sock;

static void check(const char *what, long got, long want) {
    if (got == want)
        return;
    printf("tun_device: %s: got %ld, expected %ld\n", what, got, want);
    failures++;
}

// What a call returned, or its errno made negative.
#define CALL(e) (errno = 0, (long) (e) < 0 ? -(long) errno : 0L)
#define COUNT(e) ({ long n_ = (long) (e); n_ < 0 ? -(long) errno : n_; })

static char named[IFNAMSIZ];
static long attach(int fd, const char *name, int flags) {
    struct ifreq r = {.ifr_flags = flags};
    strncpy(r.ifr_name, name, IFNAMSIZ - 1);
    long err = CALL(ioctl(fd, TUNSETIFF, &r));
    memcpy(named, r.ifr_name, IFNAMSIZ);
    return err;
}

static int open_tun(void) {
    return open("/dev/net/tun", O_RDWR | O_NONBLOCK);
}

static int events(int fd) {
    struct pollfd p = {.fd = fd, .events = 0x7ff};
    poll(&p, 1, 0);
    return p.revents;
}

static unsigned flags_of(const char *name) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    return ioctl(sock, SIOCGIFFLAGS, &r) ? 0 : (unsigned short) r.ifr_flags;
}

static void up(const char *name, int yes) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    ioctl(sock, SIOCGIFFLAGS, &r);
    r.ifr_flags = yes ? r.ifr_flags | IFF_UP : r.ifr_flags & ~IFF_UP;
    check(yes ? "up" : "down", CALL(ioctl(sock, SIOCSIFFLAGS, &r)), 0);
}

static int hardware(const char *name) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    return ioctl(sock, SIOCGIFHWADDR, &r) ? -errno : r.ifr_hwaddr.sa_family;
}

static void set_addr(const char *name, unsigned long cmd, const char *text) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    struct sockaddr_in *in = (struct sockaddr_in *) &r.ifr_addr;
    in->sin_family = AF_INET;
    inet_pton(AF_INET, text, &in->sin_addr);
    check(text, CALL(ioctl(sock, cmd, &r)), 0);
}

int main(void) {
    int old = open_tun();
    if (old < 0) {
        printf("tun_device: SKIP (no /dev/net/tun: %s)\n", strerror(errno));
        return 77;
    }
    if (unshare(getuid() ? CLONE_NEWUSER | CLONE_NEWNET : CLONE_NEWNET) != 0) {
        printf("tun_device: SKIP (no private network: %s)\n", strerror(errno));
        return 77;
    }
    // Linux looks for a router by each IPv6 interface that comes up, and those
    // packets would be in among the ones looked for here. (AOK does not, and has
    // no such file.)
    int quiet = open("/proc/sys/net/ipv6/conf/default/disable_ipv6", O_WRONLY);
    if (quiet >= 0) {
        if (write(quiet, "1", 1) != 1)
            perror("tun_device: note: disable_ipv6");
        close(quiet);
    }
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    int f = open_tun(), g = open_tun();
    unsigned char b[2000] = {0};
    unsigned v = 0;

    // Before there is an interface.
    check("features", CALL(ioctl(f, TUNGETFEATURES, &v)), 0);
    check("read without one", COUNT(read(f, b, 100)), -EBADFD);
    check("write without one", COUNT(write(f, b, 100)), -EBADFD);
    check("ask its name without one", CALL(ioctl(f, TUNGETIFF, &(struct ifreq) {0})), -EBADFD);
    check("poll without one", events(f), POLLERR);

    // Names.
    check("neither tun nor tap", attach(f, "", IFF_NO_PI), -EINVAL);
    check("a name with a slash", attach(f, "a/b", IFF_TUN), -EINVAL);
    check("a name with a space", attach(f, "a b", IFF_TUN), -EINVAL);
    check("a name with another pattern", attach(f, "x%s", IFF_TUN), -EINVAL);
    check("lo", attach(f, "lo", IFF_TUN), -EINVAL);
    check("a tun", attach(f, "", IFF_TUN | IFF_NO_PI), 0);
    check("which is tun0", strcmp(named, "tun0"), 0);
    check("another on it", attach(f, "other", IFF_TUN), -EEXIST);
    check("a tap by a tun's name", attach(g, "tun0", IFF_TAP | IFF_NO_PI), -EINVAL);
    check("one that is held", attach(g, "tun0", IFF_TUN | IFF_NO_PI), -EBUSY);
    check("a tap by a pattern", attach(g, "zz%d", IFF_TAP | IFF_NO_PI), 0);
    check("which is zz0", strcmp(named, "zz0"), 0);
    check("tun flags", flags_of("tun0"), IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP);
    check("tap flags", flags_of("zz0"), IFF_BROADCAST | IFF_MULTICAST);
    check("tun hardware", hardware("tun0"), 65534);
    check("tap hardware", hardware("zz0"), ARPHRD_ETHER);

    // While it is down.
    b[0] = 0x45;
    check("poll while down", events(f), 0);
    check("write while down", COUNT(write(f, b, 20)), -EIO);
    check("no packet while down", COUNT(write(f, "\x15", 1)), -EINVAL);
    check("a frame too short", COUNT(write(g, b, 13)), -EINVAL);

    // Up, and packets both ways.
    up("tun0", 1);
    check("up with its program there", flags_of("tun0"),
          IFF_UP | IFF_RUNNING | IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP);
    check("poll while up", events(f), POLLOUT | POLLWRNORM);
    check("write", COUNT(write(f, b, 20)), 20);
    check("nothing to read", COUNT(read(f, b, 100)), -EAGAIN);
    set_addr("tun0", SIOCSIFADDR, "10.9.0.1");
    set_addr("tun0", SIOCSIFNETMASK, "255.255.255.0");
    while (read(f, b, sizeof(b)) > 0)
        ;   // (what the interface says of itself)
    struct sockaddr_in d = {.sin_family = AF_INET, .sin_port = htons(53)};
    inet_pton(AF_INET, "10.9.0.2", &d.sin_addr);
    check("send into it", COUNT(sendto(sock, "hello", 5, 0, (void *) &d, sizeof(d))), 5);
    check("poll with a packet", events(f), POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
    memset(b, 0, sizeof(b));
    check("the packet", COUNT(read(f, b, sizeof(b))), 33);
    check("is UDP over IPv4", b[0] == 0x45 && b[9] == 17, 1);
    check("from the interface's address", memcmp(b + 12, "\x0a\x09\x00\x01", 4), 0);
    check("to where it was sent", memcmp(b + 16, "\x0a\x09\x00\x02", 4), 0);
    check("port 53", b[22] << 8 | b[23], 53);
    check("with the data", memcmp(b + 28, "hello", 5), 0);

    // The answer, from the far end: the same with its ends changed about.
    unsigned char r[33];
    memcpy(r, b, sizeof(r));
    memcpy(r + 12, b + 16, 4), memcpy(r + 16, b + 12, 4);
    memcpy(r + 20, b + 22, 2), memcpy(r + 22, b + 20, 2);
    memcpy(r + 28, "HELLO", 5);
    r[26] = r[27] = 0;      // no UDP checksum; the IPv4 one is the same sum
    check("write the answer", COUNT(write(f, r, sizeof(r))), (long) sizeof(r));
    struct pollfd p = {.fd = sock, .events = POLLIN};
    check("the socket has it", poll(&p, 1, 2000), 1);
    struct sockaddr_in from = {0};
    socklen_t len = sizeof(from);
    memset(b, 0, sizeof(b));
    check("five bytes", COUNT(recvfrom(sock, b, sizeof(b), MSG_DONTWAIT, (void *) &from, &len)), 5);
    check("of the answer", memcmp(b, "HELLO", 5), 0);
    check("from the far end", from.sin_addr.s_addr == d.sin_addr.s_addr && from.sin_port == d.sin_port, 1);

    // A read cuts a packet short and drops the rest; down drops none that waits.
    sendto(sock, "hello", 5, 0, (void *) &d, sizeof(d));
    check("a short read", COUNT(read(f, b, 8)), 8);
    check("and no more of it", COUNT(read(f, b, 8)), -EAGAIN);
    sendto(sock, "hello", 5, 0, (void *) &d, sizeof(d));
    up("tun0", 0);
    check("down has no route", COUNT(sendto(sock, "hello", 5, 0, (void *) &d, sizeof(d))), -ENETUNREACH);
    check("poll while down with a packet", events(f), POLLIN | POLLRDNORM);
    check("which is there to read", COUNT(read(f, b, 100)), 33);
    check("and no other", COUNT(read(f, b, 100)), -EAGAIN);
    up("tun0", 1);

    // It goes with its program, unless it is to stay.
    close(g);
    check("the tap went", if_nametoindex("zz0"), 0);
    check("keep it", CALL(ioctl(f, TUNSETPERSIST, 1)), 0);
    close(f);
    check("it stays", if_nametoindex("tun0") != 0, 1);
    f = open_tun();
    check("take it up again", attach(f, "tun0", IFF_TUN | IFF_NO_PI), 0);
    // What it could take of a packet left half done. (0x20 and 0x40 are 6.2's.)
    check("offloads: none", CALL(ioctl(f, TUNSETOFFLOAD, 0)), 0);
    check("checksums", CALL(ioctl(f, TUNSETOFFLOAD, 1)), 0);
    check("TCP segments", CALL(ioctl(f, TUNSETOFFLOAD, 1 | 2 | 4)), 0);
    check("TCP segments without checksums", CALL(ioctl(f, TUNSETOFFLOAD, 2)), -EINVAL);
    check("ECN without TCP segments", CALL(ioctl(f, TUNSETOFFLOAD, 1 | 8)), -EINVAL);
    check("all", CALL(ioctl(f, TUNSETOFFLOAD, 0x1f)), 0);
    check("one there is not", CALL(ioctl(f, TUNSETOFFLOAD, 1 | 0x1000)), -EINVAL);
    check("keep it no more", CALL(ioctl(f, TUNSETPERSIST, 0)), 0);
    close(f);
    check("now it went", if_nametoindex("tun0"), 0);

    printf("tun_device: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
