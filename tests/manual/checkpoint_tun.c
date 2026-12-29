// A tun of the machine's own network after a checkpoint and a restore: the
// descriptor still has its interface, which has its addresses, routes and rules;
// and sockets bound to its address, or to every one, are still reached by it.
// Run by checkpoint_tun.sh, which saves the machine once `ready` exists and runs
// the image.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int tun;
static void ok(const char *name, int good, const char *when) {
    printf("%s %s %s\n", good ? "OK" : "BAD", name, when);
    fflush(stdout);
}
static uint32_t sum(const uint8_t *p, int n, uint32_t s) {
    for (int i = 0; i < n; i++)
        s += i & 1 ? p[i] : (uint32_t) p[i] << 8;
    return s;
}
static void put_sum(uint8_t *at, uint32_t s) {
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    s = ~s;
    at[0] = s >> 8;
    at[1] = s;
}
// A packet from 10.11.0.2: a datagram, or a SYN, to `port` of 10.11.0.1.
static void arrive(int proto, int port) {
    uint8_t p[48] = {0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0, 10, 11, 0, 2, 10, 11, 0, 1};
    int len = proto == 17 ? 12 : 20;
    uint8_t *t = p + 20;
    p[3] = 20 + len;
    t[0] = 4000 >> 8, t[1] = 4000 & 255, t[2] = port >> 8, t[3] = port;
    if (proto == 17)
        t[5] = len, memcpy(t + 8, "ping", 4);
    else
        t[7] = 1, t[12] = 5 << 4, t[13] = 2, t[14] = 0x80;
    put_sum(p + 10, sum(p, 20, 0));
    put_sum(t + (proto == 17 ? 6 : 16), sum(t, len, sum(p + 12, 8, 0) + proto + len));
    if (write(tun, p, 20 + len) != 20 + len)
        ok("write-of-a-packet", 0, strerror(errno));
}
static int heard(int proto, uint8_t *p, int size) {
    struct pollfd f = {.fd = tun, .events = POLLIN};
    while (poll(&f, 1, 2000) > 0) {
        int n = read(tun, p, size);
        if (n > 20 && p[0] == 0x45 && p[9] == proto)
            return n;
    }
    return -1;
}
static int has(const char *command) {
    return system(command) == 0;
}
static struct sockaddr_in at(const char *addr, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, addr, &a.sin_addr);
    return a;
}
static int bound, every, every_port, server;

static void look(const char *when) {
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    ok("its-name", ioctl(tun, TUNGETIFF, &r) == 0 && strcmp(r.ifr_name, "tunsave") == 0, when);
    ok("up", has("ip addr show tunsave | grep -q 'UP'"), when);
    ok("address", has("ip addr show tunsave | grep -q 'inet 10.11.0.1/24'"), when);
    ok("address-6", has("ip addr show tunsave | grep -q 'inet6 fd0b::1/64'"), when);
    ok("mtu", has("ip link show tunsave | grep -q 'mtu 1280'"), when);
    ok("rule", has("ip rule | grep -q '^5270:.*lookup 52'"), when);
    ok("route", has("ip route show table 52 | grep -q '198.51.100.7.*tunsave'"), when);
    uint8_t p[2000];
    char b[100];
    struct { const char *name; int fd, port; } s[] = {{"bound-to-it", bound, 5000}, {"on-every-address", every, every_port}};
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in from;
        socklen_t len = sizeof(from);
        arrive(17, s[i].port);
        struct pollfd f = {.fd = s[i].fd, .events = POLLIN};
        int good = poll(&f, 1, 2000) == 1 && recvfrom(s[i].fd, b, sizeof(b), 0, (void *) &from, &len) == 4 &&
            from.sin_addr.s_addr == at("10.11.0.2", 0).sin_addr.s_addr && from.sin_port == htons(4000);
        good = good && sendto(s[i].fd, "back", 4, 0, (void *) &from, len) == 4 && heard(17, p, sizeof(p)) == 32 &&
            (p[20] << 8 | p[21]) == s[i].port && memcmp(p + 28, "back", 4) == 0;
        ok(s[i].name, good, when);
    }
    struct sockaddr_in name;
    socklen_t len = sizeof(name);
    ok("its-address", getsockname(bound, (void *) &name, &len) == 0 &&
       name.sin_addr.s_addr == at("10.11.0.1", 0).sin_addr.s_addr && name.sin_port == htons(5000), when);
    arrive(6, 880);
    ok("listener", heard(6, p, sizeof(p)) >= 40 && p[33] == 0x12, when);
    int c = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in far = at("198.51.100.7", 9);
    ok("by-the-rule", sendto(c, "x", 1, 0, (void *) &far, sizeof(far)) == 1 && heard(17, p, sizeof(p)) == 29 && p[16] == 198, when);
    close(c);
}

int main(void) {
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    tun = open("/dev/net/tun", O_RDWR);
    r.ifr_flags = IFF_TUN | IFF_NO_PI;
    strcpy(r.ifr_name, "tunsave");
    ok("TUNSETIFF", ioctl(tun, TUNSETIFF, &r) == 0, "before");
    ok("set-up", has("ip link set tunsave mtu 1280 && ip link set tunsave up && ip addr add 10.11.0.1/24 dev tunsave && "
                     "ip -6 addr add fd0b::1/64 dev tunsave && ip rule add pref 5270 lookup 52 && "
                     "ip route add 198.51.100.7/32 dev tunsave table 52"), "before");
    bound = socket(AF_INET, SOCK_DGRAM, 0);
    every = socket(AF_INET, SOCK_DGRAM, 0);
    server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = at("10.11.0.1", 5000), b = at("0.0.0.0", 0), c = at("10.11.0.1", 880);
    ok("bind", bind(bound, (void *) &a, sizeof(a)) == 0 && bind(every, (void *) &b, sizeof(b)) == 0 &&
       bind(server, (void *) &c, sizeof(c)) == 0 && listen(server, 5) == 0, "before");
    socklen_t len = sizeof(b);      // (whichever the host has free)
    getsockname(every, (void *) &b, &len);
    every_port = ntohs(b.sin_port);
    look("before");
    FILE *f = fopen("/realmnt/ready", "w");
    if (f == NULL)
        return 1;
    fputs("up\n", f);
    fclose(f);
    sleep(4);
    look("after");
    puts("DONE");
    return 0;
}
