// The loopback interface is "lo", whichever way a program asks.
//
// AOK showed guests Darwin's name for it, "lo0", so `ip addr show lo` said the
// device does not exist and a program that binds to "lo" got ENODEV. Every
// place that gives an interface a name, or takes one, has to agree: the
// SIOCGIF* ioctls, netlink (getifaddrs, if_nameindex), SO_BINDTODEVICE,
// /proc/net and /sys/class/net. "lo0" is then the name of nothing.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "test_common.h"

static void ck_name(const char *what, const char *got) {
    test_check(strcmp(got, "lo") == 0, "%s: got \"%s\", want \"lo\"", what, got);
}

static struct ifreq named(const char *name) {
    struct ifreq req;
    memset(&req, 0, sizeof(req));
    strncpy(req.ifr_name, name, sizeof(req.ifr_name) - 1);
    return req;
}

// 0 or an errno, with the answer in *req.
static int ask(int fd, unsigned long cmd, struct ifreq *req) {
    return ioctl(fd, cmd, req) == 0 ? 0 : errno;
}

static void check_ioctls(int fd) {
    struct ifreq req = named("lo");
    test_check_eq("SIOCGIFINDEX lo", ask(fd, SIOCGIFINDEX, &req), 0);
    int index = req.ifr_ifindex;
    test_check_eq("  is what if_nametoindex says", index, (long) if_nametoindex("lo"));

    memset(&req, 0, sizeof(req));
    req.ifr_ifindex = index;
    test_check_eq("SIOCGIFNAME of that index", ask(fd, SIOCGIFNAME, &req), 0);
    ck_name("  is lo", req.ifr_name);
    memset(&req, 0, sizeof(req));
    req.ifr_ifindex = 1000000;
    test_check_eq("SIOCGIFNAME of no interface", ask(fd, SIOCGIFNAME, &req), ENODEV);

    req = named("lo");
    test_check_eq("SIOCGIFFLAGS lo", ask(fd, SIOCGIFFLAGS, &req), 0);
    test_check_eq("  up, and a loopback", req.ifr_flags & (IFF_UP | IFF_LOOPBACK), IFF_UP | IFF_LOOPBACK);
    req = named("lo");
    test_check_eq("SIOCGIFADDR lo", ask(fd, SIOCGIFADDR, &req), 0);
    test_check_eq("  is 127.0.0.1", (long) ntohl(((struct sockaddr_in *) &req.ifr_addr)->sin_addr.s_addr),
       INADDR_LOOPBACK);
    req = named("lo");
    test_check_eq("SIOCGIFHWADDR lo", ask(fd, SIOCGIFHWADDR, &req), 0);
    test_check_eq("  is a loopback's", req.ifr_hwaddr.sa_family, 772);
    req = named("lo");
    test_check_eq("SIOCGIFMTU lo", ask(fd, SIOCGIFMTU, &req), 0);
    req = named("lo");
    test_check_eq("SIOCGIFTXQLEN lo", ask(fd, SIOCGIFTXQLEN, &req), 0);

    static const struct { const char *name; unsigned long cmd; } asks[] = {
        {"SIOCGIFINDEX lo0", SIOCGIFINDEX}, {"SIOCGIFFLAGS lo0", SIOCGIFFLAGS},
        {"SIOCGIFADDR lo0", SIOCGIFADDR}, {"SIOCGIFMTU lo0", SIOCGIFMTU},
    };
    for (unsigned i = 0; i < sizeof(asks) / sizeof(asks[0]); i++) {
        req = named("lo0");
        test_check_eq(asks[i].name, ask(fd, asks[i].cmd, &req), ENODEV);
    }

    struct ifreq list[64];
    struct ifconf conf = {.ifc_len = sizeof(list), .ifc_req = list};
    test_check_eq("SIOCGIFCONF", ioctl(fd, SIOCGIFCONF, &conf) == 0 ? 0 : errno, 0);
    int lo = 0, lo0 = 0;
    for (int i = 0; i < conf.ifc_len / (int) sizeof(list[0]); i++) {
        lo += strcmp(list[i].ifr_name, "lo") == 0;
        lo0 += strcmp(list[i].ifr_name, "lo0") == 0;
    }
    test_check_eq("  lists lo", lo > 0, 1);
    test_check_eq("  and no lo0", lo0, 0);
}

static void check_netlink(void) {
    test_check_eq("if_nametoindex(lo0)", (long) if_nametoindex("lo0"), 0);
    char name[IF_NAMESIZE] = "";
    test_check_eq("if_indextoname of lo's index", if_indextoname(if_nametoindex("lo"), name) != NULL, 1);
    ck_name("  is lo", name);

    struct ifaddrs *addrs;
    test_check_eq("getifaddrs", getifaddrs(&addrs), 0);
    int v4 = 0, lo0 = 0;
    for (struct ifaddrs *a = addrs; a != NULL; a = a->ifa_next) {
        lo0 += strcmp(a->ifa_name, "lo0") == 0;
        if (a->ifa_addr != NULL && a->ifa_addr->sa_family == AF_INET && strcmp(a->ifa_name, "lo") == 0)
            v4 += ((struct sockaddr_in *) a->ifa_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    }
    freeifaddrs(addrs);
    test_check_eq("  has 127.0.0.1 on lo", v4, 1);
    test_check_eq("  and no lo0", lo0, 0);

    struct if_nameindex *list = if_nameindex();
    test_check_eq("if_nameindex", list != NULL, 1);
    int lo = 0;
    lo0 = 0;
    for (int i = 0; list != NULL && list[i].if_index != 0; i++) {
        lo += strcmp(list[i].if_name, "lo") == 0;
        lo0 += strcmp(list[i].if_name, "lo0") == 0;
    }
    if (list != NULL)
        if_freenameindex(list);
    test_check_eq("  has lo once", lo, 1);
    test_check_eq("  and no lo0", lo0, 0);
}

static void check_bind(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    test_check_eq("SO_BINDTODEVICE lo0", setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo0", 4) == 0 ? 0 : errno, ENODEV);
    test_check_eq("SO_BINDTODEVICE lo", setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) == 0 ? 0 : errno, 0);
    char name[IFNAMSIZ] = "";
    socklen_t len = sizeof(name);
    test_check_eq("  read back", getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, &len), 0);
    ck_name("  is lo", name);
    // And it is the loopback the socket is bound to: 127.0.0.1 is reached.
    int to = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    len = sizeof(addr);
    test_check_eq("  a receiver on 127.0.0.1", bind(to, (struct sockaddr *) &addr, sizeof(addr)) == 0 &&
       getsockname(to, (struct sockaddr *) &addr, &len) == 0, 1);
    test_check_eq("  is sent to", (long) sendto(fd, "x", 1, 0, (struct sockaddr *) &addr, sizeof(addr)), 1);
    char c = 0;
    struct timeval wait = {.tv_sec = 10};
    setsockopt(to, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
    test_check_eq("  and gets it", (long) recv(to, &c, 1, 0), 1);
    close(to);
    close(fd);
}

// How many lines of `path` have `name` as a word: 0 or more, -1 if unreadable.
static int lines_naming(const char *path, const char *name) {
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -1;
    char line[512];
    int n = 0;
    while (fgets(line, sizeof(line), f) != NULL)
        for (char *word = strtok(line, " \t\n:"); word != NULL; word = strtok(NULL, " \t\n:"))
            if (strcmp(word, name) == 0) {
                n++;
                break;
            }
    fclose(f);
    return n;
}

static void check_files(void) {
    test_check_eq("/proc/net/dev has lo", lines_naming("/proc/net/dev", "lo"), 1);
    test_check_eq("  and no lo0", lines_naming("/proc/net/dev", "lo0"), 0);
    test_check_eq("/proc/net/route has no lo0", lines_naming("/proc/net/route", "lo0") > 0, 0);
    test_check_eq("/proc/net/if_inet6 has no lo0", lines_naming("/proc/net/if_inet6", "lo0") > 0, 0);
    struct stat st;
    test_check_eq("/sys/class/net/lo", stat("/sys/class/net/lo/", &st) == 0 ? 0 : errno, 0);
    test_check_eq("/sys/class/net/lo0", stat("/sys/class/net/lo0", &st) == 0 ? 0 : errno, ENOENT);
    static const char *const indexes[] = {"/sys/class/net/lo/ifindex", "/sys/class/net/lo/iflink"};
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(indexes[i], "r");
        int index = 0;
        test_check_eq(indexes[i], f != NULL && fscanf(f, "%d", &index) == 1, 1);
        if (f != NULL)
            fclose(f);
        test_check_eq("  is lo's", index, (long) if_nametoindex("lo"));
    }
    test_check_eq("/sys/class/net/lo/tx_queue_len", stat("/sys/class/net/lo/tx_queue_len", &st) == 0 ? 0 : errno, 0);
    test_check_eq("/sys/class/net/lo/uevent names it", lines_naming("/sys/class/net/lo/uevent", "INTERFACE=lo"), 1);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    test_check_eq("socket", fd >= 0, 1);
    check_ioctls(fd);
    close(fd);
    check_netlink();
    check_bind();
    check_files();
    return finish_suite("interface_names");
}
