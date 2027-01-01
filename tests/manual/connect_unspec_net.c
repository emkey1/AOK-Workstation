// connect(2) with AF_UNSPEC on a TCP connection of a private network's: connect_unspec.c's
// ways again, over the loopback there, across a bridge from one container to another, from
// a container to the machine and back, and through a tun. And one that is still being made.
//
// "R" has a bridge with 10.99.0.1 (as root it is the machine's own network); A (10.99.0.2)
// and B (10.99.0.3) are on it, and each has a tun (10.5.0.1 and 10.5.0.2) whose packets a
// thread here carries to the other. Written against Linux 6.12.
#define main connect_unspec_main
#include "connect_unspec.c"
#undef main
#define main net_multicast_main
#define peer net_multicast_peer
#include "net_multicast.c"
#undef main
#undef peer
#undef NAME
#define NAME "connect_unspec_net"
#include <linux/if_tun.h>
#include <pthread.h>
#include <sys/ioctl.h>

static int link_del(const char *name) {
    struct req r;
    req_init(&r, RTM_DELLINK, 0, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    return nl_call(&r);
}

static int tun_fd[2];
static _Atomic bool carrying = true;

static void *carry(void *unused) {
    (void) unused;
    for (;;) {
        struct pollfd p[2] = {{tun_fd[0], POLLIN, 0}, {tun_fd[1], POLLIN, 0}};
        poll(p, 2, 1000);
        for (int i = 0; i < 2; i++) {
            char packet[2048];
            ssize_t n = p[i].revents & POLLIN ? read(tun_fd[i], packet, sizeof(packet)) : 0;
            if (n > 0 && carrying)
                (void) !write(tun_fd[!i], packet, (size_t) n);
        }
    }
    return NULL;
}

static int tun_make(const char *ip) {
    struct ifreq req = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    strcpy(req.ifr_name, "tun5");
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0 || ioctl(fd, TUNSETIFF, &req) < 0)
        return -1;
    MUST(addr_add("tun5", ip, 24) == 0 && link_up("tun5") == 0, "a tun");
    return fd;
}

static void in_a(void) { enter(A); }
static void in_b(void) { enter(B); }
static void in_r(void) { enter(R); }

static void between(const char *what, void (*client)(void), const char *from, void (*server)(void), const char *to) {
    where = what, at_client = client, client_ip = from, at_server = server, server_ip = to;
    tcp_again();
}

struct waits { int fd, err; struct sockaddr_in to; };
static void *connects(void *arg) {
    struct waits *w = arg;
    w->err = E(connect(w->fd, (void *) &w->to, sizeof(w->to)));
    return NULL;
}

// Nobody answers: the connection is still being made when it is let go of.
static void half_made(void) {
    enter(B);
    struct sockaddr_in at;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    test_check_eq("half made: listen", at_ip(listener, &at, "10.5.0.2") | listen(listener, 4), 0);
    enter(A);
    carrying = false;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    test_check_eq("half made: connect", E(connect(s, (void *) &at, sizeof(at))), EINPROGRESS);
    test_check_eq("half made: poll", looks(s), 0);
    test_check_eq("half made: let go", let_go(s), 0);
    test_check_eq("half made: then poll", looks(s), POLLOUT | POLLHUP | POLLERR);
    test_check_eq("half made: SO_ERROR", so_error(s), ECONNRESET);
    test_check_eq("half made: SO_ERROR again", so_error(s), 0);
    carrying = true;
    test_check_eq("half made: connect again", E(connect(s, (void *) &at, sizeof(at))), EINPROGRESS);
    struct pollfd p = {s, POLLOUT, 0};
    poll(&p, 1, 5000);
    test_check_eq("half made: which is made", so_error(s), 0);
    test_check_eq("half made: its peer", peer(s), 0);
    close(s);
    // With a thread that waits for it.
    carrying = false;
    struct waits w = {socket(AF_INET, SOCK_STREAM, 0), -1, at};
    pthread_t t;
    pthread_create(&t, NULL, connects, &w);
    usleep(200000);
    test_check_eq("waited for: let go", let_go(w.fd), 0);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 5;
    test_check_eq("waited for: it returns", pthread_timedjoin_np(t, NULL, &until), 0);
    test_check_eq("waited for: with", w.err, EPIPE);
    test_check_eq("waited for: SO_ERROR", so_error(w.fd), ECONNRESET);
    carrying = true;
    test_check_eq("waited for: connect again", E(connect(w.fd, (void *) &at, sizeof(at))), 0);
    close(w.fd);
    close(listener);
    enter(R);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0 && unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf(NAME ": SKIP no network namespace (%s)\n", strerror(errno));
        return 77;
    }
    MUST((ns_fd[R] = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0, "the router's");
    ns_make(A), ns_make(B);
    (void) link_up("lo");
    (void) link_del("brcu");
    MUST(link_add_kind("brcu", "bridge") == 0 && link_up("brcu") == 0 && addr_add("brcu", "10.99.0.1", 24) == 0, "the bridge");
    for (int ns = A; ns <= B; ns++) {
        const char *name = ns == A ? "vcua" : "vcub", *ip = ns == A ? "10.99.0.2" : "10.99.0.3";
        MUST(veth_add(name, "eth0", ns_pid[ns]) == 0 && link_master(name, "brcu") == 0 && link_up(name) == 0, "a veth");
        enter(ns);
        MUST(link_up("lo") == 0 && link_up("eth0") == 0 && addr_add("eth0", ip, 24) == 0, "its end there");
        tun_fd[ns - A] = tun_make(ns == A ? "10.5.0.1" : "10.5.0.2");
        enter(R);
    }
    usleep(300000);
    between("loopback", in_a, "127.0.0.1", in_a, "127.0.0.1");
    between("neighbours", in_a, "10.99.0.2", in_b, "10.99.0.3");
    between("to the machine", in_a, "10.99.0.2", in_r, "10.99.0.1");
    between("from the machine", in_r, "10.99.0.1", in_a, "10.99.0.2");
    if (tun_fd[0] >= 0 && tun_fd[1] >= 0) {
        pthread_t t;
        pthread_create(&t, NULL, carry, NULL);
        between("through a tun", in_a, "10.5.0.1", in_b, "10.5.0.2");
        half_made();
    } else {
        printf("(no /dev/net/tun: %s)\n", strerror(errno));
    }
    enter(R);
    (void) link_del("brcu");
    return finish_suite(NAME);
}
