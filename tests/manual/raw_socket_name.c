// getsockname on a raw socket: the port is the protocol, before a bind, after
// one that named another, and after a connect, which also fills in the address.
//
// AOK said port 0, or the one a bind had named. Answers from Linux 6.18. Needs
// root, or CAP_NET_RAW.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

static void name_is(const char *what, int s, const char *want) {
    struct sockaddr_storage name;
    socklen_t len = sizeof(name);
    char text[64] = "", got[96];
    if (getsockname(s, (struct sockaddr *) &name, &len) != 0) {
        snprintf(got, sizeof(got), "%s", strerror(errno));
    } else {
        const struct sockaddr_in *in = (const struct sockaddr_in *) &name;
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) &name;
        inet_ntop(name.ss_family, name.ss_family == AF_INET ? (const void *) &in->sin_addr : (const void *) &in6->sin6_addr,
                text, sizeof(text));
        snprintf(got, sizeof(got), "%s %u", text, ntohs(in->sin_port));
    }
    if (strcmp(got, want) != 0) {
        printf("raw_socket_name: %s: got \"%s\", expected \"%s\"\n", what, got, want);
        failures++;
    }
}

static void run(int family, int protocol, const char *any, const char *loopback) {
    struct sockaddr_storage to;
    memset(&to, 0, sizeof(to));
    to.ss_family = family;
    ((struct sockaddr_in *) &to)->sin_port = htons(77);
    socklen_t len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (family == AF_INET)
        ((struct sockaddr_in *) &to)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else
        ((struct sockaddr_in6 *) &to)->sin6_addr = in6addr_loopback;
    char what[64];
    for (int how = 0; how < 3; how++) {
        int s = socket(family, SOCK_RAW, protocol);
        if (s < 0) {
            printf("raw_socket_name: protocol %d: %s\n", protocol, strerror(errno));
            failures++;
            return;
        }
        int err = how == 1 ? bind(s, (struct sockaddr *) &to, len) : how == 2 ? connect(s, (struct sockaddr *) &to, len) : 0;
        snprintf(what, sizeof(what), "protocol %d, %s", protocol, how == 0 ? "fresh" : how == 1 ? "bound" : "connected");
        if (err != 0) {
            printf("raw_socket_name: %s: %s\n", what, strerror(errno));
            failures++;
        } else {
            name_is(what, s, how == 0 ? any : loopback);
        }
        close(s);
    }
}

int main(void) {
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0 && errno == EPERM) {
        printf("raw_socket_name: SKIP (needs root)\n");
        return 0;
    }
    close(s);
    run(AF_INET, IPPROTO_ICMP, "0.0.0.0 1", "127.0.0.1 1");
    run(AF_INET, IPPROTO_UDP, "0.0.0.0 17", "127.0.0.1 17");
    run(AF_INET6, IPPROTO_ICMPV6, ":: 58", "::1 58");

    if (failures != 0) {
        printf("raw_socket_name: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("raw_socket_name: PASS\n");
    return 0;
}
