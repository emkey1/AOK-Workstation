// A connection that failed says why: poll, select and epoll report it, and
// SO_ERROR then has the reason.
//
// AOK's poll asks the host about the write direction by sending nothing, and
// a Linux host answers that with the pending error and forgets it. The error
// was dropped, SO_ERROR said 0, and the program took the connection for made:
// Darling's curl, whose IPv6 attempt had no route, sent its request into it
// ("Send failure: Broken pipe").
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test_common.h"

#define TRIES 20

static const char *const ways[] = {"poll", "select", "epoll"};

// A port nothing listens on: one bound and let go.
static int free_port(int v6) {
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 b = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr *at = v6 ? (struct sockaddr *) &b : (struct sockaddr *) &a;
    socklen_t len = v6 ? sizeof(b) : sizeof(a);
    int port = -1;
    if (fd >= 0 && bind(fd, at, len) == 0 && getsockname(fd, at, &len) == 0)
        port = ntohs(v6 ? b.sin6_port : a.sin_port);
    if (fd >= 0)
        close(fd);
    return port;
}

static int wait_writable(int fd, int way) {
    if (way == 0) {
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        return poll(&p, 1, 5000) == 1 && (p.revents & POLLERR);
    }
    if (way == 1) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(fd, &set);
        struct timeval limit = {.tv_sec = 5};
        return select(fd + 1, NULL, &set, NULL, &limit) == 1;
    }
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLOUT};
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    int ok = epoll_wait(ep, &ev, 1, 5000) == 1 && (ev.events & EPOLLERR);
    close(ep);
    return ok;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    for (int v6 = 0; v6 < 2; v6++) {
        int port = free_port(v6);
        if (port < 0) {
            test_log_if(1, "no IPv%d here\n", v6 ? 6 : 4);
            continue;
        }
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        struct sockaddr_in6 b = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        for (int way = 0; way < 3; way++) {
            int lost = 0, unseen = 0, other = 0;
            for (int i = 0; i < TRIES; i++) {
                int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                int r = v6 ? connect(fd, (struct sockaddr *) &b, sizeof(b)) : connect(fd, (struct sockaddr *) &a, sizeof(a));
                if (r == -1 && errno == EINPROGRESS) {
                    unseen += !wait_writable(fd, way);
                    int error = 0;
                    socklen_t len = sizeof(error);
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
                    lost += error == 0;
                    other += error != 0 && error != ECONNREFUSED;
                } else if (r != -1 || errno != ECONNREFUSED) {
                    other++;
                }
                close(fd);
            }
            if (lost || unseen || other) {
                printf("FAIL: IPv%d, %s: of %d refused, %d with no SO_ERROR, %d not reported, %d another error\n",
                        v6 ? 6 : 4, ways[way], TRIES, lost, unseen, other);
                failures_total++;
            }
        }
    }
    return finish_suite("connect_refused_error");
}
