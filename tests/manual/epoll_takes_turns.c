// epoll_wait with room for a few of many ready files goes round all of them.
//
// A level-triggered file that has been reported goes to the end of the line, so
// each of n ready files is reported once in every n reports. AOK began at the same
// file every time, and with more of them ready than the array holds, the last ones
// were never reported at all: a server with a small array and many busy clients
// served the first few only.
//
// Build: gcc -O2 -o epoll_takes_turns epoll_takes_turns.c
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

enum { FILES = 13, ROOM = 4, ROUNDS = 6 };
static int failures;

static int pipe_end(int ends[2]) { return pipe(ends); }
static int socket_end(int ends[2]) { return socketpair(AF_UNIX, SOCK_STREAM, 0, ends); }
static int eventfd_end(int ends[2]) {
    ends[0] = eventfd(0, 0);
    ends[1] = dup(ends[0]);
    return ends[0] < 0 || ends[1] < 0 ? -1 : 0;
}

static void check(const char *what, int (*make)(int[2]), unsigned extra) {
    int ends[FILES][2], quiet[2], epfd = epoll_create1(0);
    for (int i = 0; i < FILES; i++) {
        // One that is not ready stands in between.
        if (i == 5 && make(quiet) == 0)
            epoll_ctl(epfd, EPOLL_CTL_ADD, quiet[0], &(struct epoll_event) {.events = EPOLLIN, .data.u32 = 99});
        if (make(ends[i]) != 0 || write(ends[i][1], "\1\0\0\0\0\0\0\0", 8) != 8 ||
                epoll_ctl(epfd, EPOLL_CTL_ADD, ends[i][0],
                        &(struct epoll_event) {.events = EPOLLIN | extra, .data.u32 = (unsigned) i}) != 0) {
            perror(what);
            failures++;
            return;
        }
    }
    int seen[FILES] = {0}, total = extra & EPOLLET ? FILES : FILES * ROUNDS;
    struct epoll_event got[ROOM];
    for (int reports = 0; reports < total;) {
        int want = total - reports < ROOM ? total - reports : ROOM;
        int n = epoll_wait(epfd, got, want, 1000);
        if (n != want) {
            printf("  FAIL: %s: %d reported at once, not %d\n", what, n, want);
            failures++;
            break;
        }
        for (int i = 0; i < n; i++) {
            if (got[i].data.u32 >= FILES) {
                printf("  FAIL: %s: the quiet one was reported\n", what);
                failures++;
            } else {
                seen[got[i].data.u32]++;
            }
        }
        reports += n;
    }
    for (int i = 0; i < FILES; i++)
        if (seen[i] != total / FILES) {
            printf("  FAIL: %s: file %d was reported %d times, not %d\n", what, i, seen[i], total / FILES);
            failures++;
        }
    if ((extra & EPOLLET) && epoll_wait(epfd, got, ROOM, 0) != 0) {
        printf("  FAIL: %s: reported again with nothing new\n", what);
        failures++;
    }
    for (int i = 0; i < FILES; i++) {
        close(ends[i][0]);
        close(ends[i][1]);
    }
    close(quiet[0]);
    close(quiet[1]);
    close(epfd);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(60);
    check("pipes", pipe_end, 0);
    check("sockets", socket_end, 0);
    check("eventfds", eventfd_end, 0);
    check("pipes, EPOLLET", pipe_end, EPOLLET);
    check("sockets, EPOLLET", socket_end, EPOLLET);
    printf("epoll_takes_turns: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
