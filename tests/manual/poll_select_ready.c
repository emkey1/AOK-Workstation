// poll and select where something is ready at once, which are answered without
// getting ready to wait: every entry reported, those that are not ready left
// clear, a closed descriptor, one named twice, a negative one. And the same
// ones where nothing is, which wait their time.
//
// Checked on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, ...) do { if (!(ok)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void *write_soon(void *arg) {
    usleep(100000);
    if (write(*(int *) arg, "x", 1) != 1)
        failures++;
    return NULL;
}

int main(void) {
    alarm(60);
    int full[2], empty[2], sock[2], gone[2];
    if (pipe(full) || pipe(empty) || pipe(gone) || socketpair(AF_UNIX, SOCK_STREAM, 0, sock)) {
        perror("pipe");
        return 1;
    }
    if (write(full[1], "abc", 3) != 3)
        return 1;
    close(gone[1]);
    int closed = dup(full[0]);
    close(closed);

    struct pollfd p[] = {
        {empty[0], POLLIN, 0x7f}, {full[0], POLLIN, 0}, {-1, POLLIN, 0x7f}, {closed, POLLIN, 0},
        {full[0], POLLPRI, 0x7f}, {full[0], POLLIN | POLLRDNORM, 0}, {empty[1], POLLOUT, 0},
        {gone[0], 0, 0}, {sock[0], POLLIN | POLLOUT, 0}, {sock[1], POLLIN, 0x7f},
    };
    double t = now();
    int n = poll(p, 10, -1);
    CHECK(n == 6, "poll answered %d", n);
    short want[] = {0, POLLIN, 0, POLLNVAL, 0, POLLIN | POLLRDNORM, POLLOUT, POLLHUP, POLLOUT, 0};
    for (int i = 0; i < 10; i++)
        CHECK(p[i].revents == want[i], "entry %d: %#x, not %#x", i, p[i].revents, want[i]);
    CHECK(now() - t < 5, "poll waited");

    // Only a closed one: still at once.
    struct pollfd q[] = {{closed, POLLIN, 0}, {empty[0], POLLIN, 0x7f}};
    n = poll(q, 2, -1);
    CHECK(n == 1 && q[0].revents == POLLNVAL && q[1].revents == 0, "closed: %d %#x %#x", n, q[0].revents, q[1].revents);

    // Nothing ready: the time passes, and revents are cleared.
    struct pollfd r[] = {{empty[0], POLLIN, 0x7f}, {-5, POLLIN, 0x7f}, {empty[0], POLLIN, 0x7f}};
    t = now();
    n = poll(r, 3, 120);
    double took = now() - t;
    CHECK(n == 0 && r[0].revents == 0 && r[1].revents == 0 && r[2].revents == 0, "quiet: %d %#x %#x %#x", n, r[0].revents, r[1].revents, r[2].revents);
    CHECK(took >= 0.115, "quiet poll took %.3f s", took);
    t = now();
    n = poll(r, 3, 0);
    CHECK(n == 0 && now() - t < 1, "zero timeout: %d", n);

    // Ready only once it waits, named twice.
    pthread_t th;
    pthread_create(&th, NULL, write_soon, &empty[1]);
    n = poll(r, 3, -1);
    CHECK(n == 2 && r[0].revents == POLLIN && r[2].revents == POLLIN, "later: %d %#x %#x", n, r[0].revents, r[2].revents);
    pthread_join(th, NULL);
    char c;
    if (read(empty[0], &c, 1) != 1)
        return 1;

    // select: three sets, and only what was asked of what is ready.
    fd_set rd, wr, ex;
    FD_ZERO(&rd); FD_ZERO(&wr); FD_ZERO(&ex);
    FD_SET(empty[0], &rd); FD_SET(full[0], &rd); FD_SET(sock[0], &rd); FD_SET(gone[0], &rd);
    FD_SET(sock[0], &wr); FD_SET(empty[1], &wr);
    FD_SET(full[0], &ex); FD_SET(sock[0], &ex);
    int top = 0, all[] = {empty[0], empty[1], full[0], sock[0], gone[0]};
    for (int i = 0; i < 5; i++)
        if (all[i] > top)
            top = all[i];
    n = select(top + 1, &rd, &wr, &ex, NULL);
    CHECK(n == 4, "select answered %d", n);
    CHECK(!FD_ISSET(empty[0], &rd) && FD_ISSET(full[0], &rd) && !FD_ISSET(sock[0], &rd) && FD_ISSET(gone[0], &rd), "read set");
    CHECK(FD_ISSET(sock[0], &wr) && FD_ISSET(empty[1], &wr), "write set");
    CHECK(!FD_ISSET(full[0], &ex) && !FD_ISSET(sock[0], &ex), "exception set");

    FD_ZERO(&rd);
    FD_SET(empty[0], &rd);
    struct timeval tv = {0, 120000};
    t = now();
    n = select(empty[0] + 1, &rd, NULL, NULL, &tv);
    took = now() - t;
    CHECK(n == 0 && !FD_ISSET(empty[0], &rd) && took >= 0.115, "quiet select: %d, %.3f s", n, took);
    FD_SET(empty[0], &rd);
    pthread_create(&th, NULL, write_soon, &empty[1]);
    n = select(empty[0] + 1, &rd, NULL, NULL, NULL);
    CHECK(n == 1 && FD_ISSET(empty[0], &rd), "later select: %d", n);
    pthread_join(th, NULL);
    FD_ZERO(&rd);
    FD_SET(closed, &rd);
    FD_SET(full[0], &rd);
    n = select((closed > full[0] ? closed : full[0]) + 1, &rd, NULL, NULL, NULL);
    CHECK(n == -1 && errno == EBADF, "select on a closed one: %d", n);

    if (failures != 0) {
        printf("poll_select_ready: FAIL (%d)\n", failures);
        return 1;
    }
    printf("poll_select_ready: PASS\n");
    return 0;
}
