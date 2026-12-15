// Processes that open the same unused terminal at the same moment must all
// get the SAME terminal.
//
// A tty is created by its first open. In the app the console driver's init
// hook let go of ttys_lock to hop to the main thread, and tty_get stored the
// new tty in its slot only after the hook came back -- so a second open that
// arrived in between found the slot still empty and made a second tty for the
// same device. Each opener then held a different terminal, the slot kept
// whichever was stored last, and the app's Terminal object pointed at whichever
// was initialised last. When either one closed, its cleanup cleared the slot
// and the Terminal's pointer for both.
//
// What that looked like: a System Console showing a login prompt and taking no
// input. getty read one tty, the keyboard was connected to none (the Terminal's
// pointer was NULL, and input for a terminal with no tty is dropped), and
// nothing reported an error. init, the rc scripts and getty all open the
// console during boot, so it depended on timing and a relaunch usually cured
// it.
//
// Seen from inside the guest by the window size, which is the tty's own state:
// every opener sets a different size, and once all have, every opener must
// read back the same one. Two answers means two terminals.
//
// How much this catches: the window was one round trip to the main thread, so
// with the app idle it is too short to hit -- 400 rounds against the unfixed
// app in an iPhone simulator split none. With the unfixed hook made to wait
// 20 ms after letting go of the lock, 200 rounds of 200 split, into as many as
// 8 terminals. A busy main thread is what widens it on a device, and that is
// what a launch is. So a pass here says less than a failure does.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "test_common.h"

#define OPENERS 8
#define ROUNDS 40

static void ck(const char *what, int ok, const char *detail) {
    if (!ok)
        failf(what, (uint64_t) errno, 0, 0, 0, 0, 0);
    test_logf("  %-54s %s%s%s\n", what, ok ? "ok" : "FAIL",
              ok || detail == NULL ? "" : "   ", ok || detail == NULL ? "" : detail);
}

// Block until the other end of a pipe is closed, which wakes every reader at
// once: the closest a test gets to "all at the same moment".
static void wait_for_gate(int fd) {
    char c;
    while (read(fd, &c, 1) < 0 && errno == EINTR)
        ;
}

// One round. Returns the number of distinct terminals the openers saw (1 is
// right), 0 if the round could not be run.
static int one_round(const char *path, int round) {
    int start[2], opened[2], look[2], seen[2], done[2];
    if (pipe(start) || pipe(opened) || pipe(look) || pipe(seen) || pipe(done))
        return 0;

    pid_t pids[OPENERS];
    for (int i = 0; i < OPENERS; i++) {
        pids[i] = fork();
        if (pids[i] < 0)
            return 0;
        if (pids[i] == 0) {
            alarm(30);
            close(start[1]);
            close(look[1]);
            close(done[1]);
            wait_for_gate(start[0]);
            int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
            unsigned short mine = 0;
            if (fd >= 0) {
                struct winsize ws = {.ws_row = (unsigned short) (100 + i),
                                     .ws_col = (unsigned short) (round + 1)};
                if (ioctl(fd, TIOCSWINSZ, &ws) != 0)
                    mine = 0xffff;
            } else {
                mine = 0xfffe;
            }
            (void) !write(opened[1], "o", 1);
            // Everyone has opened and set a size before anyone reads one, and
            // nobody closes until everyone has read.
            wait_for_gate(look[0]);
            if (mine == 0) {
                struct winsize ws = {0};
                mine = ioctl(fd, TIOCGWINSZ, &ws) == 0 ? ws.ws_row : 0xfffd;
            }
            (void) !write(seen[1], &mine, sizeof(mine));
            wait_for_gate(done[0]);
            _exit(0);
        }
    }
    close(start[0]);
    close(look[0]);
    close(done[0]);

    close(start[1]);                                // every opener, now
    char c;
    for (int i = 0; i < OPENERS; i++)
        if (read(opened[0], &c, 1) != 1)
            return 0;
    close(look[1]);
    unsigned short rows[OPENERS];
    int distinct = 0;
    for (int i = 0; i < OPENERS; i++) {
        if (read(seen[0], &rows[i], sizeof(rows[i])) != (ssize_t) sizeof(rows[i]))
            return 0;
        if (rows[i] >= 0xfffd)                      // open or ioctl failed
            return 0;
        int fresh = 1;
        for (int j = 0; j < i; j++)
            if (rows[j] == rows[i])
                fresh = 0;
        distinct += fresh;
    }
    close(done[1]);
    for (int i = 0; i < OPENERS; i++)
        waitpid(pids[i], NULL, 0);
    close(opened[0]); close(opened[1]);
    close(seen[0]); close(seen[1]);
    return distinct;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));

    // A console tty nothing else has open, so that every round's first open is
    // the one that creates it: a getty or the app's own console view holding
    // it would hide the race. tty60 is past anything an inittab names, and the
    // node is the test's own, in its own directory.
    char dir[] = "/tmp/tty_open_race.XXXXXX";
    if (mkdtemp(dir) == NULL) {
        test_logf("  %-54s SKIP (%s)\n", "a directory for the device node", strerror(errno));
        return finish_suite("tty_open_race");
    }
    char path[sizeof(dir) + 8];
    snprintf(path, sizeof(path), "%s/tty60", dir);
    int usable = mknod(path, S_IFCHR | 0600, makedev(4, 60)) == 0;
    if (usable) {
        int probe = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
        usable = probe >= 0;
        if (usable)
            close(probe);
    }
    if (!usable) {
        // Not root, or a filesystem that will not hold or open a device node.
        test_logf("  %-54s SKIP (%s)\n", "a console tty of the test's own", strerror(errno));
        unlink(path);
        rmdir(dir);
        return finish_suite("tty_open_race");
    }
    ck("a console tty of the test's own", 1, NULL);

    int ran = 0, split = 0, worst = 1;
    for (int round = 0; round < ROUNDS; round++) {
        int distinct = one_round(path, round);
        if (distinct == 0)
            continue;
        ran++;
        if (distinct > 1)
            split++;
        if (distinct > worst)
            worst = distinct;
    }
    char detail[96];
    snprintf(detail, sizeof(detail), "%d of %d rounds ran", ran, ROUNDS);
    ck("the rounds ran", ran == ROUNDS, detail);
    snprintf(detail, sizeof(detail), "%d of %d rounds split, up to %d terminals for one device",
             split, ran, worst);
    errno = 0;
    ck("openers arriving together share one terminal", split == 0, detail);

    unlink(path);
    rmdir(dir);
    return finish_suite("tty_open_race");
}
