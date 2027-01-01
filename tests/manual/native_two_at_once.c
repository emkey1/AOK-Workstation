// A program that is built in is a function in the app's own process, run on a thread for
// each terminal that has it open. What it keeps in globals all of them had in common: vi in
// a second terminal took the first one's text, and the app crashed; ktop put back the
// terminal settings of whichever had started last. And a vi after the first began with what
// that one had left, without the line that says which file it has. Expected: what two
// processes do, which is that neither knows of the other.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <utmp.h>
#include "test_common.h"

struct tab {
    pid_t pid;
    int master, slave;
    char out[65536];
    size_t len;
};
static struct tab tabs[2];

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

// Opens a terminal whose erase character is `erase` and runs the program on it.
static int start(struct tab *tab, cc_t erase, const char *path, const char *name, const char *arg) {
    struct winsize size = {.ws_row = 24, .ws_col = 80};
    tab->len = 0;
    if (openpty(&tab->master, &tab->slave, NULL, NULL, &size) < 0)
        return -1;
    struct termios t;
    tcgetattr(tab->slave, &t);
    t.c_cc[VERASE] = erase;
    tcsetattr(tab->slave, TCSANOW, &t);
    tab->pid = fork();
    if (tab->pid == 0) {
        for (int i = 0; i < 2; i++)
            if (tabs[i].master > 2 && &tabs[i] != tab)
                close(tabs[i].master);
        close(tab->master);
        login_tty(tab->slave);
        setenv("TERM", "xterm", 1);
        execl(path, name, arg, (char *) NULL);
        _exit(127);
    }
    return tab->pid < 0 ? -1 : 0;
}

// Takes what both write until `tab` has written `want`, or the time is over.
static int until(struct tab *tab, const char *want, int ms) {
    long long end = now_ms() + ms;
    for (;;) {
        if (want != NULL && memmem(tab->out, tab->len, want, strlen(want)) != NULL)
            return 1;
        long long left = end - now_ms();
        if (left <= 0)
            return 0;
        struct pollfd p[2] = {{.fd = tabs[0].master, .events = POLLIN}, {.fd = tabs[1].master, .events = POLLIN}};
        if (poll(p, 2, left < 50 ? (int) left : 50) <= 0)
            continue;
        for (int i = 0; i < 2; i++) {
            if (p[i].revents & POLLIN) {
                ssize_t n = read(tabs[i].master, tabs[i].out + tabs[i].len, sizeof(tabs[i].out) - tabs[i].len);
                if (n > 0)
                    tabs[i].len += (size_t) n;
            }
        }
    }
}

static void type(struct tab *tab, const char *keys) {
    tab->len = 0;
    test_check(write(tab->master, keys, strlen(keys)) == (ssize_t) strlen(keys), "the keys are typed");
}

// The exit status, or -1 if it has not ended, or 256 and the signal.
static int finish(struct tab *tab) {
    int status = 0;
    pid_t got = 0;
    for (long long end = now_ms() + 10000; got == 0 && now_ms() < end; until(tab, NULL, 20))
        got = waitpid(tab->pid, &status, WNOHANG);
    if (got == 0) {
        kill(tab->pid, SIGKILL);
        waitpid(tab->pid, &status, 0);
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 256 + WTERMSIG(status);
}

static void done(struct tab *tab) {
    close(tab->master);
    close(tab->slave);
    tab->master = tab->slave = -1;
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    test_check(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text), "the file is made");
    close(fd);
}

static int holds(const char *path, const char *text) {
    char buf[256] = "";
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n >= 0 && strcmp(buf, text) == 0)
        return 1;
    printf("  %s has \"%s\"\n", path, buf);
    return 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access("/AOK/native/smallclue", X_OK) != 0) {
        printf("native_two_at_once: SKIP (no built-in programs here)\n");
        return 0;
    }
    tabs[0].master = tabs[1].master = -1;
    char dir[] = "/tmp/native_two.XXXXXX", a[64], b[64];
    test_check(mkdtemp(dir) != NULL, "a directory");
    snprintf(a, sizeof(a), "%s/a", dir);
    snprintf(b, sizeof(b), "%s/b", dir);

    // Two after one another: each says what it opened.
    put(a, "a1\na2\na3\n");
    for (int i = 0; i < 3; i++) {
        test_check(start(&tabs[0], 0x7f, "/AOK/native/smallclue", "vi", a) == 0, "vi starts");
        int seen = until(&tabs[0], "[r]", 10000);
        if (i == 0 && !seen && memmem(tabs[0].out, tabs[0].len, "not built", 9) != NULL) {
            printf("native_two_at_once: SKIP (no vi in this build)\n");
            return 0;
        }
        test_check(seen, "vi says what it opened");
        type(&tabs[0], ":q\n");
        test_check(finish(&tabs[0]) == 0, "vi ends");
        done(&tabs[0]);
    }

    // Two at once, in turns.
    put(b, "b1\nb2\nb3\nb4\n");
    test_check(start(&tabs[0], 0x7f, "/AOK/native/smallclue", "vi", a) == 0, "a first vi starts");
    test_check(until(&tabs[0], "a3", 10000), "the first has its file");
    test_check(start(&tabs[1], 0x7f, "/AOK/native/smallclue", "vi", b) == 0, "a second vi starts");
    test_check(until(&tabs[1], "b4", 10000), "the second has its file");
    type(&tabs[0], "ddGoA-NEW\033");
    test_check(until(&tabs[0], "NEW", 10000), "the first shows its change");
    type(&tabs[1], "GddoB-NEW\033");
    test_check(until(&tabs[1], "NEW", 10000), "the second shows its change");
    type(&tabs[0], ":w\n");
    until(&tabs[0], "[w]", 10000);
    type(&tabs[1], ":wq\n");
    test_check(finish(&tabs[1]) == 0, "the second ends");
    type(&tabs[0], "ggx:wq\n");
    test_check(finish(&tabs[0]) == 0, "the first ends");
    test_check(holds(a, "2\na3\nA-NEW\n"), "the first wrote its own text");
    test_check(holds(b, "b1\nb2\nb3\nB-NEW\n"), "the second wrote its own text");
    done(&tabs[0]);
    done(&tabs[1]);
    unlink(a);
    unlink(b);
    rmdir(dir);

    // Two of ktop, the first to start being the last to go.
    if (access("/AOK/native/ktop", X_OK) == 0) {
        test_check(start(&tabs[0], 0x08, "/AOK/native/ktop", "ktop", NULL) == 0, "a first ktop starts");
        test_check(until(&tabs[0], "PID", 10000), "the first draws");
        test_check(start(&tabs[1], 0x15, "/AOK/native/ktop", "ktop", NULL) == 0, "a second ktop starts");
        test_check(until(&tabs[1], "PID", 10000), "the second draws");
        type(&tabs[1], "q");
        test_check(finish(&tabs[1]) == 0, "the second ktop ends");
        type(&tabs[0], "q");
        test_check(finish(&tabs[0]) == 0, "the first ktop ends");
        for (int i = 0; i < 2; i++) {
            struct termios t;
            test_check(tcgetattr(tabs[i].slave, &t) == 0, "the settings are read");
            test_check((t.c_lflag & (ICANON | ECHO)) == (ICANON | ECHO) && t.c_cc[VERASE] == (i == 0 ? 0x08 : 0x15), "ktop put its own terminal back");
            done(&tabs[i]);
        }
    }
    return finish_suite("native_two_at_once");
}
