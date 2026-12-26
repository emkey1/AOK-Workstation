// native_zsh_describe_twice.c -- native zsh completion interrupted with its list unread, then used again
//
// compdescribe -I builds a list of runs from its sets of matches, and
// compdescribe -g hands them out one at a time. A completion stopped between
// the two (Ctrl-C, or a key typed over a slow one) leaves runs behind for the
// next compdescribe -I to free. freecdsets freed that one list once for EVERY
// set, so with two sets the second pass freed it again. In a shell of its own
// that is the shell's crash; a native program shares AOK's address space, and
// libmalloc ended the whole app (build 573, iPhone14,3, one report:
// cd_init -> freecdsets -> "pointer being freed was not allocated").
//
// compdescribe works only inside a completion widget, and a widget only runs
// in a line editor, so zsh is given a terminal and the widget's key is typed.
// The widget calls compdescribe -I three times over two sets and reads
// nothing in between, then reads one list to the end and reports what it saw.
//
// Skips wherever the native shell is missing, real Linux included.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define NAME "native_zsh_describe_twice"
#define ZSH "/AOK/native/zsh"

static int term;
static char seen[65536];
static size_t seen_len;

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

// Read the terminal until `want` appears in what came after `from`.
static int wait_for_text(const char *want, size_t from, double seconds) {
    double end = now() + seconds;
    while (strstr(seen + from, want) == NULL) {
        double left = end - now();
        if (left <= 0)
            return 0;
        struct pollfd p = {.fd = term, .events = POLLIN};
        int n = poll(&p, 1, (int) (left * 1000) + 1);
        if (n < 0 && errno != EINTR)
            return 0;
        if (n <= 0)
            continue;
        if (seen_len >= sizeof seen - 1)
            return 0;
        ssize_t r = read(term, seen + seen_len, sizeof seen - 1 - seen_len);
        if (r <= 0)
            return strstr(seen + from, want) != NULL;
        seen_len += (size_t) r;
        seen[seen_len] = '\0';
    }
    return 1;
}

static void type(const char *s) {
    size_t len = strlen(s);
    while (len > 0) {
        ssize_t n = write(term, s, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return;
        s += n;
        len -= (size_t) n;
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access(ZSH, X_OK) != 0) {
        printf(NAME ": SKIP (no %s)\n", ZSH);
        return 0;
    }
    signal(SIGPIPE, SIG_IGN);

    term = posix_openpt(O_RDWR | O_NOCTTY);
    char *name = NULL;
    if (term < 0 || grantpt(term) != 0 || unlockpt(term) != 0 || (name = ptsname(term)) == NULL) {
        printf("FAIL no terminal: %s\n", strerror(errno));
        return 1;
    }
    struct winsize ws = {.ws_row = 24, .ws_col = 80};
    ioctl(term, TIOCSWINSZ, &ws);

    pid_t child = fork();
    if (child == 0) {
        setsid();
        int tty = open(name, O_RDWR);
        if (tty < 0)
            _exit(126);
        ioctl(tty, TIOCSCTTY, 0);
        dup2(tty, 0);
        dup2(tty, 1);
        dup2(tty, 2);
        if (tty > 2)
            close(tty);
        close(term);
        setenv("TERM", "vt100", 1);
        execl(ZSH, "zsh", "-f", "-i", (char *) NULL);
        _exit(127);
    }

    // Each marker is typed in two halves, so that the terminal's echo of the
    // command is never taken for its output. The key is typed only once the
    // prompt is up: before that the line editor is not reading yet, and the
    // terminal itself would take it.
    type("PS1='ze''d> '\n");
    int ok = wait_for_text("zed> ", 0, test_watchdog_secs(40));
    size_t from = seen_len;
    if (ok) {
        type("w() { local -a one two e a m d; local c i n=0; "
             "one=(aa:first ab:second); two=(ba:third bb:fourth); "
             "for i in 1 2 3; do compdescribe -I '' 20 '-- ' e one -- two --; done; "
             "while compdescribe -g c a m d; do (( n += $#m )); done; "
             "print -n \"matches=$n.\" >/dev/tty; }; zle -C w complete-word w; bindkey '^T' w; print bou''nd\n");
        ok = wait_for_text("bound", from, test_watchdog_secs(20)) &&
             wait_for_text("zed> ", (size_t) (strstr(seen + from, "bound") - seen), test_watchdog_secs(20));
    }
    if (!ok) {
        printf("FAIL zsh did not get ready; the terminal says \"%s\"\n", seen);
        failures_total++;
    }
    // Twice, so that the second use also frees a list read to its end.
    for (int i = 0; ok && i < 2; i++) {
        from = seen_len;
        type("\x14");
        if (!wait_for_text("matches=4.", from, test_watchdog_secs(20))) {
            printf("FAIL round %d: the terminal says \"%s\"\n", i + 1, seen + from);
            failures_total++;
            ok = 0;
        }
    }
    type("\x15");
    type("exit 7\n");
    int st = 0;
    double end = now() + test_watchdog_secs(20);
    pid_t got;
    while ((got = waitpid(child, &st, WNOHANG)) == 0 && now() < end) {
        wait_for_text("\x01never", seen_len, 0.05);
        usleep(20000);
    }
    if (got == 0) {
        kill(child, SIGKILL);
        waitpid(child, &st, 0);
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 7) {
        printf("FAIL zsh ended with status %#x, want exit 7\n", st);
        failures_total++;
    }
    return finish_suite(NAME);
}
