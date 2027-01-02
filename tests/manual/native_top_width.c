// native_top_width.c -- SmallCLUE's top keeps every line inside the window.
//
// It printed commands whole, so a long one wrapped over several rows and
// pushed the busiest processes off the top of the screen. procps top cuts at
// the edge; so does this one now, with a '+' for what was cut. An escape
// sequence in a command line must not reach the terminal either. In batch
// mode nothing is cut.
//
// Skips wherever the native multi-call binary is missing, real Linux included.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define SMALLCLUE "/AOK/native/smallclue"
#define ROWS 200        // every process fits, so ours are among them

static int failures;

static void check(const char *what, int width, int ok) {
    printf("%s: %s at %d columns\n", ok ? "PASS" : "FAIL", what, width);
    failures += !ok;
}

// One frame of top at this width; 0 is batch mode down a pipe.
static size_t run_top(int width, char *out, size_t size) {
    int in, child;
    if (width == 0) {
        int p[2];
        if (pipe(p) != 0)
            return 0;
        in = p[0], child = p[1];
    } else {
        in = posix_openpt(O_RDWR | O_NOCTTY);
        if (in < 0 || grantpt(in) != 0 || unlockpt(in) != 0)
            return 0;
        child = open(ptsname(in), O_RDWR | O_NOCTTY);
        struct winsize ws = {.ws_row = ROWS, .ws_col = (unsigned short) width};
        if (child < 0 || ioctl(child, TIOCSWINSZ, &ws) != 0)
            return 0;
    }
    pid_t pid = fork();
    if (pid == 0) {
        int null = open("/dev/null", O_RDONLY);
        dup2(null, 0);
        dup2(child, 1);
        dup2(child, 2);
        close(in);
        close(child);
        setenv("TERM", "xterm", 1);
        execl(SMALLCLUE, "top", "-n", "1", width == 0 ? "-b" : (char *) NULL, (char *) NULL);
        _exit(127);
    }
    close(child);
    size_t len = 0;
    for (;;) {
        ssize_t n = read(in, out + len, size - 1 - len);
        if (n <= 0)         // the end, or EIO from a terminal nobody has open
            break;
        len += (size_t) n;
        if (len == size - 1)
            break;
    }
    out[len] = '\0';
    close(in);
    int st;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? len : 0;
}

// Drops top's own sequences and CRs; what is left, or follows our 'Q', is stray.
static int strip(char *s) {
    int stray = 0;
    char *to = s;
    for (char *p = s; *p != '\0'; ) {
        static const char *const own[] = {"\033[3J", "\033[H", "\033[2J", "\033[7m", "\033[0m"};
        size_t skip = 0;
        for (size_t i = 0; i < sizeof own / sizeof *own; i++)
            if (strncmp(p, own[i], strlen(own[i])) == 0 && !(i == 2 && p > s && p[-1] == 'Q'))
                skip = strlen(own[i]);
        if (skip != 0) {
            p += skip;
            continue;
        }
        if (*p == '\r') {
            p++;
            continue;
        }
        stray += *p == '\033';
        *to++ = *p++;
    }
    *to = '\0';
    return stray;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--wait") == 0) {
        for (;;)
            pause();
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    if (access(SMALLCLUE, X_OK) != 0) {
        printf("native_top_width: SKIP (no %s)\n", SMALLCLUE);
        return 0;
    }
    alarm(120);

    // Two programs to list: 700 columns, and an escape sequence after a 'Q'.
    char wide[701];
    memset(wide, 'w', sizeof wide - 1);
    wide[sizeof wide - 1] = '\0';
    const char *const extra[2] = {wide, "Q\033[2JQ"};
    pid_t kids[2];
    int ready[2];
    if (pipe2(ready, O_CLOEXEC) != 0)
        return 1;
    for (int i = 0; i < 2; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            execl("/proc/self/exe", "native_top_width", "--wait", extra[i], (char *) NULL);
            _exit(127);
        }
    }
    close(ready[1]);
    char c;
    if (read(ready[0], &c, 1) != 0) {}      // both have their new command line

    static char out[1 << 18];
    static const int widths[] = {20, 80, 132, 0};
    for (size_t i = 0; i < sizeof widths / sizeof *widths; i++) {
        int width = widths[i];
        if (run_top(width, out, sizeof out) == 0) {
            check("top runs", width, 0);
            continue;
        }
        int stray = strip(out);
        size_t widest = 0;
        int cut = 0, whole = 0, blanked = 0;
        for (char *l = strtok(out, "\n"); l != NULL; l = strtok(NULL, "\n")) {
            size_t len = strlen(l);
            if (strstr(l, "PID") == NULL && len > widest)
                widest = len;
            cut += strstr(l, "--wait ww") != NULL && len == (size_t) width && l[len - 1] == '+';
            whole += strstr(l, wide) != NULL;
            blanked += strstr(l, "Q [2JQ") != NULL;
        }
        check("no stray escape sequence", width, stray == 0);
        if (width != 0)
            check("no line is wider than the window", width, widest <= (size_t) width);
        if (width >= 80)
            check("a long command is cut and marked", width, cut == 1);
        if (width == 0)
            check("batch mode cuts nothing", width, whole == 1);
        if (width != 20)
            check("an escape sequence is shown with a blank", width, blanked == 1);
    }

    for (int i = 0; i < 2; i++) {
        kill(kids[i], SIGKILL);
        waitpid(kids[i], NULL, 0);
    }
    printf("native_top_width: %s\n", failures == 0 ? "ALL PASS" : "FAIL");
    return failures != 0;
}
