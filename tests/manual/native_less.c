// The built-in less takes its options as less does, from $LESS too, where the
// dash of the first one may be left out: systemd runs its pager with LESS=FRSXMK
// and git with LESS=FRX. Only "-R" with its dash was understood, so `systemctl
// status` showed ^[[0;1;32m and ^[]8;;file://... for its colours and links, its
// long lines wrapped and pushed the top of the page away, and a screen with room
// to spare still waited for q. Expected: less 590 and 668.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define SMALLCLUE "/AOK/native/smallclue"
#define LINK(uri, text) "\033]8;;" uri "\a" text "\033]8;;\a"
#define GREEN "\033[0;1;32m"
#define OFF "\033[0m"
#define COLS 60
#define ROWS 12

// What systemctl 255 writes, shortened.
static const char status_page[] =
    GREEN "\xe2\x97\x8f" OFF " ssh.service - OpenBSD Secure Shell server\n"
    "     Loaded: loaded (" LINK("file://host/usr/lib/systemd/system/ssh.service", "/usr/lib/ssh.service") "; " GREEN "enabled" OFF ")\n"
    "       Docs: " LINK("man:sshd(8)", "man:sshd(8)") "\n"
    "   Main PID: 1107 (sshd)\n";

static char out[65536];

// Runs less on a terminal of COLS by ROWS with `input` in a pipe. Presses q once
// it waits; returns whether it did, or -1.
static int page(const char *env, const char *arg, const char *input) {
    int in[2], master;
    if (pipe(in) < 0)
        return -1;
    struct winsize size = {.ws_row = ROWS, .ws_col = COLS};
    pid_t pid = forkpty(&master, NULL, NULL, &size);
    if (pid < 0)
        return -1;
    if (pid == 0) {
        dup2(in[0], 0);
        close(in[0]);
        close(in[1]);
        unsetenv("COLUMNS");
        unsetenv("LINES");
        unsetenv("NO_COLOR");
        setenv("TERM", "xterm-256color", 1);
        if (env != NULL)
            setenv("LESS", env, 1);
        else
            unsetenv("LESS");
        execl(SMALLCLUE, "less", arg, (char *) NULL);
        _exit(127);
    }
    close(in[0]);
    if (write(in[1], input, strlen(input)) != (ssize_t) strlen(input))
        printf("FAIL: the pipe took less than all\n"), failures_total++;
    close(in[1]);
    size_t len = 0;
    int waited = 0;
    for (;;) {
        struct pollfd p = {.fd = master, .events = POLLIN};
        // Its prompt is the last thing it writes before it waits.
        out[len] = '\0';
        if (!waited && strstr(out, "--less--") != NULL) {
            waited = 1;
            if (write(master, "q", 1) != 1)
                break;
        }
        if (poll(&p, 1, 10000) <= 0) {
            printf("FAIL: LESS=%s %s: nothing for 10 s\n", env ? env : "(unset)", arg ? arg : "");
            failures_total++;
            kill(pid, SIGKILL);
            break;
        }
        ssize_t n = read(master, out + len, sizeof(out) - 1 - len);
        if (n <= 0)
            break;
        len += (size_t) n;
    }
    out[len] = '\0';
    close(master);
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("FAIL: LESS=%s %s: status %#x\n", env ? env : "(unset)", arg ? arg : "", st);
        failures_total++;
    }
    return waited;
}

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures_total++;
    }
}

static void show(void) {
    for (const char *c = out; *c != '\0'; c++) {
        if (*c == '\033')
            printf("<ESC>");
        else if (*c == '\a')
            printf("<BEL>");
        else if (*c != '\r')
            putchar(*c);
    }
}

int main(void) {
    if (access(SMALLCLUE, X_OK) != 0) {
        printf("native_less: SKIP (no " SMALLCLUE ")\n");
        return 0;
    }
    alarm(120);
    setvbuf(stdout, NULL, _IONBF, 0);

    // Colours and links go to the terminal, however $LESS spells it.
    static const char *const raw[] = {"FRSXMK", "-FRSXMK", "FRX", "-R", "R", "-M -i -R", "--RAW-CONTROL-CHARS",
                                      "-Ppage of r$R", "+G -R", "x4R"};
    for (size_t i = 0; i < sizeof(raw) / sizeof(raw[0]); i++) {
        int waited = page(raw[i], NULL, status_page);
        if (strstr(out, "^[") != NULL || strstr(out, LINK("man:sshd(8)", "man:sshd(8)")) == NULL ||
            strstr(out, GREEN "enabled" OFF) == NULL) {
            printf("FAIL: LESS=%s: escape sequences are not passed on:\n", raw[i]);
            show();
            failures_total++;
        }
        // -F and what fits: no prompt, no cleared screen.
        int one = strchr(raw[i], 'F') != NULL;
        if (waited == one || (one && strstr(out, "\033[2J") != NULL)) {
            printf("FAIL: LESS=%s: %s for a key\n", raw[i], waited ? "waited" : "did not wait");
            failures_total++;
        }
    }
    check(page(NULL, "-FRX", status_page) == 0 && strstr(out, "^[") == NULL, "less -FRX");
    check(page("FR", "-+F", status_page) == 1, "less -+F takes back the F of $LESS");

    // Without R they are shown, as before. An r in another option's string is none.
    static const char *const shown[] = {NULL, "", "-M -i", "-Pmore or less", "FRX-+R"};
    for (size_t i = 0; i < sizeof(shown) / sizeof(shown[0]); i++) {
        page(shown[i], NULL, status_page);
        if (strstr(out, "^[[0;1;32m") == NULL || strstr(out, "\033]8") != NULL) {
            printf("FAIL: LESS=%s: escape sequences are not shown as text\n", shown[i] ? shown[i] : "(unset)");
            failures_total++;
        }
    }

    // -S: a line ends at the edge, and what began in it ends too.
    char lines[4096] = "", want[256];
    strcat(lines, "top\n" GREEN);
    for (int i = 0; i < COLS * 2; i++)
        strcat(lines, i == COLS - 1 ? "Z" : "a");
    strcat(lines, OFF "\nend\n");
    page("RS", NULL, lines);
    snprintf(want, sizeof(want), GREEN "%.*s\033[7m>\033[27m" OFF "\r\nend", COLS - 1,
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    check(strstr(out, want) != NULL && strchr(out, 'Z') == NULL, "less -S cuts a line at the edge");
    page("R", NULL, lines);
    check(strchr(out, 'Z') != NULL, "without -S the line is whole");

    // A line that just fits is not cut, and wide characters count for two.
    lines[0] = '\0';
    for (int i = 0; i < COLS / 2; i++)
        strcat(lines, "\xe6\xbc\xa2");
    strcat(lines, "\n");
    check(page("FRS", NULL, lines) == 0 && strchr(out, '>') == NULL, "a line as wide as the screen is not cut");
    lines[strlen(lines) - 1] = 'b';
    strcat(lines, "\n");
    page("FRS", NULL, lines);
    check(strchr(out, '>') != NULL && strchr(out, 'b') == NULL, "one column more is cut");

    // -F when it does not fit: too many lines, or lines that wrap to too many rows.
    lines[0] = '\0';
    for (int i = 0; i < ROWS; i++)
        strcat(lines, "line\n");
    check(page("FRX", NULL, lines) == 1, "-F with a line too many waits");
    lines[strlen(lines) - 5] = '\0';
    check(page("FRX", NULL, lines) == 0, "-F with a full screen does not");
    lines[0] = '\0';
    for (int i = 0; i < COLS * (ROWS - 1) + 1; i++)
        strcat(lines, "w");
    strcat(lines, "\n");
    check(page("FRX", NULL, lines) == 1, "-F with a line longer than the screen waits");
    check(page("FRSX", NULL, lines) == 0, "-F -S with the same line does not");

    return finish_suite("native_less");
}
