// native_motepad.c -- the terminal text editor, driven through a pty.
//
// motepad had no undo and no clipboard, drew double-width characters a cell off,
// and kept its document in a plain static: two of them open at once shared one,
// so what was typed in the first was saved into the second one's file. Its save
// replaced the file by a new one, which lost the file's permissions and turned a
// symlink into a file. Esc alone waited for two more keys.
//
// Each case types into a motepad of its own and looks at the file it saved, or at
// where it left the cursor. The clipboard is a file here ($MOTEPAD_CLIPBOARD), so
// a run on a device leaves the device's own alone.
//
// Skips where the native program is missing, real Linux included.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#define MOTEPAD "/AOK/native/motepad"
#define SAVE "\x13"
#define QUIT "\x11"
#define UNDO "\x1a"
#define REDO "\x19"
#define SHIFT_RIGHT "\x1b[1;2C"
#define SHIFT_DOWN "\x1b[1;2B"
#define RIGHT "\x1b[C"
#define DOWN "\x1b[B"
#define END "\x05"

static char dir[64], file[96], clip[96];

struct editor {
    pid_t pid;
    int fd;
    char out[1 << 16];      // what it drew since the last keys
    size_t len;
};

// What it draws ends with the cursor shown again. Reads until that has been seen
// and nothing more has come for a moment.
static void settle(struct editor *e) {
    static const char shown[] = "\x1b[?25h";
    e->len = 0;
    for (int waited = 0; waited < 20000;) {
        struct pollfd p = {.fd = e->fd, .events = POLLIN};
        bool drawn = e->len >= 6 && memcmp(e->out + e->len - 6, shown, 6) == 0;
        int step = drawn ? 60 : 200;
        int n = poll(&p, 1, step);
        if (n == 0) {
            if (drawn)
                return;
            waited += step;
            continue;
        }
        if (e->len > sizeof(e->out) / 2) {
            memmove(e->out, e->out + e->len - 4096, 4096);
            e->len = 4096;
        }
        ssize_t got = read(e->fd, e->out + e->len, sizeof(e->out) - 1 - e->len);
        if (got <= 0)
            return;
        e->len += (size_t) got;
        e->out[e->len] = '\0';
    }
}

static bool start(struct editor *e, const char *path) {
    memset(e, 0, sizeof(*e));
    e->fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    char name[64];
    if (e->fd < 0 || grantpt(e->fd) != 0 || unlockpt(e->fd) != 0 ||
            ptsname_r(e->fd, name, sizeof(name)) != 0)
        return false;
    struct winsize ws = {.ws_row = 12, .ws_col = 44};
    ioctl(e->fd, TIOCSWINSZ, &ws);
    e->pid = fork();
    if (e->pid == 0) {
        setsid();
        int tty = open(name, O_RDWR);
        if (tty < 0)
            _exit(126);
        dup2(tty, 0);
        dup2(tty, 1);
        dup2(tty, 2);
        if (tty > 2)
            close(tty);
        execl(MOTEPAD, "motepad", "-t", path, (char *) NULL);
        _exit(127);
    }
    if (e->pid < 0)
        return false;
    settle(e);
    return true;
}

static void keys_n(struct editor *e, const char *s, size_t n) {
    if (write(e->fd, s, n) != (ssize_t) n)
        printf("short write to the editor: %s\n", strerror(errno));
    settle(e);
}

static void keys(struct editor *e, const char *s) { keys_n(e, s, strlen(s)); }

// Its exit status, or 128 + the signal; -1 if it had to be killed.
static int finish(struct editor *e) {
    int status, rc = -1;
    for (int i = 0; i < 500; i++) {
        struct pollfd p = {.fd = e->fd, .events = POLLIN};
        char buf[4096];
        if (poll(&p, 1, 0) > 0 && (p.revents & POLLIN) && read(e->fd, buf, sizeof(buf)) < 0)
            errno = 0;
        if (waitpid(e->pid, &status, WNOHANG) == e->pid) {
            rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            break;
        }
        usleep(10000);
    }
    if (rc == -1) {
        kill(e->pid, SIGKILL);
        waitpid(e->pid, &status, 0);
    }
    close(e->fd);
    return rc;
}

static int quit(struct editor *e) {
    if (write(e->fd, QUIT, 1) != 1)
        return -2;
    return finish(e);
}

// Where the last drawing left the cursor.
static void cursor(const struct editor *e, int *row, int *col) {
    *row = *col = -1;
    for (size_t i = e->len; i-- > 0;) {
        int r, c;
        char h;
        if (e->out[i] == '\x1b' && sscanf(e->out + i, "\x1b[%d;%d%c", &r, &c, &h) == 3 && h == 'H') {
            *row = r;
            *col = c;
            return;
        }
    }
}

static void put(const char *path, const char *text, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, n) != (ssize_t) n)
        printf("cannot write %s: %s\n", path, strerror(errno));
    close(fd);
}

static const char *get(const char *path) {
    static char text[8192];
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    if (fd >= 0)
        close(fd);
    if (n < 0)
        return "(no file)";
    text[n] = '\0';
    return text;
}

// Opens a file holding `before`, types, saves, quits; the file must then hold `after`.
static void edit(const char *what, const char *before, const char *typed, const char *after) {
    struct editor e;
    unlink(file);
    put(file, before, strlen(before));
    if (!start(&e, file)) {
        test_check(false, "%s: cannot start it", what);
        return;
    }
    keys(&e, typed);
    keys(&e, SAVE);
    int rc = quit(&e);
    const char *got = get(file);
    test_check(rc == 0, "%s: exit status %d", what, rc);
    test_check(strcmp(got, after) == 0, "%s: saved \"%s\", not \"%s\"", what, got, after);
}

static void test_editing(void) {
    edit("typing", "one\ntwo\n", "Zed ", "Zed one\ntwo\n");
    edit("undo typing", "one\n", "Zed" UNDO, "one\n");
    edit("undo a word at a time", "one\n", "ab cd" UNDO, "ab one\n");
    edit("redo", "one\n", "ab cd" UNDO UNDO REDO REDO, "ab cdone\n");
    edit("typing after an undo ends redo", "one\n", "ab" UNDO "x" REDO, "xone\n");
    edit("undo a split line", "onetwo\n", RIGHT RIGHT RIGHT "\r" UNDO, "onetwo\n");
    edit("undo backspaces", "abcd\n", END "\x7f\x7f\x7f" UNDO, "abcd\n");
    edit("undo a joined line", "a\nb\n", DOWN "\x7f" UNDO, "a\nb\n");
    edit("undo deletes", "abcd\n", "\x1b[3~\x1b[3~" UNDO, "abcd\n");
    edit("undo everything", "a\nb\nc\n", "x\ry\x0b\x0b" UNDO UNDO UNDO UNDO UNDO UNDO, "a\nb\nc\n");

    edit("cut and paste", "abcd\n", SHIFT_RIGHT SHIFT_RIGHT "\x18" END "\x16", "cdab\n");
    edit("copy and paste", "abcd\n", SHIFT_RIGHT "\x03" END "\x16\x16", "abcdaa\n");
    edit("copy over lines", "ab\ncd\nef\n", RIGHT SHIFT_DOWN "\x03" DOWN "\x16", "ab\ncd\neb\ncf\n");
    edit("Ctrl-T and plain arrows", "abcd\n", "\x14" RIGHT RIGHT "\x18" END "\x16", "cdab\n");
    edit("typing over a selection", "abcd\n", SHIFT_RIGHT SHIFT_RIGHT "X", "Xcd\n");
    edit("undo typing over one", "abcd\n", SHIFT_RIGHT SHIFT_RIGHT "X" UNDO, "abcd\n");
    edit("moving ends a selection", "abcd\n", SHIFT_RIGHT RIGHT "X", "abXcd\n");
    edit("Ctrl-K twice, then paste", "a\nb\nc\nd\n", "\x0b\x0b" DOWN "\x16", "c\na\nb\nd\n");
    edit("a line copied whole", "a\nb\n", "\x03\x16", "a\na\nb\n");

    edit("a marked paste", "x\n", "\x1b[200~a\r\n\tb\x13\x1b[201~", "a\n\tb\x13x\n");
    edit("undo a marked paste", "x\n", "\x1b[200~a\r\nb\x1b[201~" UNDO, "x\n");
    edit("unknown keys leave nothing", "x\n", "\x1b[15~\x1b[<0;3;4M\x1bOP", "x\n");
    edit("Esc alone leaves a prompt", "x\n", "\x06" "ab\x1b", "x\n");
}

static void test_wide(void) {
    // Two cells for a CJK character, none for a combining mark: the cursor's column
    // after moving past them, from a gutter of four.
    static const struct { const char *text, *typed; int col; } at[] = {
        {"ab\n", END, 5 + 2},
        {"\xe6\xbc\xa2\xe5\xad\x97\n", END, 5 + 4},
        {"\xe6\xbc\xa2\xe5\xad\x97\n", RIGHT, 5 + 2},
        {"\xf0\x9f\x98\x80x\n", END, 5 + 3},
        {"e\xcc\x81x\n", RIGHT, 5 + 1},
        {"e\xcc\x81x\n", END, 5 + 2},
        {"\xe6\xbc\xa2\tx\n", RIGHT RIGHT, 5 + 4},
        {"\xe6\xbc\xa2\xe5\xad\x97\nabcd\n", END DOWN, 5 + 4},
        {"\xff\xfe\n", END, 5 + 2},
    };
    for (size_t i = 0; i < sizeof(at) / sizeof(at[0]); i++) {
        struct editor e;
        put(file, at[i].text, strlen(at[i].text));
        if (!start(&e, file)) {
            test_check(false, "wide %zu: cannot start it", i);
            continue;
        }
        keys(&e, at[i].typed);
        int row, col;
        cursor(&e, &row, &col);
        test_check(col == at[i].col, "wide %zu: cursor in column %d, not %d", i, col, at[i].col);
        quit(&e);
    }
    edit("a mark goes with its letter", "e\xcc\x81x\n", RIGHT "\x7f", "x\n");
    edit("a byte that is not UTF-8 stays", "\xff" "a\n", END "b", "\xff" "ab\n");
}

static void test_files(void) {
    struct stat st;
    edit("DOS line ends stay", "a\r\nb\r\n", "x", "xa\r\nb\r\n");
    edit("mixed line ends stay", "a\r\nb\n", "x", "xa\r\nb\n");
    edit("no newline at the end stays so", "a\nb", "x", "xa\nb");
    edit("an empty file stays empty", "", "x\x7f", "");

    struct editor e;
    put(file, "x\n", 2);
    chmod(file, 0750);
    if (start(&e, file)) {
        keys(&e, "a" SAVE);
        quit(&e);
    }
    int rc = stat(file, &st);
    test_check(rc == 0 && (st.st_mode & 07777) == 0750, "a saved file's mode is %o, not 750",
               (unsigned) st.st_mode & 07777);

    char other[128];
    snprintf(other, sizeof(other), "%s/link", dir);
    rc = symlink("doc.txt", other);
    if (rc == 0 && start(&e, other)) {
        keys(&e, "b" SAVE);
        quit(&e);
    }
    rc = lstat(other, &st);
    test_check(rc == 0 && S_ISLNK(st.st_mode), "saving through a symlink replaced it");
    test_check(strcmp(get(file), "bax\n") == 0, "through a symlink: \"%s\"", get(file));
    unlink(other);

    rc = link(file, other);
    if (rc == 0 && start(&e, file)) {
        keys(&e, "c" SAVE);
        quit(&e);
    }
    test_check(strcmp(get(other), "cbax\n") == 0, "a hard link has \"%s\"", get(other));
    unlink(other);

    // Changed by somebody else: the first Ctrl-S says so, the second one means it.
    if (start(&e, file)) {
        put(file, "theirs, and longer\n", 19);
        keys(&e, "mine " SAVE);
        test_check(strcmp(get(file), "theirs, and longer\n") == 0, "wrote over a changed file: \"%s\"", get(file));
        keys(&e, SAVE);
        test_check(strcmp(get(file), "mine cbax\n") == 0, "the second Ctrl-S left \"%s\"", get(file));
        quit(&e);
    }
    snprintf(other, sizeof(other), "%s.motepad.tmp", file);
    rc = access(other, F_OK);
    test_check(rc != 0, "a temporary file was left behind");
}

static void test_two_at_once(void) {
    char second[128];
    struct editor a, b;
    snprintf(second, sizeof(second), "%s/second", dir);
    put(file, "first\n", 6);
    put(second, "second\n", 7);
    if (!start(&a, file) || !start(&b, second)) {
        test_check(false, "cannot start two");
        return;
    }
    keys(&a, "A" SAVE);
    keys(&b, "B" SAVE);
    quit(&a);
    quit(&b);
    test_check(strcmp(get(file), "Afirst\n") == 0, "two at once: the first saved \"%s\"", get(file));
    test_check(strcmp(get(second), "Bsecond\n") == 0, "two at once: the second saved \"%s\"", get(second));
    unlink(second);
}

static void test_leaving(void) {
    char kept[128];
    struct editor e;
    snprintf(kept, sizeof(kept), "%s.motepad.save", file);
    put(file, "x\n", 2);
    if (start(&e, file)) {
        keys(&e, "unsaved ");
        kill(e.pid, SIGHUP);
        int rc = finish(&e);
        test_check(rc == 1, "exit status %d after a hangup", rc);
        test_check(strcmp(get(kept), "unsaved x\n") == 0, "after a hangup: \"%s\"", get(kept));
        test_check(strcmp(get(file), "x\n") == 0, "a hangup changed the file: \"%s\"", get(file));
        unlink(kept);
    }
    // Ctrl-Q asks once when there is something to lose, and a resize is not an answer.
    if (start(&e, file)) {
        keys(&e, "a" QUIT);
        struct winsize ws = {.ws_row = 20, .ws_col = 60};
        ioctl(e.fd, TIOCSWINSZ, &ws);
        settle(&e);
        int row, col;
        cursor(&e, &row, &col);
        test_check(row == 1 && col == 6, "a resize is not drawn: cursor at %d,%d", row, col);
        int status;
        pid_t gone = waitpid(e.pid, &status, WNOHANG);
        test_check(gone == 0, "one Ctrl-Q threw unsaved text away");
        int rc = quit(&e);
        test_check(rc == 0, "the second Ctrl-Q: exit status %d", rc);
        test_check(strcmp(get(file), "x\n") == 0, "quitting saved: \"%s\"", get(file));
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access(MOTEPAD, X_OK) != 0) {
        printf("native_motepad: SKIP (no %s)\n", MOTEPAD);
        return 0;
    }
    alarm(test_watchdog_secs(120));
    snprintf(dir, sizeof(dir), "/tmp/native_motepad.XXXXXX");
    if (mkdtemp(dir) == NULL) {
        printf("mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    snprintf(file, sizeof(file), "%s/doc.txt", dir);
    snprintf(clip, sizeof(clip), "%s/clipboard", dir);
    setenv("MOTEPAD_CLIPBOARD", "", 1);
    test_editing();
    put(clip, "", 0);
    setenv("MOTEPAD_CLIPBOARD", clip, 1);
    edit("copy to the clipboard", "abcd\n", SHIFT_RIGHT SHIFT_RIGHT "\x03", "abcd\n");
    test_check(strcmp(get(clip), "ab") == 0, "the clipboard has \"%s\"", get(clip));
    put(clip, "1\r\n2", 4);
    edit("paste from the clipboard", "x\n", "\x16", "1\n2x\n");
    setenv("MOTEPAD_CLIPBOARD", "", 1);
    test_wide();
    test_files();
    test_two_at_once();
    test_leaving();
    unlink(file);
    unlink(clip);
    rmdir(dir);
    return finish_suite("native_motepad");
}
