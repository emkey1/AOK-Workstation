// motepad -- the terminal half of the Workspace MotePad editor.
//
// A native program (kernel/native.c), so it is host code called on the guest
// task's thread: it costs the same under an i386 root as an arm64 one, and
// there is no ELF to match. That is also why it is here rather than a binary
// in /AOK/persist/bin -- the app is built by a Darwin toolchain and cannot
// cross-compile a Linux executable to install there.
//
// Modeless on purpose. MotePad is a plain text editor with a line-number
// gutter, not a modal one, and a terminal counterpart that made you learn vi
// would not be the same program. Keys are the ones a MotePad user already has
// in the GUI: Ctrl-S saves, Ctrl-Q quits, Ctrl-F finds, Ctrl-G goes to a line,
// Ctrl-Z undoes, Ctrl-X, Ctrl-C and Ctrl-V cut, copy and paste.
//
// Under Workspace it hands the file to the GUI applet instead, unless told not
// to -- see the /proc/ish/workspace bridge in fs/proc/ish.c.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <termios.h>
#include <unistd.h>

#include "native_motepad_width.inc"

#define MP_TAB_STOP 4
#define MP_GUTTER_MIN 3
#define MP_UNDO_BYTES (64u << 20)
#define MP_CLIP_MAX (8u << 20)      // what /dev/clipboard takes
#define MP_CLIPBOARD "/dev/clipboard"

struct mp_line {
    char *s;
    size_t len, cap;
};

struct mp_pos { size_t y, x; };     // line index, byte offset within the line

// One change to the document: at `at`, `del` was taken out and `ins` put in.
// Lines are separated by '\n' in both.
struct mp_op {
    struct mp_pos at, before;       // before: where the cursor was
    char *del, *ins;
    size_t ndel, nins, inscap;
    char kind;                      // what it was part of, for joining the next: see mp_replace
};

struct mp {
    struct mp_line *line;
    size_t nlines, cap;
    char *path;
    bool crlf;                      // every line of the file ended in CR LF
    bool no_final_newline;
    bool on_disk;                   // there was a file, and this is what it was
    struct timespec mtime;
    off_t size;
    bool overwrite;                 // told that it changed on disk; Ctrl-S again means it

    size_t cy, cx;                  // the cursor
    int goal;                       // the column Up and Down keep to; -1: the cursor's own
    size_t rowoff, coloff;
    int rows, cols;                 // usable text area, gutter excluded
    int gutter;

    bool selecting;                 // from `anchor` to the cursor
    bool mark;                      // begun with Ctrl-T: plain movement extends it too
    struct mp_pos anchor;

    struct mp_op *op;
    size_t nops, opcap, done;       // ops [0, done) are in effect, the rest can be redone
    size_t op_bytes;
    long saved_at;                  // `done` when the file was last saved; -1: out of reach
    char last_kind;

    char *clip;
    size_t nclip;

    char *in;                       // input not yet looked at
    size_t inpos, inlen;
    char *paste;                    // what an MP_PASTE key brought
    size_t npaste;
    volatile sig_atomic_t leaving;

    char status[256];
    int prompt_col;                 // while a prompt is up, where its cursor is; else -1
    struct termios saved;
    bool raw;

    char find[128];
};

// Per thread, which is per program: native programs are threads of one host
// process, so a plain static here was one document shared by every motepad that
// was open. A second one freed the first one's lines, and what was typed in the
// first window was then saved into the second one's file.
static __thread struct mp E;

// ------------------------------------------------------------------ utility

static void mp_raw_off(void);

static void *mp_realloc(void *p, size_t n) {
    void *q = realloc(p, n);
    if (q == NULL && n != 0) {
        // Out of memory mid-edit: restoring the terminal matters more than a
        // tidy unwind, or the user is left with a dead shell.
        mp_raw_off();
        fprintf(stderr, "motepad: out of memory\n");
        fflush(stderr);
        exit(1);
    }
    return q;
}

static char *mp_dup(const char *s, size_t n) {
    char *d = mp_realloc(NULL, n + 1);
    if (n > 0)
        memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

__attribute__((format(__printf__, 1, 2)))
static void mp_status(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(E.status, sizeof(E.status), fmt, ap);
    va_end(ap);
}

// ------------------------------------------------------------------ characters

// The character at s: its length in bytes, and its code point in *cp. A byte that
// is not UTF-8 is a character of its own, with *cp -1.
static size_t mp_decode(const char *str, size_t n, int32_t *cp) {
    const unsigned char *s = (const unsigned char *) str;
    unsigned char c = s[0];
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    size_t len = c >= 0xf0 && c < 0xf5 ? 4 : c >= 0xe0 ? 3 : c >= 0xc2 ? 2 : 0;
    if (c >= 0xf5)
        len = 0;
    if (len == 0 || len > n) {
        *cp = -1;
        return 1;
    }
    int32_t v = c & (0x7f >> len);
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xc0) != 0x80) {
            *cp = -1;
            return 1;
        }
        v = v << 6 | (s[i] & 0x3f);
    }
    static const int32_t least[] = {0, 0, 0x80, 0x800, 0x10000};
    if (v < least[len] || v > 0x10ffff || (v >= 0xd800 && v < 0xe000)) {
        *cp = -1;
        return 1;
    }
    *cp = v;
    return len;
}

static bool mp_in_ranges(const uint32_t (*r)[2], size_t n, uint32_t c) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (c > r[mid][1])
            lo = mid + 1;
        else if (c < r[mid][0])
            hi = mid;
        else
            return true;
    }
    return false;
}

// Columns `cp` takes when the character starts in column `col`. A control
// character is drawn as ^X, a byte that is not UTF-8 as a question mark.
static int mp_char_width(int32_t cp, int col) {
    if (cp == '\t')
        return MP_TAB_STOP - col % MP_TAB_STOP;
    if (cp >= 0 && (cp < 32 || cp == 127))
        return 2;
    if (cp < 0x300)
        return 1;
    if (mp_in_ranges(mp_zero_width, sizeof(mp_zero_width) / sizeof(mp_zero_width[0]), (uint32_t) cp))
        return 0;
    if (mp_in_ranges(mp_two_wide, sizeof(mp_two_wide) / sizeof(mp_two_wide[0]), (uint32_t) cp))
        return 2;
    return 1;
}

// The next place the cursor can stand: past a character and the marks on it.
static size_t mp_right_of(const struct mp_line *l, size_t x) {
    int32_t cp;
    if (x >= l->len)
        return l->len;
    x += mp_decode(l->s + x, l->len - x, &cp);
    while (x < l->len) {
        size_t n = mp_decode(l->s + x, l->len - x, &cp);
        if (cp < 0x300 || mp_char_width(cp, 0) != 0)
            break;
        x += n;
    }
    return x;
}

static size_t mp_left_of(const struct mp_line *l, size_t x) {
    while (x > 0) {
        size_t from = x - 1;
        while (from > 0 && x - from < 4 && ((unsigned char) l->s[from] & 0xc0) == 0x80)
            from--;
        int32_t cp;
        if (mp_decode(l->s + from, x - from, &cp) != x - from) {
            from = x - 1;
            cp = -1;
        }
        x = from;
        if (cp < 0x300 || mp_char_width(cp, 0) != 0)
            break;
    }
    return x;
}

// Display column of a byte offset.
static int mp_width_to(const struct mp_line *l, size_t x) {
    int w = 0;
    for (size_t i = 0; i < x && i < l->len;) {
        int32_t cp;
        i += mp_decode(l->s + i, l->len - i, &cp);
        w += mp_char_width(cp, w);
    }
    return w;
}

// The place in a line nearest a display column, for moving up and down.
static size_t mp_at_column(const struct mp_line *l, int col) {
    size_t x = 0;
    int w = 0;
    while (x < l->len) {
        size_t next = mp_right_of(l, x);
        int32_t cp;
        mp_decode(l->s + x, l->len - x, &cp);
        w += mp_char_width(cp, w);
        if (w > col)
            break;
        x = next;
    }
    return x;
}

// ------------------------------------------------------------------ document

static void mp_line_reserve(struct mp_line *l, size_t need) {
    if (need <= l->cap)
        return;
    size_t cap = l->cap ? l->cap * 2 : 32;
    while (cap < need)
        cap *= 2;
    l->s = mp_realloc(l->s, cap);
    l->cap = cap;
}

static void mp_line_append(struct mp_line *l, const char *s, size_t n) {
    if (n == 0)
        return;
    mp_line_reserve(l, l->len + n);
    memcpy(l->s + l->len, s, n);
    l->len += n;
}

// Room for `n` empty lines at `at`.
static void mp_open_lines(size_t at, size_t n) {
    if (E.nlines + n > E.cap) {
        while (E.cap < E.nlines + n)
            E.cap = E.cap ? E.cap * 2 : 64;
        E.line = mp_realloc(E.line, E.cap * sizeof(*E.line));
    }
    memmove(&E.line[at + n], &E.line[at], (E.nlines - at) * sizeof(*E.line));
    memset(&E.line[at], 0, n * sizeof(*E.line));
    E.nlines += n;
}

static void mp_close_lines(size_t at, size_t n) {
    for (size_t i = at; i < at + n; i++)
        free(E.line[i].s);
    memmove(&E.line[at], &E.line[at + n], (E.nlines - at - n) * sizeof(*E.line));
    E.nlines -= n;
}

static bool mp_before(struct mp_pos a, struct mp_pos b) {
    return a.y < b.y || (a.y == b.y && a.x < b.x);
}

// Where text put in at `at` ends.
static struct mp_pos mp_end_of(struct mp_pos at, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\n') {
            at.y++;
            at.x = 0;
        } else {
            at.x++;
        }
    }
    return at;
}

static char *mp_text(struct mp_pos from, struct mp_pos to, size_t *len) {
    size_t n = 0;
    for (size_t y = from.y; y <= to.y; y++)
        n += (y == to.y ? to.x : E.line[y].len + 1) - (y == from.y ? from.x : 0);
    char *t = mp_realloc(NULL, n + 1), *p = t;
    for (size_t y = from.y; y <= to.y; y++) {
        size_t x = y == from.y ? from.x : 0, end = y == to.y ? to.x : E.line[y].len;
        if (end > x)
            memcpy(p, E.line[y].s + x, end - x);
        p += end - x;
        if (y != to.y)
            *p++ = '\n';
    }
    *p = '\0';
    *len = n;
    return t;
}

static void mp_doc_delete(struct mp_pos from, struct mp_pos to) {
    struct mp_line *l = &E.line[from.y], *m = &E.line[to.y];
    size_t tail = m->len - to.x;
    if (from.y == to.y) {
        if (tail > 0)
            memmove(l->s + from.x, l->s + to.x, tail);
        l->len = from.x + tail;
        return;
    }
    l->len = from.x;
    mp_line_append(l, m->s + to.x, tail);
    mp_close_lines(from.y + 1, to.y - from.y);
}

static void mp_doc_insert(struct mp_pos at, const char *s, size_t n) {
    size_t breaks = 0;
    for (size_t i = 0; i < n; i++)
        breaks += s[i] == '\n';
    struct mp_line *l = &E.line[at.y];
    if (breaks == 0) {
        mp_line_reserve(l, l->len + n);
        memmove(l->s + at.x + n, l->s + at.x, l->len - at.x);
        memcpy(l->s + at.x, s, n);
        l->len += n;
        return;
    }
    size_t ntail = l->len - at.x;
    char *tail = mp_dup(ntail > 0 ? l->s + at.x : "", ntail);
    l->len = at.x;
    mp_open_lines(at.y + 1, breaks);
    for (size_t y = at.y;; y++) {
        const char *nl = memchr(s, '\n', n);
        size_t part = nl != NULL ? (size_t) (nl - s) : n;
        mp_line_append(&E.line[y], s, part);
        if (nl == NULL) {
            mp_line_append(&E.line[y], tail, ntail);
            break;
        }
        s += part + 1;
        n -= part + 1;
    }
    free(tail);
}

// ------------------------------------------------------------------ changes

static bool mp_dirty(void) { return E.saved_at != (long) E.done; }

static void mp_free_op(struct mp_op *o) {
    E.op_bytes -= o->ndel + o->nins;
    free(o->del);
    free(o->ins);
}

static void mp_cursor(struct mp_pos p) {
    E.cy = p.y;
    E.cx = p.x;
    E.goal = -1;
}

// Every change to the document goes through here. `kind` says what it is part
// of, so that a run of it is undone in one go: 'i' typing, 'b' backspacing, 'd'
// deleting forward; 0 for a change that stands alone.
static void mp_replace(struct mp_pos from, struct mp_pos to, const char *s, size_t n, char kind) {
    size_t ndel;
    char *del = mp_text(from, to, &ndel);
    if (ndel == 0 && n == 0) {
        free(del);
        return;
    }
    struct mp_pos before = {E.cy, E.cx};
    if (ndel > 0)
        mp_doc_delete(from, to);
    if (n > 0)
        mp_doc_insert(from, s, n);

    // What was undone cannot be redone any more.
    while (E.nops > E.done)
        mp_free_op(&E.op[--E.nops]);
    if (E.saved_at > (long) E.done)
        E.saved_at = -1;

    struct mp_op *last = E.nops > 0 && mp_dirty() ? &E.op[E.nops - 1] : NULL;
    if (last != NULL && (kind == 0 || E.last_kind != kind || last->kind != kind))
        last = NULL;
    if (last != NULL && kind == 'i' && ndel == 0) {
        struct mp_pos end = mp_end_of(last->at, last->ins, last->nins);
        char prev = last->nins > 0 ? last->ins[last->nins - 1] : 'x';
        // A word at a time.
        bool word = (prev == ' ' || prev == '\t') && s[0] != ' ' && s[0] != '\t';
        if (end.y == from.y && end.x == from.x && !word) {
            if (last->nins + n + 1 > last->inscap) {
                last->inscap = (last->nins + n + 1) * 2;
                last->ins = mp_realloc(last->ins, last->inscap);
            }
            memcpy(last->ins + last->nins, s, n + 1);
            last->nins += n;
            E.op_bytes += n;
            free(del);
            goto done;
        }
    } else if (last != NULL && n == 0 &&
               ((kind == 'b' && last->at.y == to.y && last->at.x == to.x) ||
                (kind == 'd' && last->at.y == from.y && last->at.x == from.x))) {
        char *all = mp_realloc(NULL, last->ndel + ndel + 1);
        size_t first = kind == 'b' ? ndel : last->ndel;
        memcpy(all, kind == 'b' ? del : last->del, first);
        memcpy(all + first, kind == 'b' ? last->del : del, last->ndel + ndel - first);
        all[last->ndel + ndel] = '\0';
        free(last->del);
        free(del);
        last->del = all;
        last->ndel += ndel;
        last->at = from;
        E.op_bytes += ndel;
        goto done;
    }

    if (E.nops == E.opcap) {
        E.opcap = E.opcap ? E.opcap * 2 : 64;
        E.op = mp_realloc(E.op, E.opcap * sizeof(*E.op));
    }
    E.op[E.nops++] = (struct mp_op) {
        .at = from, .before = before, .del = del, .ndel = ndel,
        .ins = mp_dup(s, n), .nins = n, .inscap = n + 1, .kind = kind,
    };
    E.op_bytes += ndel + n;
    E.done = E.nops;
    while (E.op_bytes > MP_UNDO_BYTES && E.nops > 1) {
        mp_free_op(&E.op[0]);
        memmove(E.op, E.op + 1, --E.nops * sizeof(*E.op));
        E.done = E.nops;
        E.saved_at = E.saved_at > 0 ? E.saved_at - 1 : -1;
    }
done:
    E.last_kind = kind;
    E.selecting = E.mark = false;
    E.overwrite = false;
    mp_cursor(mp_end_of(from, s, n));
}

static void mp_undo(void) {
    if (E.done == 0) {
        mp_status("nothing to undo");
        return;
    }
    struct mp_op *o = &E.op[--E.done];
    if (o->nins > 0)
        mp_doc_delete(o->at, mp_end_of(o->at, o->ins, o->nins));
    if (o->ndel > 0)
        mp_doc_insert(o->at, o->del, o->ndel);
    E.selecting = E.mark = false;
    mp_cursor(o->before);
}

static void mp_redo(void) {
    if (E.done == E.nops) {
        mp_status("nothing to redo");
        return;
    }
    struct mp_op *o = &E.op[E.done++];
    if (o->ndel > 0)
        mp_doc_delete(o->at, mp_end_of(o->at, o->del, o->ndel));
    if (o->nins > 0)
        mp_doc_insert(o->at, o->ins, o->nins);
    E.selecting = E.mark = false;
    mp_cursor(mp_end_of(o->at, o->ins, o->nins));
}

static void mp_forget(void) {
    for (size_t i = 0; i < E.nlines; i++)
        free(E.line[i].s);
    for (size_t i = 0; i < E.nops; i++) {
        free(E.op[i].del);
        free(E.op[i].ins);
    }
    free(E.line);
    free(E.op);
    free(E.path);
    free(E.clip);
    free(E.in);
    free(E.paste);
    memset(&E, 0, sizeof(E));
    E.goal = E.prompt_col = -1;
}

// ------------------------------------------------------------------ files

static void mp_seen_on_disk(int fd) {
    struct stat st;
    E.on_disk = fstat(fd, &st) == 0;
    if (E.on_disk) {
        E.size = st.st_size;
#ifdef __APPLE__
        E.mtime = st.st_mtimespec;
#else
        E.mtime = st.st_mtim;
#endif
    }
}

static bool mp_changed_on_disk(const struct stat *st) {
#ifdef __APPLE__
    struct timespec m = st->st_mtimespec;
#else
    struct timespec m = st->st_mtim;
#endif
    return !E.on_disk || m.tv_sec != E.mtime.tv_sec || m.tv_nsec != E.mtime.tv_nsec ||
           st->st_size != E.size;
}

static void mp_rescue_name(char *buf, size_t size) {
    snprintf(buf, size, "%s%s", E.path != NULL ? E.path : "motepad", E.path != NULL ? ".motepad.save" : ".save");
}

static int mp_open(const char *path) {
    free(E.path);
    E.path = strdup(path);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        // A missing file is how you create one, exactly as every editor does.
        // Anything else is worth saying out loud rather than starting empty and
        // silently offering to overwrite whatever is really there.
        if (errno == ENOENT) {
            mp_open_lines(0, 1);
            mp_status("%s: new file", path);
            return 0;
        }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && !S_ISREG(st.st_mode)) {
        // Nothing with an end to read to, or a directory.
        close(fd);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return -1;
    }
    mp_seen_on_disk(fd);
    char *all = NULL;
    size_t len = 0, cap = 0;
    ssize_t n;
    do {
        if (cap - len < 65536) {
            cap = cap ? cap * 2 : 65536;
            all = mp_realloc(all, cap);
        }
        n = read(fd, all + len, cap - len);
        if (n > 0)
            len += (size_t) n;
    } while (n > 0 || (n < 0 && errno == EINTR));
    int read_err = n < 0 ? errno : 0;
    close(fd);
    if (read_err) {
        free(all);
        errno = read_err;
        return -1;
    }
    size_t newlines = 0, crlfs = 0;
    for (size_t i = 0; i < len; i++) {
        if (all[i] == '\n') {
            newlines++;
            crlfs += i > 0 && all[i - 1] == '\r';
        }
    }
    // Only a file that is CR LF throughout has its CRs put aside, to go back when
    // it is saved. In any other a CR is a character, shown as ^M.
    E.crlf = newlines > 0 && crlfs == newlines;
    E.no_final_newline = len > 0 && all[len - 1] != '\n';
    size_t lines = newlines + (E.no_final_newline ? 1 : 0);
    mp_open_lines(0, lines > 0 ? lines : 1);
    const char *p = all, *end = all + len;
    for (size_t y = 0; p < end; y++) {
        const char *nl = memchr(p, '\n', (size_t) (end - p));
        const char *stop = nl != NULL ? nl : end;
        mp_line_append(&E.line[y], p, (size_t) (stop - p) - (nl != NULL && E.crlf ? 1 : 0));
        p = nl != NULL ? nl + 1 : end;
    }
    free(all);

    char rescued[1024];
    struct stat rst;
    mp_rescue_name(rescued, sizeof(rescued));
    if (stat(rescued, &rst) == 0)
        mp_status("%s: unsaved text from a motepad that was closed is in %s", path, rescued);
    else
        mp_status("%s: %zu lines%s", path, E.nlines, E.crlf ? ", with DOS line ends" : "");
    return 0;
}

static bool mp_write_all(int fd, const char *s, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, s, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            if (w == 0)
                errno = EIO;
            return false;
        }
        s += w;
        n -= (size_t) w;
    }
    return true;
}

static bool mp_write_document(int fd) {
    if (E.nlines == 1 && E.line[0].len == 0)
        return true;
    size_t cap = 65536, len = 0;
    char *buf = mp_realloc(NULL, cap);
    bool ok = true;
    for (size_t i = 0; ok && i < E.nlines; i++) {
        const struct mp_line *l = &E.line[i];
        if (len + l->len + 2 > cap) {
            ok = mp_write_all(fd, buf, len);
            len = 0;
            if (l->len + 2 > cap) {
                cap = l->len + 2;
                buf = mp_realloc(buf, cap);
            }
        }
        if (l->len > 0)
            memcpy(buf + len, l->s, l->len);
        len += l->len;
        if (i + 1 < E.nlines || !E.no_final_newline) {
            if (E.crlf)
                buf[len++] = '\r';
            buf[len++] = '\n';
        }
    }
    if (ok)
        ok = mp_write_all(fd, buf, len);
    int err = errno;
    free(buf);
    errno = err;
    return ok;
}

// Not every filesystem has an fsync to do; one that has and fails is a failed save.
static bool mp_flush(int fd) {
    return fsync(fd) == 0 || errno == EINVAL || errno == ENOSYS;
}

static int mp_save_failed(const char *what, const char *kept) {
    if (kept != NULL)
        mp_status("%s: %s -- the text is in %s", what, strerror(errno), kept);
    else
        mp_status("%s: %s", what, strerror(errno));
    return -1;
}

// The text goes to a temporary file first and is complete there before the real
// one is touched. That file then takes the real one's name, if nothing about the
// file is lost by it: it has no other names, its owner and permissions can be
// given to the new one, and it has no attributes (an ACL, capabilities). If
// something would be, the file itself is written over, and a write that fails
// half way leaves the temporary file, and says so.
static int mp_save(void) {
    if (E.path == NULL) {
        mp_status("no filename");
        return -1;
    }
    char resolved[4096], tmp[4096 + 16];
    const char *path = E.path;
    struct stat st;
    bool exists = stat(path, &st) == 0;
    if (exists && !S_ISREG(st.st_mode)) {
        mp_status("%s is not a file to save to", path);
        return -1;
    }
    if (exists && mp_changed_on_disk(&st) && !E.overwrite) {
        E.overwrite = true;
        mp_status("%s %s since it was opened -- Ctrl-S again to write over it", path,
                  E.on_disk ? "has changed" : "has been made");
        return -1;
    }
    // A link stays a link: it is the file it leads to that is saved, or made.
    struct stat lst;
    bool dangling = !exists && lstat(path, &lst) == 0;
    if (exists && realpath(path, resolved) != NULL)
        path = resolved;
    if (snprintf(tmp, sizeof(tmp), "%s.motepad.tmp", path) >= (int) sizeof(tmp)) {
        mp_status("path too long to save safely");
        return -1;
    }

    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    int fd = dangling ? -1 : open(tmp, flags, exists ? 0600 : 0666);
    if (fd < 0 && !dangling && errno == EEXIST && unlink(tmp) == 0)   // left by one that was killed
        fd = open(tmp, flags, exists ? 0600 : 0666);
    if (fd < 0 && !exists && !dangling)
        return mp_save_failed("cannot write here", NULL);
    if (fd >= 0) {
        if (!mp_write_document(fd) || !mp_flush(fd)) {
            mp_save_failed("write failed", NULL);
            close(fd);
            unlink(tmp);
            return -1;
        }
        struct stat mine;
        bool same = !exists;
        if (exists && st.st_nlink == 1 && fstat(fd, &mine) == 0 &&
                ((mine.st_uid == st.st_uid && mine.st_gid == st.st_gid) ||
                 fchown(fd, st.st_uid, st.st_gid) == 0) &&
                fchmod(fd, st.st_mode & 07777) == 0) {
#ifdef __APPLE__
            same = listxattr(path, NULL, 0, 0) <= 0;
#else
            same = listxattr(path, NULL, 0) <= 0;
#endif
        }
        if (same) {
            if (rename(tmp, path) != 0) {
                mp_save_failed("save failed", NULL);
                close(fd);
                unlink(tmp);
                return -1;
            }
            mp_seen_on_disk(fd);
            close(fd);
            goto saved;
        }
        close(fd);
    }
    const char *kept = fd >= 0 ? tmp : NULL;
    fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0) {
        mp_save_failed("cannot write", NULL);
        if (kept != NULL)
            unlink(tmp);
        return -1;
    }
    if (ftruncate(fd, 0) != 0 || !mp_write_document(fd) || !mp_flush(fd)) {
        mp_save_failed("write failed", kept);
        close(fd);
        return -1;
    }
    mp_seen_on_disk(fd);
    close(fd);
    if (kept != NULL)
        unlink(tmp);
saved:
    E.saved_at = (long) E.done;
    E.overwrite = false;
    mp_status("wrote %s (%zu lines)", E.path, E.nlines);
    return 0;
}

// The terminal is gone, or the program was told to end: what was not saved goes
// beside the file, for the next motepad to point at.
static void mp_rescue(void) {
    char name[4096];
    if (!mp_dirty() || (E.path == NULL && E.nlines == 1 && E.line[0].len == 0))
        return;
    mp_rescue_name(name, sizeof(name));
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    if (!mp_write_document(fd))
        unlink(name);
    close(fd);
}

// ------------------------------------------------------------------ terminal

static void mp_size(void) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        E.cols = ws.ws_col;
        E.rows = ws.ws_row;
    } else {
        // No winsize is not fatal: a pty without one still draws, it just
        // draws for an 80x24 terminal. Refusing to start would be worse.
        E.cols = 80;
        E.rows = 24;
    }
    int digits = 1;
    for (size_t n = E.nlines; n >= 10; n /= 10)
        digits++;
    E.gutter = digits < MP_GUTTER_MIN ? MP_GUTTER_MIN : digits;
    E.gutter += 1;                       // the space after the number
    if (E.cols < E.gutter + 8)
        E.gutter = 0;
    E.rows -= 2;                         // status line and message line
    E.cols -= E.gutter;
    if (E.rows < 1) E.rows = 1;
    if (E.cols < 1) E.cols = 1;
}

static void mp_on_winch(int sig) {
    (void) sig;     // ending the read is all of it: the next drawing asks for the size
}

static void mp_on_end(int sig) {
    (void) sig;
    E.leaving = 1;
}

static int mp_raw_on(void) {
    if (tcgetattr(STDIN_FILENO, &E.saved) != 0)
        return -1;
    struct termios t = E.saved;
    t.c_lflag &= ~(unsigned) (ECHO | ICANON | ISIG | IEXTEN);
    t.c_iflag &= ~(unsigned) (IXON | ICRNL | BRKINT | INPCK | ISTRIP);
    t.c_oflag &= ~(unsigned) OPOST;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &t) != 0)
        return -1;
    E.raw = true;
    // The other screen, so what the shell showed is still there afterwards; and
    // pastes marked as such, so they come in whole.
    static const char on[] = "\x1b[?1049h\x1b[?2004h";
    write(STDOUT_FILENO, on, sizeof(on) - 1);
    return 0;
}

static void mp_raw_off(void) {
    if (!E.raw)
        return;
    static const char off[] = "\x1b[?2004l\x1b[?25h\x1b[0m\x1b[2J\x1b[H\x1b[?1049l";
    write(STDOUT_FILENO, off, sizeof(off) - 1);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &E.saved);
    E.raw = false;
}

// ------------------------------------------------------------------ drawing

struct mp_buf { char *b; size_t len, cap; };

static void mp_append(struct mp_buf *ab, const char *s, size_t len) {
    if (ab->len + len > ab->cap) {
        ab->cap = ab->cap ? ab->cap * 2 : 4096;
        while (ab->cap < ab->len + len)
            ab->cap *= 2;
        ab->b = mp_realloc(ab->b, ab->cap);
    }
    memcpy(ab->b + ab->len, s, len);
    ab->len += len;
}

static void mp_appends(struct mp_buf *ab, const char *s) { mp_append(ab, s, strlen(s)); }

static bool mp_selection(struct mp_pos *from, struct mp_pos *to) {
    struct mp_pos cur = {E.cy, E.cx};
    if (!E.selecting || (cur.y == E.anchor.y && cur.x == E.anchor.x))
        return false;
    bool back = mp_before(cur, E.anchor);
    *from = back ? cur : E.anchor;
    *to = back ? E.anchor : cur;
    return true;
}

// Text drawn into columns [skip, skip + room) of where it is, by DISPLAY column
// and not byte offset, or a line with tabs scrolls out of step with the cursor.
// Half of a wide character at either edge is a space. The bytes from `from` to
// `to` are shown as selected. Returns the columns drawn.
static int mp_draw_text(struct mp_buf *ab, const char *s, size_t n, size_t skip, int room,
                        size_t from, size_t to) {
    int col = 0, left = (int) skip, right = left + room;
    bool rev = false;
    for (size_t i = 0; i < n && col < right;) {
        int32_t cp;
        size_t len = mp_decode(s + i, n - i, &cp);
        int w = mp_char_width(cp, col);
        bool sel = i >= from && i < to;
        if (w == 0 ? col > left : col + w > left) {
            if (sel != rev) {
                mp_appends(ab, sel ? "\x1b[7m" : "\x1b[27m");
                rev = sel;
            }
            char ctl[2] = {'^', (char) (cp ^ 64)};
            if (cp == '\t' || col < left || col + w > right) {
                for (int c = col; c < col + w; c++)
                    if (c >= left && c < right)
                        mp_append(ab, " ", 1);
            } else if (cp >= 0 && (cp < 32 || cp == 127)) {
                mp_append(ab, ctl, 2);
            } else if (cp < 0 || (cp >= 0x80 && cp < 0xa0)) {
                mp_append(ab, "?", 1);
            } else {
                mp_append(ab, s + i, len);
            }
        }
        col += w;
        i += len;
    }
    if (rev)
        mp_appends(ab, "\x1b[27m");
    return col <= left ? 0 : col > right ? room : col - left;
}

static void mp_draw(void) {
    mp_size();
    if (E.cy < E.rowoff)
        E.rowoff = E.cy;
    if (E.cy >= E.rowoff + (size_t) E.rows)
        E.rowoff = E.cy - (size_t) E.rows + 1;
    int cursor = mp_width_to(&E.line[E.cy], E.cx);
    if ((size_t) cursor < E.coloff)
        E.coloff = (size_t) cursor;
    if ((size_t) cursor >= E.coloff + (size_t) E.cols)
        E.coloff = (size_t) (cursor - E.cols + 1);

    struct mp_buf ab = {0};
    mp_appends(&ab, "\x1b[?25l\x1b[H");   // hide cursor, home
    struct mp_pos from, to;
    bool sel = mp_selection(&from, &to);
    char num[64];
    for (int y = 0; y < E.rows; y++) {
        size_t idx = E.rowoff + (size_t) y;
        if (idx < E.nlines) {
            const struct mp_line *l = &E.line[idx];
            if (E.gutter > 0) {
                snprintf(num, sizeof(num), "\x1b[2m%*zu\x1b[0m ", E.gutter - 1, idx + 1);
                mp_appends(&ab, num);
            }
            size_t a = 0, b = 0;
            if (sel && idx >= from.y && idx <= to.y) {
                a = idx == from.y ? from.x : 0;
                b = idx == to.y ? to.x : l->len;
            }
            int drawn = mp_draw_text(&ab, l->s, l->len, E.coloff, E.cols, a, b);
            // The end of a line that is selected too.
            if (sel && idx >= from.y && idx < to.y && drawn < E.cols)
                mp_appends(&ab, "\x1b[7m \x1b[27m");
        } else {
            mp_appends(&ab, "\x1b[2m~\x1b[0m");
        }
        mp_appends(&ab, "\x1b[K\r\n");
    }

    int width = E.cols + E.gutter;
    char where[64];
    snprintf(where, sizeof(where), "%s %zu,%d ", mp_dirty() ? " (modified) " : "  ", E.cy + 1, cursor + 1);
    int room = width - (int) strlen(where) - 1;
    const char *name = E.path != NULL ? E.path : "[no name]";
    mp_appends(&ab, "\x1b[7m ");
    if (room > 0) {
        int drawn = mp_draw_text(&ab, name, strlen(name), 0, room, 0, 0);
        while (drawn++ < room)
            mp_append(&ab, " ", 1);
        mp_appends(&ab, where);
    }
    mp_appends(&ab, "\x1b[0m\x1b[K\r\n");
    // A prompt shows its end, where the typing is.
    size_t skip = E.prompt_col >= width ? (size_t) (E.prompt_col - width + 1) : 0;
    mp_draw_text(&ab, E.status, strlen(E.status), skip, width - 1, 0, 0);
    mp_appends(&ab, "\x1b[K");

    if (E.prompt_col >= 0)
        snprintf(num, sizeof(num), "\x1b[%d;%dH", E.rows + 2, E.prompt_col - (int) skip + 1);
    else
        snprintf(num, sizeof(num), "\x1b[%d;%dH", (int) (E.cy - E.rowoff) + 1,
                 cursor - (int) E.coloff + E.gutter + 1);
    mp_appends(&ab, num);
    mp_appends(&ab, "\x1b[?25h");
    mp_write_all(STDOUT_FILENO, ab.b, ab.len);
    free(ab.b);
}

// ------------------------------------------------------------------ editing

static void mp_insert(const char *s, size_t n, char kind) {
    struct mp_pos from = {E.cy, E.cx}, to = from;
    if (mp_selection(&from, &to))
        kind = 0;
    mp_replace(from, to, s, n, kind);
}

static bool mp_delete_selection(void) {
    struct mp_pos from, to;
    if (!mp_selection(&from, &to))
        return false;
    mp_replace(from, to, "", 0, 0);
    return true;
}

static void mp_backspace(void) {
    struct mp_pos to = {E.cy, E.cx}, from = to;
    if (mp_delete_selection())
        return;
    if (E.cx > 0) {
        from.x = mp_left_of(&E.line[E.cy], E.cx);
    } else if (E.cy > 0) {
        from.y--;
        from.x = E.line[from.y].len;
    }
    mp_replace(from, to, "", 0, 'b');
}

static void mp_delete(void) {
    struct mp_pos from = {E.cy, E.cx}, to = from;
    if (mp_delete_selection())
        return;
    if (E.cx < E.line[E.cy].len) {
        to.x = mp_right_of(&E.line[E.cy], E.cx);
    } else if (E.cy + 1 < E.nlines) {
        to.y++;
        to.x = 0;
    }
    mp_replace(from, to, "", 0, 'd');
}

// ------------------------------------------------------------------ clipboard

// The device's clipboard, where there is one. $MOTEPAD_CLIPBOARD names a file to
// use in its place, or, empty, none: a clipboard of motepad's own.
static const char *mp_clipboard(void) {
    const char *named = getenv("MOTEPAD_CLIPBOARD");
    if (named != NULL)
        return *named != '\0' ? named : NULL;
    struct stat st;
    return stat(MP_CLIPBOARD, &st) == 0 && S_ISCHR(st.st_mode) ? MP_CLIPBOARD : NULL;
}

// Cut and copied text goes there too.
static bool mp_clip_out(void) {
    const char *to = mp_clipboard();
    if (to == NULL || E.nclip > MP_CLIP_MAX)
        return false;
    int fd = open(to, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool ok = mp_write_all(fd, E.clip, E.nclip);
    return close(fd) == 0 && ok;
}

static char *mp_clip_in(size_t *len) {
    const char *from = mp_clipboard();
    *len = 0;
    if (from == NULL)
        return NULL;
    int fd = open(from, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    size_t cap = 65536;
    char *t = mp_realloc(NULL, cap);
    ssize_t n;
    while ((n = read(fd, t + *len, cap - *len)) > 0) {
        *len += (size_t) n;
        if (*len == cap)
            t = mp_realloc(t, cap *= 2);
    }
    close(fd);
    if (n < 0 || *len == 0) {
        free(t);
        *len = 0;
        return NULL;
    }
    return t;
}

// Line ends as the document has them.
static size_t mp_unix_lines(char *s, size_t n) {
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\r') {
            if (i + 1 < n && s[i + 1] == '\n')
                continue;
            s[out++] = '\n';
        } else {
            s[out++] = s[i];
        }
    }
    s[out] = '\0';
    return out;
}

static void mp_copied(const char *verb) {
    size_t lines = 0;
    for (size_t i = 0; i < E.nclip; i++)
        lines += E.clip[i] == '\n';
    bool device = mp_clip_out();
    if (lines > 0)
        mp_status("%s %zu line%s%s", verb, lines, lines == 1 ? "" : "s", device ? ", also for other apps" : "");
    else
        mp_status("%s%s", verb, device ? ", also for other apps" : "");
}

// What Ctrl-C and Ctrl-X take when nothing is selected, and Ctrl-K always: the
// line, its end included. The last line has none, and lends its text one.
static void mp_take(bool cut, bool line, bool more) {
    struct mp_pos from = {E.cy, 0}, to = from;
    bool ours = !line && mp_selection(&from, &to);
    char *t;
    size_t n;
    if (ours) {
        t = mp_text(from, to, &n);
    } else {
        struct mp_line *l = &E.line[E.cy];
        t = mp_realloc(NULL, l->len + 2);
        if (l->len > 0)
            memcpy(t, l->s, l->len);
        n = l->len;
        t[n++] = '\n';
        t[n] = '\0';
        from = (struct mp_pos) {E.cy, 0};
        if (E.cy + 1 < E.nlines) {
            to = (struct mp_pos) {E.cy + 1, 0};
        } else {
            to = (struct mp_pos) {E.cy, l->len};
            if (E.cy > 0)
                from = (struct mp_pos) {E.cy - 1, E.line[E.cy - 1].len};
        }
        if (E.nlines == 1 && l->len == 0) {   // an empty document has no line to take
            free(t);
            return;
        }
    }
    if (more) {
        E.clip = mp_realloc(E.clip, E.nclip + n + 1);
        memcpy(E.clip + E.nclip, t, n + 1);
        E.nclip += n;
        free(t);
    } else {
        free(E.clip);
        E.clip = t;
        E.nclip = n;
    }
    if (cut) {
        mp_replace(from, to, "", 0, 0);
        if (!ours)
            E.cx = 0;
    } else {
        E.selecting = E.mark = false;
    }
    mp_copied(cut ? "cut" : "copied");
}

static void mp_paste(void) {
    size_t n;
    char *t = mp_clip_in(&n);
    if (t != NULL) {
        n = mp_unix_lines(t, n);     // mp_clip_in leaves room for the NUL
        mp_insert(t, n, 0);
        free(t);
    } else if (E.nclip > 0) {
        mp_insert(E.clip, E.nclip, 0);
    } else {
        mp_status("nothing to paste");
    }
}

// ------------------------------------------------------------------ input

enum {
    MP_LEFT = 1000, MP_RIGHT, MP_UP, MP_DOWN,
    MP_HOME, MP_END, MP_PGUP, MP_PGDN, MP_DEL,
    MP_PASTE,       // a paste from the terminal: E.paste, E.npaste
    MP_NONE,        // nothing to act on: a resize, a key that means nothing here
    MP_SHIFT = 1 << 16, MP_CTRL = 1 << 17,
};

// The next byte of input, waiting `timeout` ms (-1: for ever). -1: there is none
// to come; -2: not in time, or a signal arrived.
static int mp_read_byte(int timeout) {
    if (E.inpos < E.inlen)
        return (unsigned char) E.in[E.inpos++];
    if (E.leaving)
        return -1;
    if (E.in == NULL)
        E.in = mp_realloc(NULL, 4096);
    if (timeout >= 0) {
        struct pollfd p = {.fd = STDIN_FILENO, .events = POLLIN};
        if (poll(&p, 1, timeout) <= 0)
            return -2;
    }
    ssize_t n = read(STDIN_FILENO, E.in, 4096);
    if (n < 0 && errno == EINTR)
        return E.leaving ? -1 : -2;
    if (n <= 0)
        return -1;
    E.inlen = (size_t) n;
    E.inpos = 1;
    return (unsigned char) E.in[0];
}

// A paste, up to the sequence that ends it.
static int mp_read_paste(void) {
    static const char end[] = "\x1b[201~";
    size_t n = 0, cap = 4096;
    char *t = mp_realloc(NULL, cap);
    for (;;) {
        int c = mp_read_byte(2000);
        if (c < 0)
            break;
        if (n + 2 > cap)
            t = mp_realloc(t, cap *= 2);
        t[n++] = (char) c;
        if (n >= sizeof(end) - 1 && memcmp(t + n - (sizeof(end) - 1), end, sizeof(end) - 1) == 0) {
            n -= sizeof(end) - 1;
            break;
        }
    }
    free(E.paste);
    E.paste = t;
    E.npaste = mp_unix_lines(t, n);
    return MP_PASTE;
}

static int mp_read_key(void) {
    int c = mp_read_byte(-1);
    if (c == -2)
        return MP_NONE;     // SIGWINCH, every time the window is dragged: draw again
    if (c != '\x1b')
        return c;

    // The Esc key alone, or the start of a sequence, which comes all at once.
    c = mp_read_byte(100);
    if (c < 0 || c == '\x1b')
        return '\x1b';
    if (c < 32 || c == 127) {
        E.inpos--;          // a control key straight after Esc is one of its own
        return '\x1b';
    }
    if (c != '[' && c != 'O')
        return MP_NONE;
    int param[2] = {0, 0}, np = 0;
    bool ss3 = c == 'O';
    for (int i = 0; i < 32; i++) {
        c = mp_read_byte(100);
        if (c < 0)
            return MP_NONE;
        if (c >= '0' && c <= '9') {
            if (np < 2 && param[np] < 1000)
                param[np] = param[np] * 10 + c - '0';
        } else if (c == ';') {
            np++;
        } else if (c >= 0x40 && c <= 0x7e) {
            break;
        }
        if (ss3 && !(c >= '0' && c <= '9'))
            break;
    }
    int mod = param[1] > 0 ? param[1] - 1 : 0;
    int with = (mod & 1 ? MP_SHIFT : 0) | (mod & 4 ? MP_CTRL : 0);
    switch (c) {
        case 'A': return MP_UP | with;
        case 'B': return MP_DOWN | with;
        case 'C': return MP_RIGHT | with;
        case 'D': return MP_LEFT | with;
        case 'H': return MP_HOME | with;
        case 'F': return MP_END | with;
        case '~':
            switch (param[0]) {
                case 1: case 7: return MP_HOME | with;
                case 3: return MP_DEL;
                case 4: case 8: return MP_END | with;
                case 5: return MP_PGUP | with;
                case 6: return MP_PGDN | with;
                case 200: return mp_read_paste();
            }
    }
    return MP_NONE;
}

// The whole of a character whose first byte has been read.
static size_t mp_read_char(int c, char out[5]) {
    size_t want = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1, n = 0;
    out[n++] = (char) c;
    while (n < want) {
        c = mp_read_byte(100);
        if (c < 0)
            break;
        if ((c & 0xc0) != 0x80) {
            E.inpos--;      // the next character's
            break;
        }
        out[n++] = (char) c;
    }
    out[n] = '\0';
    return n;
}

// A one-line prompt on the message row. Returns a malloc'd answer, or NULL if
// the user pressed Escape -- which every caller treats as "do nothing", so
// there is always a way out of a prompt entered by accident.
static char *mp_prompt(const char *label) {
    struct mp_line a = {0};
    char *answer = NULL;
    for (;;) {
        mp_status("%s%.*s", label, (int) a.len, a.s != NULL ? a.s : "");
        struct mp_line shown = {.s = E.status, .len = strlen(E.status)};
        E.prompt_col = mp_width_to(&shown, shown.len);
        mp_draw();
        int c = mp_read_key();
        if (c == '\x1b' || c == -1)
            break;
        if (c == '\r' || c == '\n') {
            answer = mp_dup(a.s != NULL ? a.s : "", a.len);
            break;
        }
        if (c == 127 || c == 8) {
            a.len = mp_left_of(&a, a.len);
        } else if (c == MP_PASTE) {
            const char *nl = memchr(E.paste, '\n', E.npaste);
            mp_line_append(&a, E.paste, nl != NULL ? (size_t) (nl - E.paste) : E.npaste);
        } else if (c >= 32 && c < 256) {
            char ch[5];
            mp_line_append(&a, ch, mp_read_char(c, ch));
        }
        if (a.len > sizeof(E.status) - 64)
            a.len = mp_left_of(&a, a.len);
    }
    free(a.s);
    E.prompt_col = -1;
    mp_status("%s", "");
    return answer;
}

static void mp_find(void) {
    char *q = mp_prompt("find: ");
    if (q == NULL)
        return;
    if (*q != '\0')
        snprintf(E.find, sizeof(E.find), "%s", q);
    free(q);
    size_t len = strlen(E.find);
    if (len == 0)
        return;
    // Search forward from just after the cursor, then wrap, to the line it
    // started on again. An empty answer repeats the last search.
    for (size_t n = 0; n <= E.nlines; n++) {
        size_t y = (E.cy + n) % E.nlines;
        const struct mp_line *l = &E.line[y];
        for (size_t x = n == 0 ? E.cx + 1 : 0; x + len <= l->len; x++) {
            if (memcmp(l->s + x, E.find, len) == 0) {
                E.selecting = E.mark = false;
                mp_cursor((struct mp_pos) {y, x});
                mp_status("found \"%s\"", E.find);
                return;
            }
        }
    }
    mp_status("not found: %s", E.find);
}

static void mp_goto_line(void) {
    char *a = mp_prompt("go to line: ");
    if (a == NULL)
        return;
    long n = strtol(a, NULL, 10);
    free(a);
    if (n < 1)
        n = 1;
    if ((size_t) n > E.nlines)
        n = (long) E.nlines;
    E.selecting = E.mark = false;
    mp_cursor((struct mp_pos) {(size_t) n - 1, 0});
}

static void mp_save_key(void) {
    if (E.path == NULL) {
        char *name = mp_prompt("save as: ");
        if (name == NULL || *name == '\0') {
            free(name);
            return;
        }
        E.path = name;
        if (mp_save() != 0 && !E.overwrite) {   // that name will not do: ask again next time
            free(E.path);
            E.path = NULL;
        }
        return;
    }
    mp_save();
}

static bool mp_word_byte(unsigned char c) {
    return c >= 0x80 || c == '_' || (c >= '0' && c <= '9') ||
           ((c | 32) >= 'a' && (c | 32) <= 'z');
}

static void mp_move(int key) {
    const struct mp_line *l = &E.line[E.cy];
    bool vertical = key == MP_UP || key == MP_DOWN || key == MP_PGUP || key == MP_PGDN;
    if (!vertical)
        E.goal = -1;
    else if (E.goal < 0)
        E.goal = mp_width_to(l, E.cx);
    switch (key) {
        case MP_HOME: E.cx = 0; break;
        case MP_END: E.cx = l->len; break;
        case MP_HOME | MP_CTRL: E.cy = E.cx = 0; break;
        case MP_END | MP_CTRL:
            E.cy = E.nlines - 1;
            E.cx = E.line[E.cy].len;
            break;
        case MP_LEFT: case MP_LEFT | MP_CTRL:
            if (E.cx == 0) {
                if (E.cy > 0)
                    E.cx = E.line[--E.cy].len;
                break;
            }
            E.cx = mp_left_of(l, E.cx);
            if (key & MP_CTRL) {
                while (E.cx > 0 && !mp_word_byte((unsigned char) l->s[E.cx]))
                    E.cx = mp_left_of(l, E.cx);
                while (E.cx > 0 && mp_word_byte((unsigned char) l->s[mp_left_of(l, E.cx)]))
                    E.cx = mp_left_of(l, E.cx);
            }
            break;
        case MP_RIGHT: case MP_RIGHT | MP_CTRL:
            if (E.cx == l->len) {
                if (E.cy + 1 < E.nlines) {
                    E.cy++;
                    E.cx = 0;
                }
                break;
            }
            if (!(key & MP_CTRL)) {
                E.cx = mp_right_of(l, E.cx);
                break;
            }
            while (E.cx < l->len && !mp_word_byte((unsigned char) l->s[E.cx]))
                E.cx = mp_right_of(l, E.cx);
            while (E.cx < l->len && mp_word_byte((unsigned char) l->s[E.cx]))
                E.cx = mp_right_of(l, E.cx);
            break;
        case MP_UP: E.cy -= E.cy > 0; break;
        case MP_DOWN: E.cy += E.cy + 1 < E.nlines; break;
        case MP_PGUP: E.cy = E.cy > (size_t) E.rows ? E.cy - (size_t) E.rows : 0; break;
        case MP_PGDN:
            E.cy += (size_t) E.rows;
            if (E.cy >= E.nlines)
                E.cy = E.nlines - 1;
            break;
    }
    if (vertical)
        E.cx = mp_at_column(&E.line[E.cy], E.goal);
}

// ------------------------------------------------------------ workspace handoff

// Read /proc/ish/workspace and, if this session is Workspace-hosted, ask the
// app to open `path` in the GUI MotePad instead. Returns true when the handoff
// happened and there is nothing left to do here.
static bool mp_handoff(const char *path) {
    int fd = open("/proc/ish/workspace", O_RDONLY);
    if (fd < 0)
        return false;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    if (strncmp(buf, "hosted=1", 8) != 0)
        return false;

    // The bridge takes absolute paths only -- the app has no idea what this
    // process's cwd is, and may look at the request after the process is gone.
    char abs[1024];
    if (path[0] == '/') {
        snprintf(abs, sizeof(abs), "%s", path);
    } else {
        char cwd[768];
        if (getcwd(cwd, sizeof(cwd)) == NULL)
            return false;
        if (snprintf(abs, sizeof(abs), "%s/%s", cwd, path) >= (int) sizeof(abs))
            return false;
    }

    char req[1100];
    int len = snprintf(req, sizeof(req), "open motepad %s\n", abs);
    if (len < 0 || len >= (int) sizeof(req))
        return false;
    fd = open("/proc/ish/workspace", O_WRONLY);
    if (fd < 0)
        return false;
    bool ok = write(fd, req, (size_t) len) == len;
    close(fd);
    if (ok) {
        printf("motepad: opened %s in the Workspace applet (-t edits here instead)\n", abs);
        fflush(stdout);   // see mp_usage
    }
    return ok;
}

// ------------------------------------------------------------- selftest

// --selftest has to write somewhere to exercise the save path, and the one
// thing no root guarantees is any particular directory: the first version
// hardcoded /realmnt, a development mount main.c makes for host-fs
// reproductions, so a root without it reported save=FAILED for a perfectly
// healthy editor -- the exact opposite of what a check that exists to acquit
// the editor is for. These are the places a guest can be expected to have,
// tried in turn.
//
// mkdtemp is the probe as much as the choice: it proves a directory is there
// and writable with the same call that reserves the name, so there is no
// access() race and no second guess. A directory of our own also keeps a
// world-writable /tmp from being able to aim the save at a name somebody else
// already owns.
static char *mp_selftest_dir(char *buf, size_t bufsz) {
    const char *cand[4];
    int n = 0;
    const char *tmpdir = getenv("TMPDIR");
    if (tmpdir != NULL && tmpdir[0] == '/')
        cand[n++] = tmpdir;
    cand[n++] = "/tmp";
    cand[n++] = "/var/tmp";
    cand[n++] = ".";        // last resort: wherever the caller ran it from
    for (int i = 0; i < n; i++) {
        size_t len = strlen(cand[i]);
        while (len > 0 && cand[i][len - 1] == '/')
            len--;          // "/tmp/" and "/tmp" name one directory
        if (snprintf(buf, bufsz, "%.*s/motepad-selftest.XXXXXX",
                     (int) len, cand[i]) >= (int) bufsz)
            continue;
        if (mkdtemp(buf) != NULL)
            return buf;
    }
    return NULL;
}

// save=ok meant only that write-and-rename returned 0. Reading the file back
// is what makes it mean the bytes on disk are the document, which is the claim
// the line is actually making.
static bool mp_selftest_saved(const char *path, const char *want) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    char got[64];
    size_t have = 0;
    ssize_t n;
    while (have < sizeof(got) &&
           (n = read(fd, got + have, sizeof(got) - have)) > 0)
        have += (size_t) n;
    close(fd);
    size_t wantlen = strlen(want);
    return have == wantlen && memcmp(got, want, wantlen) == 0;
}

// The check made the directory, so the check removes it -- a diagnostic that
// litters is one people stop running. mp_save unlinks its own temp file on the
// failures it notices, but not on a rename that half-happened.
static void mp_selftest_cleanup(const char *dir, const char *file) {
    char tmp[1024];
    int len = snprintf(tmp, sizeof(tmp), "%s.motepad.tmp", file);
    if (len > 0 && len < (int) sizeof(tmp))
        unlink(tmp);
    unlink(file);
    rmdir(dir);
}

// ------------------------------------------------------------------ main

static void mp_usage(void) {
    printf("usage: motepad [-t] [file]\n"
           "       motepad --selftest [path]   check the editor without a terminal\n"
           "\n"
           "  A plain text editor. Ctrl-S save, Ctrl-Q quit, Ctrl-F find,\n"
           "  Ctrl-G go to line, Ctrl-Z undo, Ctrl-Y redo. Shift with the arrows,\n"
           "  or Ctrl-T and then the arrows, selects; Ctrl-X cut, Ctrl-C copy,\n"
           "  Ctrl-V paste, Ctrl-K cut line. Ctrl-A/Ctrl-E line ends.\n"
           "\n"
           "  Under Workspace, `motepad file` hands the file to the GUI applet.\n"
           "  -t edits in the terminal instead.\n");
    // A native program is a function call into a process that keeps running
    // afterwards -- nothing drains stdio on the way out, so an unflushed
    // buffer is simply lost. This cost the first --help its entire output.
    fflush(stdout);
}

int native_motepad_main(int argc, char *const argv[], char *const envp[]) {
    (void) envp;
    bool force_terminal = false;
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--terminal") == 0) {
            force_terminal = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            mp_usage();
            return 0;
        } else if (strcmp(argv[i], "--selftest") == 0) {
            // Exercises the document model and the save path with no terminal
            // involved, so a failure here is the editor's and not the tty's.
            // Kept in the program rather than a separate test because a native
            // program cannot be linked into the tier0 harness -- it is host
            // code inside the emulator, not a guest ELF.
            mp_forget();
            mp_open_lines(0, 1);

            // Takes an optional path. Given one the caller owns it, and it
            // is left behind to look at; without one the check picks a
            // directory of its own (mp_selftest_dir) and takes it away again,
            // so running the check leaves no trace.
            const char *given = (i + 1 < argc && argv[i + 1][0] != '-')
                ? argv[++i] : NULL;
            if (given != NULL && given[0] == '\0') {
                fprintf(stderr, "motepad: --selftest: empty path\n");
                return 2;
            }
            char dir[512] = "", file[1024];
            file[0] = '\0';
            bool owned = false;         // we made the directory, so we remove it
            if (given != NULL) {
                if (snprintf(file, sizeof(file), "%s", given) >= (int) sizeof(file)) {
                    fprintf(stderr, "motepad: --selftest path too long\n");
                    return 2;
                }
            } else if (mp_selftest_dir(dir, sizeof(dir)) != NULL) {
                snprintf(file, sizeof(file), "%s/doc.txt", dir);
                owned = true;
            }
            if (file[0] != '\0')
                E.path = strdup(file);

            const char *first = "hello", *second = "world";
            for (const char *q = first; *q; q++)
                mp_insert((char[2]) {*q}, 1, 'i');
            mp_insert("\n", 1, 0);
            for (const char *q = second; *q; q++)
                mp_insert((char[2]) {*q}, 1, 'i');
            // Backspace over the 'd', then retype it: exercises deletion and
            // the cursor bookkeeping, not just append.
            mp_backspace();
            mp_insert("d", 1, 'i');
            // Home, then delete the leading 'w', then put it back.
            E.cx = 0;
            mp_delete();
            mp_insert("w", 1, 'i');
            // All of it undone, and done again.
            while (E.done > 0)
                mp_undo();
            bool undone = E.nlines == 1 && E.line[0].len == 0;
            while (E.done < E.nops)
                mp_redo();

            // A root with nowhere to write is not a broken editor, and keeping
            // the two apart is the point: skipped and FAILED are different
            // answers and carry different exit statuses.
            const char *save;
            bool save_failed = false;
            if (E.path == NULL) {
                save = "skipped";
                mp_status("nowhere to write: tried $TMPDIR, /tmp, /var/tmp and .");
            } else if (mp_save() != 0) {
                save = "FAILED";
                save_failed = true;
            } else if (!mp_selftest_saved(E.path, "hello\nworld\n")) {
                save = "FAILED";
                save_failed = true;
                mp_status("wrote %s, but it does not read back as the document", file);
            } else {
                save = "ok";
            }
            if (owned) {
                mp_selftest_cleanup(dir, file);
                // The status names a path that is already gone, so say so --
                // otherwise the first thing anyone does is cat it. Copied out
                // first: mp_status would be formatting E.status into itself.
                if (!save_failed) {
                    char was[sizeof(E.status)];
                    snprintf(was, sizeof(was), "%s", E.status);
                    mp_status("%s, then removed", was);
                }
            }

            // Guard the report itself: too few lines is one of the failures
            // this is here to catch, and printing E.line[1] regardless would
            // crash on exactly the run that had something to say.
            struct mp_line none = { (char *) "", 0, 0 };
            const struct mp_line *l1 = E.nlines > 0 ? &E.line[0] : &none;
            const struct mp_line *l2 = E.nlines > 1 ? &E.line[1] : &none;
            printf("selftest: lines=%zu save=%s (%s) l1=\"%.*s\" l2=\"%.*s\"\n",
                   E.nlines, save, E.status,
                   (int) l1->len, l1->s, (int) l2->len, l2->s);
            fflush(stdout);

            bool model_ok = undone && E.nlines == 2 &&
                l1->len == 5 && memcmp(l1->s, "hello", 5) == 0 &&
                l2->len == 5 && memcmp(l2->s, "world", 5) == 0;
            if (!model_ok || save_failed)
                return 1;               // a real defect: the model or the save
            return E.path != NULL ? 0 : 3;   // 3: editor fine, root unwritable
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "motepad: unknown option %s\n", argv[i]);
            return 2;
        } else {
            path = argv[i];
        }
    }

    if (path != NULL && !force_terminal && mp_handoff(path))
        return 0;

    mp_forget();
    if (path != NULL) {
        if (mp_open(path) != 0) {
            fprintf(stderr, "motepad: %s: %s\n", path,
                    errno == EINVAL ? "not a regular file" : strerror(errno));
            mp_forget();
            return 1;
        }
    } else {
        mp_open_lines(0, 1);
        mp_status("Ctrl-S saves, Ctrl-Q quits, Ctrl-Z undoes");
    }

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        fprintf(stderr, "motepad: not a terminal (use the Workspace applet, or redirect nothing)\n");
        mp_forget();
        return 1;
    }
    if (mp_raw_on() != 0) {
        fprintf(stderr, "motepad: cannot set raw mode: %s\n", strerror(errno));
        mp_forget();
        return 1;
    }
    // Without SA_RESTART, which signal() would ask for: each has to end the read.
    struct sigaction sa = {.sa_handler = mp_on_winch};
    sigaction(SIGWINCH, &sa, NULL);
    sa.sa_handler = mp_on_end;
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    bool quit_confirm = false;
    int last = 0, status = 0;
    for (;;) {
        // Not while more is waiting: a paste from a terminal that does not mark
        // them would be drawn a letter at a time.
        if (E.inpos == E.inlen)
            mp_draw();
        int c = mp_read_key();
        if (c == -1) {
            mp_rescue();
            status = 1;
            break;
        }
        if (c == MP_NONE)
            continue;

        // Any key that is not Ctrl-Q cancels a pending quit confirmation, so a
        // stray Ctrl-Q followed by typing cannot discard the buffer later.
        if (c != 17)
            quit_confirm = false;
        if (c != 19)
            E.overwrite = false;
        mp_status("%s", "");
        char kind = E.last_kind;
        E.last_kind = 0;    // whatever comes next is an undo of its own, but for:

        int key = c & ~MP_SHIFT;
        if (c == 1)
            key = MP_HOME;
        else if (c == 5)
            key = MP_END;
        if (key >= MP_LEFT && (key & ~MP_CTRL) <= MP_PGDN) {
            if ((c & MP_SHIFT) && !E.selecting) {
                E.selecting = true;
                E.anchor = (struct mp_pos) {E.cy, E.cx};
            } else if (!(c & MP_SHIFT) && !E.mark) {
                E.selecting = false;
            }
            mp_move(key);
            last = c;
            continue;
        }

        switch (c) {
            case 17:   // Ctrl-Q
                if (mp_dirty() && !quit_confirm) {
                    quit_confirm = true;
                    mp_status("unsaved changes -- Ctrl-Q again to discard, Ctrl-S to save");
                    break;
                }
                goto done;
            case 19: mp_save_key(); break;                       // Ctrl-S
            case 6: mp_find(); break;                            // Ctrl-F
            case 7: mp_goto_line(); break;                       // Ctrl-G
            case 26: mp_undo(); break;                           // Ctrl-Z
            case 25: mp_redo(); break;                           // Ctrl-Y
            case 3: mp_take(false, false, false); break;         // Ctrl-C
            case 24: mp_take(true, false, false); break;         // Ctrl-X
            case 11: mp_take(true, true, last == 11); break;     // Ctrl-K, and more of them
            case 22: mp_paste(); break;                          // Ctrl-V
            case 0: case 20:                                     // Ctrl-Space, Ctrl-T
                E.selecting = E.mark = !E.mark;
                E.anchor = (struct mp_pos) {E.cy, E.cx};
                if (E.mark)
                    mp_status("selecting: move, then Ctrl-C copy or Ctrl-X cut; Esc to stop");
                break;
            case '\x1b': E.selecting = E.mark = false; break;
            case MP_PASTE: mp_insert(E.paste, E.npaste, 0); break;
            case MP_DEL:
                E.last_kind = kind;
                mp_delete();
                break;
            case 127: case 8:
                E.last_kind = kind;
                mp_backspace();
                break;
            case '\r': case '\n': mp_insert("\n", 1, 0); break;
            default:
                // Printable ASCII, a tab and every UTF-8 byte. Control characters
                // other than the ones handled above are dropped rather than
                // inserted -- a stray escape sequence should not end up in the
                // file.
                if (c == '\t' || (c >= 32 && c < 256)) {
                    char ch[5];
                    size_t n = mp_read_char(c, ch);
                    E.last_kind = kind;
                    mp_insert(ch, n, 'i');
                }
                break;
        }
        last = c;
    }

done:
    mp_raw_off();
    mp_forget();
    return status;
}
