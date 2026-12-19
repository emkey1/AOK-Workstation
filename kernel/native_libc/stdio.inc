// Part of kernel/native_libc.c, which #includes it here: stdio.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ------------------------------------------------------------------- stdio

// funopen() gives a real FILE* driven by our callbacks, which is what lets the
// ~1600 fprintf/fputs/fread/fwrite/fclose call sites keep working untouched:
// only where the handle comes from changes.
//
// While one of these callbacks is on the stack, host stdio HOLDS the FILE's
// lock -- fwrite/getdelim lock the stream for their whole call, the blocking
// I/O included. Dying here (receive_signals' default action for a fatal
// signal does not return) abandons that lock, and Darwin never releases a
// mutex whose owner thread is gone: one native program killed mid-write --
// SIGPIPE from `yes | head -1` was the reproducer -- left its stdout wrapper
// locked forever, and every later native program's first stdio read hung in
// __srefill's _fwalk(lflush) walking onto it. That is the terminal-hangs-
// before-prompt wedge, the second instance of the 1d8eaae0d class.
//
// So the callbacks bracket themselves with a depth marker, and
// native_checkpoint defers fatal delivery (and handler delivery, which can
// longjmp out of host frames the same way) while it is set: the callback
// instead fails with the error the interrupted syscall produced, stdio
// returns through its own unlock, and the program dies at its next signal
// checkpoint outside stdio -- usually its own clean exit(), which also
// flushes and closes its streams properly. nlibc_stdio_defer_fatal() carries
// a give-up limit so a pathological program looping on stdio errors without
// ever leaving stdio still dies (leaking its lock, which fully-buffered
// native stdin -- see nlibc_std_stream -- has made harmless to bystanders).
static __thread int nlibc_stdio_depth;
static __thread unsigned nlibc_stdio_deferred;
#define NLIBC_STDIO_DEFER_LIMIT 1000

bool nlibc_delivery_deferred(void) {
    return nlibc_stdio_depth > 0 && nlibc_stdio_deferred <= NLIBC_STDIO_DEFER_LIMIT;
}

bool nlibc_stdio_defer_fatal(void) {
    if (nlibc_stdio_depth <= 0) {
        nlibc_stdio_deferred = 0; // safe point: death releases nothing owned
        return false;
    }
    if (++nlibc_stdio_deferred > NLIBC_STDIO_DEFER_LIMIT)
        return false;
    return true;
}

static int nlibc_file_read(void *cookie, char *buf, int n) {
    nlibc_stdio_depth++;
    ssize_t res = nlibc_read((int) (intptr_t) cookie, buf, (size_t) n);
    nlibc_stdio_depth--;
    return (int) res;
}
static int nlibc_file_write(void *cookie, const char *buf, int n) {
    nlibc_stdio_depth++;
    ssize_t res = nlibc_write((int) (intptr_t) cookie, buf, (size_t) n);
    nlibc_stdio_depth--;
    return (int) res;
}
#if !defined(__linux__)
// fpos_t is an integer on Darwin and an opaque struct on glibc, so this
// BSD-shaped hook only exists where funopen does.
static fpos_t nlibc_file_seek(void *cookie, fpos_t off, int whence) {
    nlibc_stdio_depth++;
    fpos_t res = nlibc_lseek((int) (intptr_t) cookie, (off_t) off, whence);
    nlibc_stdio_depth--;
    return res;
}
#endif
#if defined(__linux__)
// glibc has no funopen. fopencookie is the same idea with a different shape:
// the read/write hooks take and return ssize_t rather than int, and seek is
// handed a pointer to an off64_t that it must UPDATE, returning 0 or -1, where
// BSD's returns the new offset. Adapters rather than rewritten callbacks, so
// the Darwin path -- the one that ships -- keeps using its own hooks unchanged.
static ssize_t nlibc_cookie_read(void *cookie, char *buf, size_t n) {
    nlibc_stdio_depth++;
    ssize_t res = (ssize_t) nlibc_read((int) (intptr_t) cookie, buf, n);
    nlibc_stdio_depth--;
    return res;
}
static ssize_t nlibc_cookie_write(void *cookie, const char *buf, size_t n) {
    nlibc_stdio_depth++;
    ssize_t res = (ssize_t) nlibc_write((int) (intptr_t) cookie, buf, n);
    nlibc_stdio_depth--;
    return res;
}
static int nlibc_cookie_seek(void *cookie, __off64_t *off, int whence) {
    nlibc_stdio_depth++;
    off_t res = nlibc_lseek((int) (intptr_t) cookie, (off_t) *off, whence);
    nlibc_stdio_depth--;
    if (res < 0)
        return -1;
    *off = (__off64_t) res;
    return 0;
}
#endif

static int nlibc_file_close(void *cookie) {
    return nlibc_close((int) (intptr_t) cookie);
}
// The standard streams must not close the guest's fd 0/1/2 when the FILE is
// closed or the program exits.
static int nlibc_file_close_noop(void *cookie) { (void) cookie; return 0; }

// Which guest fd a stream was built over, so fileno() can answer.
//
// This is not a nicety. A funopen stream has NO underlying descriptor, so the
// host's fileno() returns -1 and sets EBADF -- and bash decides whether it is
// interactive with `isatty(fileno(stdin)) && isatty(fileno(stderr))`. Both
// became isatty(-1), so an interactive native bash concluded it was not one,
// read its input as a script, hit EOF and exited immediately. The stray EBADF
// is also what turned up in an unrelated message ("setlocale: ... Bad file
// descriptor"), because errno was still set from it.
//
// fileno was on check-native-libc.py's PURE list, described as safe because
// every FILE* a native program holds is one the shim made. That was the wrong
// conclusion from a true premise: being ours is exactly WHY fileno cannot be
// left to the host -- the answer is a property of where the stream came from.
// owner: which thread built the stream. A native program is a C function on a
// guest task's thread, so "this program's streams" is exactly "this thread's"
// -- the same reasoning that makes nlibc_std thread-local. fflush(NULL) needs
// it to flush the caller's streams instead of every native program's at once.
struct nlibc_stream { struct nlibc_stream *next; FILE *file; int fd; pthread_t owner; };
static struct nlibc_stream *nlibc_streams;
static pthread_mutex_t nlibc_stream_lock = PTHREAD_MUTEX_INITIALIZER;

static void nlibc_stream_remember(FILE *file, int fd) {
    struct nlibc_stream *s = malloc(sizeof(*s));
    if (s == NULL)
        return;   // fileno degrades to -1 for this stream; nothing else breaks
    s->file = file;
    s->fd = fd;
    s->owner = pthread_self();
    pthread_mutex_lock(&nlibc_stream_lock);
    s->next = nlibc_streams;
    nlibc_streams = s;
    pthread_mutex_unlock(&nlibc_stream_lock);
}

// Drop a stream from the registry. The list is keyed by FILE* address, so an
// entry left behind after the FILE is freed can be matched by a LATER stream
// that malloc happens to place at the same address -- and then fileno() answers
// with the dead stream's descriptor.
static void nlibc_stream_forget(FILE *file) {
    pthread_mutex_lock(&nlibc_stream_lock);
    struct nlibc_stream **link = &nlibc_streams;
    while (*link != NULL) {
        if ((*link)->file == file) {
            struct nlibc_stream *dead = *link;
            *link = dead->next;
            free(dead);
            break;
        }
        link = &(*link)->next;
    }
    pthread_mutex_unlock(&nlibc_stream_lock);
}

int nlibc_fileno(FILE *file) {
    if (file == NULL)
        return nlibc_fail(_EBADF);
    pthread_mutex_lock(&nlibc_stream_lock);
    for (struct nlibc_stream *s = nlibc_streams; s != NULL; s = s->next)
        if (s->file == file) {
            int fd = s->fd;
            pthread_mutex_unlock(&nlibc_stream_lock);
            return fd;
        }
    pthread_mutex_unlock(&nlibc_stream_lock);
    // Not one of ours -- open_memstream, say. The host's answer is the right
    // one there, because the stream really is the host's.
    return fileno(file);
}

// Which way a stream goes. funopen() infers the direction from which callbacks
// it is handed, and getting that wrong is not cosmetic -- see below.
enum nlibc_stream_dir { NLIBC_RD, NLIBC_WR, NLIBC_RDWR };

// The direction a mode string asks for, the way fopen reads it: "r" reads, "w"
// and "a" write, and a '+' anywhere makes it both.
static enum nlibc_stream_dir nlibc_mode_dir(const char *mode) {
    if (mode == NULL || mode[0] == '\0')
        return NLIBC_RDWR;    // no claim made; assume the permissive thing
    if (strchr(mode, '+') != NULL)
        return NLIBC_RDWR;
    return mode[0] == 'r' ? NLIBC_RD : NLIBC_WR;
}

// The direction MUST be the stream's real one, not a permissive "both".
//
// funopen() records it as the FILE's direction flag: a write callback alone
// yields __SWR, a read callback alone __SRD, and both together __SRW -- which
// means "read/write, direction not yet decided". For an __SRW stream stdio
// leaves __SWR clear until __swsetup() runs on the first write, and __sflush()
// -- what fflush() is -- opens with `if ((flags & __SWR) == 0) return 0`. A
// stream that stdio does not believe has been written to CANNOT BE FLUSHED.
//
// That is normally invisible, because everything that writes goes through
// __swsetup first. Everything except putc()'s inline fast path, which stores
// straight into the buffer whenever _w > 0 -- and _w is set to the buffer size,
// without __SWR, by fpurge() and by setvbuf(). So:
//
//   zsh's init.c    setvbuf(stdout, outbuf, _IOFBF, BUFSIZ)
//   zsh's redup()   fpurge(stdout) before dup2'ing a redirect onto fd 1
//                     -> _w = 1024, __SWR still clear
//   printf's        putc(c, fout) per literal character
//                     -> five bytes in the buffer, __SWR still clear
//   bin_print's     fflush(fout) -> __sflush -> no __SWR -> returns 0, writes
//                   NOTHING and reports success
//   zsh's redup()   fpurge(stdout) restoring fd 1 -> buffer discarded
//
// and `printf plain > file` wrote an empty file, silently, while `print plain >
// file` worked -- print reaches the buffer through fwrite(), which does call
// __swsetup. The bytes were not misdirected, they were dropped.
//
// Passing the real direction removes the whole failure mode rather than that
// one path through it: a shim stream now carries exactly the direction bits a
// host stream opened the same way carries, so __SWR is set from the start on
// everything opened for writing, exactly as it is on the host's own stdout.
static FILE *nlibc_file_wrap(int fd, int closes_fd, enum nlibc_stream_dir dir) {
#if defined(__linux__)
    cookie_io_functions_t hooks = {
        .read  = dir == NLIBC_WR ? NULL : nlibc_cookie_read,
        .write = dir == NLIBC_RD ? NULL : nlibc_cookie_write,
        .seek  = nlibc_cookie_seek,
        .close = closes_fd ? nlibc_file_close : nlibc_file_close_noop,
    };
    // The direction still has to be spelled out, for the reason above: a stream
    // opened for writing must carry the write bit from the start.
    FILE *f = fopencookie((void *) (intptr_t) fd,
            dir == NLIBC_RD ? "r" : (dir == NLIBC_WR ? "w" : "r+"), hooks);
#else
    FILE *f = funopen((void *) (intptr_t) fd,
            dir == NLIBC_WR ? NULL : nlibc_file_read,
            dir == NLIBC_RD ? NULL : nlibc_file_write,
            nlibc_file_seek, closes_fd ? nlibc_file_close : nlibc_file_close_noop);
#endif
    if (f == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    nlibc_stream_remember(f, fd);
    return f;
}

static int nlibc_mode_to_flags(const char *mode) {
    if (mode == NULL || mode[0] == '\0')
        return O_RDONLY;
    int flags;
    switch (mode[0]) {
        case 'r': flags = strchr(mode, '+') ? O_RDWR : O_RDONLY; break;
        case 'w': flags = (strchr(mode, '+') ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC; break;
        case 'a': flags = (strchr(mode, '+') ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND; break;
        default:  flags = O_RDONLY; break;
    }
    return flags;
}

FILE *nlibc_fopen(const char *path, const char *mode) {
    // 0666, and it MUST be passed: nlibc_open is variadic and reads the mode
    // with va_arg whenever O_CREAT is set, so calling it with two arguments
    // for "w" handed the guest whatever junk was in the third argument slot.
    // The symptom was not a permission oddity but a wrong FILE TYPE -- `dd
    // if=f of=g` created something stat reported as a socket and then failed
    // with ENXIO opening it -- and it was intermittent, because the junk
    // differed from call to call. 0666 is what glibc and musl's fopen pass;
    // the guest's umask narrows it from there.
    int fd = nlibc_open(path, nlibc_mode_to_flags(mode), 0666);
    if (fd < 0)
        return NULL;
    FILE *f = nlibc_file_wrap(fd, 1, nlibc_mode_dir(mode));
    if (f == NULL)
        nlibc_close(fd);
    return f;
}

// fclose has to drop the registry entry, or the entry outlives the FILE.
//
// The registry is keyed by FILE* address and libc hands the same FILE slot back
// out to a later fopen -- the hazard nlibc_stream_forget's own comment
// describes. Nothing was closing that loop: fclose was left to the host (it was
// on check-native-libc.py's PURE list, and closing a stream really does not
// reach the host), so every fopen/fclose pair a native program made left a
// stale entry behind, and only nlibc_flush_std's own teardown ever forgot one.
// A later stream landing on that address then inherited the dead entry's answer
// to fileno(), and now also its place in the flush walks below.
int nlibc_fclose(FILE *stream) {
    if (stream != NULL)
        nlibc_stream_forget(stream);
    return fclose(stream);
}

FILE *nlibc_freopen(const char *path, const char *mode, FILE *stream) {
    if (stream != NULL)
        nlibc_fclose(stream);
    return nlibc_fopen(path, mode);
}

// The mode is honoured, not ignored: it is what tells stdio which direction the
// stream runs in, and a stream told "both" when it is really one is the bug
// described at nlibc_file_wrap. zsh's `print -u2 ...` reaches here through
// fdopen(fd, "w"), which is exactly the case that has to come out write-only.
FILE *nlibc_fdopen(int fd, const char *mode) {
    return nlibc_file_wrap(fd, 1, nlibc_mode_dir(mode));
}

// One wrapper per standard stream, made on demand and kept, so repeated use
// does not leak a FILE each time and buffering behaves consistently.
//
// PER TASK, not per process. These wrap descriptor NUMBERS -- 0, 1, 2 -- and
// every native program has its own 0, 1 and 2 pointing at different things. As
// a process-wide cache the first native program to run created the wrappers and
// every later one inherited them, still buffering into the FIRST program's
// descriptors.
//
// A pipeline is where that becomes visible, because both halves are live at
// once: `cat file | less` between two native applets printed NOTHING, while
// either half paired with an emulated program worked perfectly. Same shape as
// bash's globals (docs/bash_native_plan.md) -- a native program is a C function
// on a guest task's thread, not a process, so anything that is "per program"
// has to be per thread.
static __thread FILE *nlibc_std[3];

static FILE *nlibc_std_stream(int fd) {
    if (nlibc_std[fd] == NULL) {
        // Direction as the host's own standard streams have it: stdin reads,
        // stdout and stderr write. Nothing here is read AND written, and saying
        // otherwise is what silently dropped redirected printf output (see
        // nlibc_file_wrap).
        nlibc_std[fd] = nlibc_file_wrap(fd, 0, fd == 0 ? NLIBC_RD : NLIBC_WR);
        if (nlibc_std[fd] != NULL) {
            // A funopen stream is fully buffered by default, and a native
            // program exits by returning rather than through exit(), so
            // nothing would ever flush it -- printf output simply vanished.
            // Match what a C program gets instead: stderr unbuffered, stdout
            // line-buffered on a terminal and fully buffered otherwise, as
            // glibc and Darwin decide it. nlibc_flush_std() below catches the
            // tail. Line-buffering a file or pipe too made `seq 1 300000 >f`
            // one write per line (6.5x slower than the emulated GNU seq) and
            // put stdout ahead of stderr in a `2>&1` file where Linux has
            // stderr first (`cmp -l a b >out 2>&1`).
            //
            // stdin stays FULLY buffered, deliberately diverging from a
            // terminal program's usual line-buffered stdin. Darwin's __srefill
            // flushes every line-buffered output stream in the PROCESS before
            // refilling a line-buffered or unbuffered input stream --
            // _fwalk(lflush), taking each stream's lock -- and in this process
            // "every stream" includes every OTHER native program's stdout,
            // plus any lock a killed program's dead thread still holds. A
            // line-buffered stdin is how one leaked lock hung every later
            // native reader at its first getdelim. Input buffering has no
            // line-vs-full semantic difference (a read fills what is
            // available either way); the only casualty is the implicit
            // flush-stdout-before-reading-stdin idiom, which cross-program is
            // exactly the coupling this exists to break.
            // (The tty probe sets ENOTTY; the first printf must not.)
            int saved = errno;
            setvbuf(nlibc_std[fd], NULL,
                    fd == 2 ? _IONBF : fd == 0 || !nlibc_isatty(fd) ? _IOFBF : _IOLBF, BUFSIZ);
            errno = saved;
        }
    }
    return nlibc_std[fd];
}

// Before another program shares our stdout: a fully buffered stdout (see
// nlibc_std_stream) would otherwise land after the child's output -- awk's
// `print "a"; print "x" | "cat"` printed x first, find -ok prompted before
// the names it had printed. One-true-awk and GNU find flush here themselves
// only sometimes; when stdout was line-buffered every program got this
// order for free, so the shim keeps giving it.
static void nlibc_flush_stdout_for_child(void) {
    if (nlibc_std[1] != NULL)
        fflush(nlibc_std[1]);
}

// Called once a native program returns, before its task exits: a return from
// main() is not exit(), so the C runtime never flushes these for us.
void nlibc_flush_std(void) {
    for (int i = 0; i < 3; i++) {
        if (nlibc_std[i] == NULL)
            continue;
        fflush(nlibc_std[i]);
        // Safe to close: these were wrapped with close_fd = 0, so the FILE goes
        // away and the guest's descriptor does not. Dropped from the registry
        // and nulled so that a task which runs a second native program -- bash
        // re-execing itself is the one that does -- builds fresh wrappers
        // rather than writing into the previous program's buffers.
        FILE *dead = nlibc_std[i];
        nlibc_std[i] = NULL;
        nlibc_stream_forget(dead);
        fclose(dead);
    }
}

#ifdef __linux__
#include <stdio_ext.h>
#define nlibc_purge __fpurge
#else
#define nlibc_purge fpurge
#endif

// A new image on this thread. Every stream still registered to this thread's
// id is a dead program's: an earlier image here that never reached
// nlibc_flush_std, or a program on a thread that has exited -- a signal kills
// one without unwinding its stdio -- whose id the system has since handed to
// this thread. Its buffer is a dead process's, which Linux throws away with
// it. It was flushed instead, at the next flush walk this id made: `seq |
// head -1` killed seq by SIGPIPE with "284" and more in its stdout buffer, and
// the next native dash to start on a thread with that id wrote them into its
// own stdout when it exec'd (nlibc_exec_in_place flushes this thread's
// streams); native_tz_roots read "284" for a zone.
//
// So purge them and drop them from the registry. Only the standard streams
// are closed: they were wrapped with close_fd 0, while closing a stream the
// dead program fopen'd would close a descriptor NUMBER in the task now
// running, which is no longer that program's. Those are left to leak with the
// rest of its heap. A lock held by the dead thread is not waited for.
static void nlibc_streams_discard_stale(void) {
    for (int i = 0; i < 3; i++) {
        FILE *dead = nlibc_std[i];
        if (dead == NULL)
            continue;
        nlibc_std[i] = NULL;
        nlibc_stream_forget(dead);
        if (ftrylockfile(dead) == 0) {
            nlibc_purge(dead);
            funlockfile(dead);
            fclose(dead);
        }
    }
    pthread_t self = pthread_self();
    for (;;) {
        FILE *dead = NULL;
        pthread_mutex_lock(&nlibc_stream_lock);
        for (struct nlibc_stream *s = nlibc_streams; s != NULL; s = s->next) {
            if (pthread_equal(s->owner, self)) {
                dead = s->file;
                break;
            }
        }
        pthread_mutex_unlock(&nlibc_stream_lock);
        if (dead == NULL)
            break;
        nlibc_stream_forget(dead);
        if (ftrylockfile(dead) == 0) {
            nlibc_purge(dead);
            funlockfile(dead);
        }
    }
}

// Flush one stream if its lock can be had, and never wait for it.
//
// fflush(NULL) walks EVERY host stream and takes each stream's lock to do it.
// The shim's streams are host FILEs (nlibc_file_wrap), and a native program is
// host code running on a guest task's thread rather than a process -- so a task
// that dies before nlibc_flush_std() runs leaves its stdout and stderr live in
// libc's stream pool, and a task that dies INSIDE stdio leaves that stream's
// lock held. A Darwin mutex is not released when its owner thread goes away, so
// fflush(NULL) then waits on a thread that no longer exists, for ever.
//
// Two CLI processes were caught wedged exactly there -- 0% CPU, 5 hours and 23
// hours after their guest had finished -- blocked in
// _fwalk -> sflush_locked -> flockfile -> __psynch_mutexwait. In both, the
// stream being flushed was one of ours (_file = -1, _write = nlibc_file_write,
// cookie = guest fd 1) and the mutex's recorded owner tid was absent from the
// process's own live thread list.
//
// ftrylockfile() refuses an abandoned lock rather than blocking on it, and the
// FILE lock is recursive, so fflush()'s own flockfile inside the region is
// fine. A stream whose lock nobody can take has nothing recoverable in it.
void nlibc_flush_stream_if_lockable(FILE *file) {
    if (file == NULL)
        return;
    if (ftrylockfile(file) != 0)
        return;
    fflush(file);
    funlockfile(file);
}

// Every stream the shim still owns, best effort. This is what a caller wants
// instead of fflush(NULL) on the way out: the same streams get flushed, and a
// stream held by a departed thread is skipped rather than waited on.
// mine_only: just the calling thread's streams, which is one native program's.
static void nlibc_flush_registered(int mine_only) {
    // The registry lock can be abandoned by a dying thread the same way the
    // stream locks can, so it gets the same treatment.
    if (pthread_mutex_trylock(&nlibc_stream_lock) != 0)
        return;
    pthread_t self = pthread_self();
    size_t count = 0;
    for (struct nlibc_stream *s = nlibc_streams; s != NULL; s = s->next)
        if (!mine_only || pthread_equal(s->owner, self))
            count++;
    FILE **snapshot = count != 0 ? malloc(count * sizeof(*snapshot)) : NULL;
    size_t n = 0;
    if (snapshot != NULL)
        for (struct nlibc_stream *s = nlibc_streams; s != NULL && n < count; s = s->next)
            if (!mine_only || pthread_equal(s->owner, self))
                snapshot[n++] = s->file;
    pthread_mutex_unlock(&nlibc_stream_lock);

    // Deliberately outside the registry lock: a flush runs the stream's write
    // callback, which issues a guest write, and that must not happen while
    // holding a lock the rest of the shim needs to answer fileno().
    for (size_t i = 0; i < n; i++)
        nlibc_flush_stream_if_lockable(snapshot[i]);
    free(snapshot);
}

void nlibc_flush_all_streams(void) { nlibc_flush_registered(0); }
void nlibc_flush_thread_streams(void) { nlibc_flush_registered(1); }

// fflush() -- and specifically fflush(NULL), which is a different function.
//
// fflush(f) really is pure with respect to the host: f is always a stream the
// shim built over a guest fd, and check-native-libc.py said so. fflush(NULL) is
// not that operation at all. It flushes EVERY stream in the process, which here
// means every OTHER concurrently-running native program's stdout and stderr,
// plus AOK's own -- a native program is a function on a task's thread, not a
// process, so "all streams" is not "mine". Same shape as the fileno and getopt
// mistakes above: the premise (every stream is ours) was right and the
// conclusion backwards.
//
// It is also the deadlock in cli_halt, reachable from a native program instead
// of from shutdown: fflush(NULL) takes each stream's lock, and a stream whose
// lock a departed task's thread still holds never gives it up. smallclue's
// shell alone calls fflush(NULL) 20 times, several of them around fork and
// pipeline teardown -- exactly where a sibling task is dying.
//
// So NULL means "this program's streams", flushed without waiting on any of
// them; a real stream keeps the host's behaviour it always had.
int nlibc_fflush(FILE *file) {
    if (file != NULL)
        return fflush(file);
    nlibc_flush_thread_streams();
    return 0;
}

FILE *nlibc_stdin(void)  { return nlibc_std_stream(0); }
FILE *nlibc_stdout(void) { return nlibc_std_stream(1); }
FILE *nlibc_stderr(void) { return nlibc_std_stream(2); }

int nlibc_printf(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int n = vfprintf(nlibc_stdout(), fmt, args);
    va_end(args);
    return n;
}
int nlibc_puts(const char *s) {
    if (fputs(s, nlibc_stdout()) < 0)
        return EOF;
    return fputc('\n', nlibc_stdout()) == EOF ? EOF : 0;
}
int nlibc_putchar(int c) { return fputc(c, nlibc_stdout()); }
// Only where the two differ; everything else Darwin already words as glibc
// does (checked errno by errno against glibc 2.36).
static const char *nlibc_glibc_errtext(int err) {
    switch (err) {
        case ENXIO:           return "No such device or address";
        case ENODEV:          return "No such device";
        case EBUSY:           return "Device or resource busy";
        case EXDEV:           return "Invalid cross-device link";
        case ERANGE:          return "Numerical result out of range";
        case EOVERFLOW:       return "Value too large for defined data type";
        case EILSEQ:          return "Invalid or incomplete multibyte or wide character";
        case ETIMEDOUT:       return "Connection timed out";
        case ENOTCONN:        return "Transport endpoint is not connected";
        case EISCONN:         return "Transport endpoint is already connected";
        case ESHUTDOWN:       return "Cannot send after transport endpoint shutdown";
        case EADDRNOTAVAIL:   return "Cannot assign requested address";
        case EAFNOSUPPORT:    return "Address family not supported by protocol";
        case ETOOMANYREFS:    return "Too many references: cannot splice";
        case ESTALE:          return "Stale file handle";
        case EDQUOT:          return "Disk quota exceeded";
#if defined(__APPLE__)
        case EOPNOTSUPP:      return "Operation not supported";
        case ENODATA:         return "No data available";
        case ENOATTR:         return "No data available";
        case EOWNERDEAD:      return "Owner died";
#endif
        default:              return NULL;
    }
}

char *nlibc_strerror(int err) {
    const char *text = nlibc_glibc_errtext(err);
    return text != NULL ? (char *) text : strerror(err);
}

#if defined(__APPLE__)
int nlibc_strerror_r(int err, char *buf, size_t len) {
    const char *text = nlibc_glibc_errtext(err);
    if (text == NULL)
        return strerror_r(err, buf, len);
    if (len == 0)
        return ERANGE;
    snprintf(buf, len, "%s", text);
    return strlen(text) < len ? 0 : ERANGE;
}
#endif

void nlibc_perror(const char *s) {
    if (s != NULL && s[0] != '\0')
        fprintf(nlibc_stderr(), "%s: %s\n", s, nlibc_strerror(errno));
    else
        fprintf(nlibc_stderr(), "%s\n", nlibc_strerror(errno));
}
