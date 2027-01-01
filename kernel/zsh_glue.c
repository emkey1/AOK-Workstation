// zsh as a native program: the seam between AOK-Workstation and it.
//
// The bash counterpart, kernel/bash_glue.c, is the model and is worth reading
// first -- it explains why a native program is a C function rather than a
// process. This file is smaller because zsh needs less coaxing at the entry
// point.
//
// The same WARNING that belongs on bash_glue.c belongs here: this file is
// AOK's own code, and tools/check-native-libc.py does not run over it. It does
// include kernel/native_libc.h, so the libc names below are routed the way
// zsh's are -- but anything added here has to be read twice, because a name
// the header does not rewrite reaches the HOST.
//
// WHAT IS NOT DONE, said plainly so nobody has to infer it from behaviour:
//
//  - SEQUENTIAL re-entry on ONE thread. zsh's globals are __thread now, so two
//    zshs on two guest tasks are independent -- which is what makes fork by
//    re-launch work (deps/zsh/Src/aok_fork.c). A second zsh on the SAME task
//    still inherits the first one's globals, because thread-local means
//    per-thread and that is one thread. bash answers this with
//    shell_reinitialize; zsh has no equivalent function and has not been given
//    one. The flag below makes the case visible instead of mysterious.

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "kernel/calls.h"
#include "kernel/native.h"
#include "kernel/native_io.h"
#include "kernel/native_libc.h"
#include "kernel/task.h"

// zsh's function path, found in the guest at run time rather than baked in.
//
// WHY. zsh's fpath is fixed at configure time, and deps/zsh is a tree
// configured for embedding, so Src/zshpaths.h says:
//
//     #define SITEFPATH_DIR "/usr/local/share/zsh/site-functions"
//     #define FPATH_DIR     "/usr/local/share/zsh/5.9.999.3-test/functions"
//
// No guest has either. The prefix is configure's default and the version is
// this git checkout's, so even a rootfs that did use /usr/local would not
// match. The effect is not subtle and is not a corner case -- it is every
// interactive user's first impression:
//
//     % autoload -Uz compinit && compinit
//     compinit: function definition file not found
//
// and the Tab key does nothing, ever.
//
// The functions themselves ARE in the guest; the distro's zsh package ships
// them. Where depends on the distro -- Debian and Devuan use
// /usr/share/zsh/functions/<Category>/..., others use
// /usr/share/zsh/<version>/functions -- so this LOOKS instead of assuming,
// which is also the only version that survives someone swapping rootfs.
//
// Not as FPATH itself, which is what this did until 2027-01-01: a parameter
// that comes in the environment is an exported one, so every program that the
// shell started was given some four kilobytes of it, and a distribution's own
// zsh among them looked for its functions in this one's. Src/init.c takes the
// list from AOK_ZSH_FPATH and removes that. And only when the user has not set
// an FPATH -- their choice wins over ours -- or when the shell that started
// this one has handed its own on (aok_relaunch_env in Src/aok_fork.c), which
// saves a subshell the search.
//
// Every call below is routed by kernel/native_libc.h, which is the whole point:
// an unrouted opendir here would enumerate the MAC's filesystem and hand the
// guest a completion path pointing into iOS.

#define AOK_FPATH_MAX 8192

struct aok_fpath {
    char s[AOK_FPATH_MAX];
    size_t n;
};

static void aok_fpath_add_known(struct aok_fpath *b, const char *dir) {
    const size_t len = strlen(dir);

    if (b->n + len + 2 > sizeof(b->s))
        return;
    if (b->n)
        b->s[b->n++] = ':';
    memcpy(b->s + b->n, dir, len);
    b->n += len;
    b->s[b->n] = '\0';
}

static void aok_fpath_add(struct aok_fpath *b, const char *dir) {
    struct stat st;

    if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode))
        aok_fpath_add_known(b, dir);
}

// A tree as it was found: its directories, and what each was when it was listed.
// Finding them means reading every one, a couple of thousand names to learn which
// few are directories, and that was four fifths of the time a shell took to start.
// A directory that has the same number and the same time has the same names in it, so
// a later shell asks that of each and reads none.
#ifdef __APPLE__
#define aok_st_mtim st_mtimespec
#else
#define aok_st_mtim st_mtim
#endif
#define AOK_FPATH_DIRS 64
#define AOK_FPATH_TREES 4

struct aok_fpath_tree {
    unsigned count;             // 0 for none
    bool whole;                 // all of it fitted, and none of it is too new to go by
    size_t used;
    struct {
        uint64_t dev, ino;
        int64_t sec, nsec;
        unsigned name;
    } dirs[AOK_FPATH_DIRS];
    char names[4096];
};

// The app's, whichever shell found them. A root of its own (a chroot, a container)
// has its own numbers, and takes a place of its own.
static struct aok_fpath_tree aok_fpath_trees[AOK_FPATH_TREES];
static unsigned aok_fpath_next_tree;
static lock_t aok_fpath_lock = LOCK_INITIALIZER;

static bool aok_fpath_same(const struct aok_fpath_tree *t, unsigned i, const struct stat *st) {
    return S_ISDIR(st->st_mode) && t->dirs[i].dev == (uint64_t) st->st_dev && t->dirs[i].ino == (uint64_t) st->st_ino &&
        t->dirs[i].sec == (int64_t) st->aok_st_mtim.tv_sec && t->dirs[i].nsec == (int64_t) st->aok_st_mtim.tv_nsec;
}

// The tree and everything under it. Debian puts completions two levels down
// (functions/Completion/Unix), and fpath has to name each directory -- zsh does
// not search recursively at lookup time.
static void aok_fpath_find_tree(struct aok_fpath_tree *t, const char *root, const struct stat *st, int depth) {
    DIR *d;
    struct dirent *e;
    const size_t len = strlen(root) + 1;

    if (t->count == AOK_FPATH_DIRS || t->used + len > sizeof(t->names)) {
        t->whole = false;
        return;
    }
    // (Written to again within its clock's tick, it would look the same.)
    if (time(NULL) - st->aok_st_mtim.tv_sec < 2)
        t->whole = false;
    t->dirs[t->count].dev = st->st_dev;
    t->dirs[t->count].ino = st->st_ino;
    t->dirs[t->count].sec = st->aok_st_mtim.tv_sec;
    t->dirs[t->count].nsec = st->aok_st_mtim.tv_nsec;
    t->dirs[t->count].name = (unsigned) t->used;
    memcpy(t->names + t->used, root, len);
    t->used += len;
    t->count++;
    if (depth <= 0)
        return;
    if (!(d = opendir(root))) {
        t->whole = false;   // (someone else may be let in)
        return;
    }
    while ((e = readdir(d)) != NULL) {
        char sub[1024];
        struct stat sub_st;

        if (e->d_name[0] == '.')   // skips . and .. as well as dotfiles
            continue;
        if (e->d_type == DT_REG)   // a thousand functions, and nothing to ask of each
            continue;
        if (snprintf(sub, sizeof(sub), "%s/%s", root, e->d_name) >= (int) sizeof(sub))
            continue;
        if (stat(sub, &sub_st) != 0 || !S_ISDIR(sub_st.st_mode))
            continue;
        aok_fpath_find_tree(t, sub, &sub_st, depth - 1);
    }
    closedir(d);
}

static void aok_fpath_add_tree(struct aok_fpath *b, const char *root, int depth) {
    struct aok_fpath_tree t;
    struct stat st;
    unsigned slot, i;

    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode))
        return;
    // Copied out, and asked about with the lock let go: every question below is a
    // system call, and the shell can be killed in one.
    t.count = 0;
    lock(&aok_fpath_lock, 0);
    for (slot = 0; slot < AOK_FPATH_TREES; slot++) {
        const struct aok_fpath_tree *kept = &aok_fpath_trees[slot];
        if (kept->count != 0 && strcmp(kept->names, root) == 0 && aok_fpath_same(kept, 0, &st)) {
            t = *kept;
            break;
        }
    }
    unlock(&aok_fpath_lock);
    for (i = 1; i < t.count; i++)
        if (stat(t.names + t.dirs[i].name, &st) != 0 || !aok_fpath_same(&t, i, &st))
            break;
    if (t.count == 0 || i < t.count) {
        if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode))
            return;
        memset(&t, 0, sizeof(t));
        t.whole = true;
        aok_fpath_find_tree(&t, root, &st, depth);
        if (t.whole) {
            lock(&aok_fpath_lock, 0);
            aok_fpath_trees[slot < AOK_FPATH_TREES ? slot : aok_fpath_next_tree++ % AOK_FPATH_TREES] = t;
            unlock(&aok_fpath_lock);
        }
    }
    for (i = 0; i < t.count; i++)
        aok_fpath_add_known(b, t.names + t.dirs[i].name);
}

static void aok_zsh_set_fpath(void) {
    struct aok_fpath b;
    struct stat st;
    DIR *d;
    struct dirent *e;

    if (getenv("FPATH") || getenv("AOK_ZSH_FPATH"))
        return;

    b.n = 0;
    b.s[0] = '\0';
    aok_fpath_add(&b, "/usr/local/share/zsh/site-functions");
    aok_fpath_add(&b, "/usr/share/zsh/vendor-functions");
    aok_fpath_add(&b, "/usr/share/zsh/vendor-completions");

    if (stat("/usr/share/zsh/functions", &st) == 0 && S_ISDIR(st.st_mode)) {
        aok_fpath_add_tree(&b, "/usr/share/zsh/functions", 3);
    } else if ((d = opendir("/usr/share/zsh")) != NULL) {
        // The versioned layout. Every entry is tried rather than the newest
        // guessed at: a rootfs with two of them is odd but not broken, and
        // "5.9" does not sort against "5.10" the way a human would read it.
        while ((e = readdir(d)) != NULL) {
            char cand[512];

            if (e->d_name[0] == '.')
                continue;
            if (snprintf(cand, sizeof(cand), "/usr/share/zsh/%s/functions",
                         e->d_name) >= (int) sizeof(cand))
                continue;
            if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode))
                aok_fpath_add_tree(&b, cand, 3);
        }
        closedir(d);
    }

    // Then the function tree the app carries (fs/aok-zsh-functions.manifest):
    // zsh's own completion system and function libraries, from the same source
    // as this binary. After the root's, so a distro zsh's functions keep
    // winning where both have one; a root with none -- every native-mode root,
    // and any distro without zsh installed -- gets completion at all.
    if (stat("/AOK/native/libs/zsh", &st) == 0 && S_ISDIR(st.st_mode))
        aok_fpath_add_tree(&b, "/AOK/native/libs/zsh", 3);

    // Nothing found means no zsh functions are installed in this guest, and
    // zsh's compiled list is no worse.
    if (b.n)
        setenv("AOK_ZSH_FPATH", b.s, 1);
}

// zsh's entry point, Src/init.c. NOT Src/main.c, which is a three-line
// wrapper around this and would bring a second main() into the binary; the
// build leaves that file out rather than renaming it the way bash's -Dmain
// does.
//
// The signature differs from bash_main_entry's on purpose: zsh_main takes
// only (argc, argv) and reads the environment through `environ`, which
// kernel/native_libc.h rewrites into a per-task accessor. So the envp the
// dispatcher hands us is already where zsh will look for it, and passing it on
// would be the wrong shape as well as redundant.
int zsh_main(int argc, char **argv);

int native_zsh_main(int argc, char *const argv[], char *const envp[]) {
    (void) envp;   // see zsh_main above: zsh reads the routed `environ`

    // Re-entry on the SAME thread, which is the case the thread-local
    // conversion does not cover. Two zshs on two guest tasks each have their
    // own copy of zsh's globals; two zshs on one task share the one copy, and
    // the second finds the first's module registrations still in place --
    //
    //     zsh:1: name clash when adding hook `exit'
    //     zsh:1: command not found: print
    //
    // because zsh re-adds hooks that are already there and the builtin table
    // ends up in a state where `print` is not a builtin any more.
    //
    // __thread, not a plain static: as a plain static this fired on the FIRST
    // zsh of every subshell, since a re-launched child is a new task and every
    // one of them would have been told it was "the second zsh in one app
    // session". bash's flag is thread-local for the same reason.
    //
    // Said on the guest's OWN stderr rather than only through printk. printk
    // goes to AOK's log, which the person watching a terminal fill up with
    // "name clash" messages is not reading.
    static __thread bool zsh_has_run;
    if (zsh_has_run) {
        native_printf(2, "native zsh: this is the second zsh on this task; its "
                "globals are the first one's and it will misbehave.\n");
    }
    zsh_has_run = true;

    aok_zsh_set_fpath();

    int status = zsh_main(argc, (char **) argv);
    nlibc_flush_std();
    // zsh normally leaves through exit(), which nlibc_exit turns into the
    // guest task's exit -- so this is only reached when zsh_main RETURNS,
    // which is unusual enough to be worth a line in the log.
    printk("native zsh: returned %d\n", status);
    return status;
}

// ------------------------------------------------------- zsh's MULTIOS pump
//
// `echo hi > a > b` and `cat < in1 < in2` are MULTIOS: two or more
// redirections on one descriptor, which is zsh's default. zsh implements them
// by forking a child that is not a shell at all -- it is a byte pump between
// one internal pipe and several real descriptors, holding no shell state of
// any kind. See closemn() in deps/zsh/Src/exec.c, which is the only caller of
// this program and explains the other half of the arrangement.
//
// That fork is the one zsh fork with no re-launch equivalent. A re-launch
// (deps/zsh/Src/aok_fork.c) starts a fresh zsh and hands it this shell's
// serialised state, which is the right way to run a COMMAND and an absurd way
// to copy bytes. Nor can the pump be a host thread: the parent's very next act
// is to CLOSE the descriptors the pump is reading and writing, and a thread
// shares the task's fd table, so the close would take them out from under it.
// What is left is a separate guest TASK running a tiny program, which is this
// one. It is in kernel/native.c's registry like any other native program, so
// exec finds it at /AOK/native/zsh-multio, and the descriptors reach it by
// INHERITANCE -- a spawned guest task gets a copy of the spawner's fd table,
// which is what lets them be named on the command line as bare numbers:
//
//     zsh-multio tee <pipefd> <fd> [<fd> ...]   output: cmd > a > b
//     zsh-multio cat <pipefd> <fd> [<fd> ...]   input:  cmd < a < b
//
// Everything that is NOT one of those descriptors has already been closed by
// closemn's spawn file actions, which is closeallelse()'s job in the forked
// child and matters for the same reason: a pump still holding the write end of
// the pipe it is reading never sees EOF, and the shell waits forever.
//
// Before this existed the whole family of constructs was refused outright --
// and, until the refusal was moved ahead of the redirection loop, refused
// after truncating every target file.

// Upstream zsh's TCBUFSIZE, which lived in Src/exec.c and went with the fork
// it sized. The same number deliberately: the two loops below are a
// transcription of the ones in closemn's forked child, and nobody comparing
// them should have to wonder whether the buffer size is significant.
#define AOK_MULTIO_BUFSIZE 4092

// zsh's write_loop (Src/utils.c) without the zwarn. There is nowhere for a
// diagnostic to go: fd 2 is one of the descriptors closemn closed, and the
// forked child said nothing here either.
static int aok_multio_write_loop(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        buf += n;
        len -= (size_t) n;
    }
    return 0;
}

static bool aok_multio_fdarg(const char *s, int *out) {
    char *end;
    long v;

    if (s == NULL || *s == '\0')
        return false;
    errno = 0;
    v = strtol(s, &end, 10);
    if (*end != '\0' || errno != 0 || v < 0 || v > 0x7fffffff)
        return false;
    *out = (int) v;
    return true;
}

int native_zsh_multio_main(int argc, char *const argv[], char *const envp[]) {
    (void) envp;   // a byte pump reads no environment

    // A usage error here is an AOK bug, not a user error, and it cannot be
    // reported on stderr because the pump has none. printk puts it in the
    // app's log, which is where someone debugging closemn will be looking.
    if (argc < 4) {
        printk("zsh-multio: need a mode, a pipe fd and at least one target fd\n");
        return 1;
    }
    bool tee = strcmp(argv[1], "tee") == 0;
    if (!tee && strcmp(argv[1], "cat") != 0) {
        printk("zsh-multio: unknown mode '%s'\n", argv[1]);
        return 1;
    }

    int pipefd;
    if (!aok_multio_fdarg(argv[2], &pipefd)) {
        printk("zsh-multio: bad pipe fd '%s'\n", argv[2]);
        return 1;
    }

    int ct = argc - 3;
    int *fds = malloc((size_t) ct * sizeof(*fds));
    char *buf = malloc(AOK_MULTIO_BUFSIZE);
    if (fds == NULL || buf == NULL) {
        printk("zsh-multio: out of memory\n");
        free(fds);
        free(buf);
        return 1;
    }
    for (int i = 0; i < ct; i++) {
        if (!aok_multio_fdarg(argv[3 + i], &fds[i])) {
            printk("zsh-multio: bad target fd '%s'\n", argv[3 + i]);
            free(fds);
            free(buf);
            return 1;
        }
    }

    ssize_t len;
    if (tee) {
        // The tee process: one reader, several writers.
        //
        // A TARGET THAT FAILS MUST NOT STARVE THE OTHERS, and getting this
        // wrong was silent. The first version broke out of the target loop on a
        // failed write, so once one target refused, every target after it was
        // skipped for that chunk -- and, since the failing one is retried and
        // fails again on the next chunk, for the whole transfer. Measured
        // against the guest's own zsh, which is the spec:
        //
        //     echo hi > /dev/full > b     oracle b="hi"   ours b= (empty)
        //     echo hi > b > /dev/full     oracle b="hi"   ours b="hi"
        //
        // i.e. it depended on which side of the failing target you were
        // written on, which is not a distinction a user could be expected to
        // make. A target is now retired on its first failure and the rest keep
        // receiving -- retiring rather than merely continuing, because
        // otherwise a permanently unwritable target is retried once per chunk
        // for the length of the transfer.
        bool *dead = calloc((size_t) ct, sizeof(*dead));
        if (dead == NULL) {
            printk("zsh-multio: out of memory\n");
            free(fds);
            free(buf);
            return 1;
        }
        while ((len = read(pipefd, buf, AOK_MULTIO_BUFSIZE)) != 0) {
            if (len < 0) {
                if (errno == EINTR)
                    continue;
                else
                    break;
            }
            int live = 0;
            for (int i = 0; i < ct; i++) {
                if (dead[i])
                    continue;
                if (aok_multio_write_loop(fds[i], buf, (size_t) len) < 0)
                    dead[i] = true;
                else
                    live++;
            }
            // Nothing left to write to. Draining the pipe from here would only
            // burn CPU on bytes with nowhere to go, and stopping lets the
            // writer see EPIPE, which is what a real tee would give it.
            if (live == 0)
                break;
        }
        free(dead);
    } else {
        // The cat process: each source in turn, in the order the redirections
        // were written, because `cat < in1 < in2` is a concatenation and the
        // order is the answer.
        //
        // The EINTR guard is NOT the same as the tee side's, and the asymmetry
        // is upstream's and deliberate: a read interrupted on a TTY means the
        // user did something, and retrying would ignore it, so only a
        // non-tty read is resumed.
        for (int i = 0; i < ct; i++)
            while ((len = read(fds[i], buf, AOK_MULTIO_BUFSIZE)) != 0) {
                if (len < 0) {
                    if (errno == EINTR && !isatty(fds[i]))
                        continue;
                    else
                        break;
                }
                if (aok_multio_write_loop(pipefd, buf, (size_t) len) < 0)
                    break;
            }
    }

    free(fds);
    free(buf);
    // Upstream's child ends with _exit(0) whatever the pump managed to
    // transfer, and the status matters: closemn adds this pid to the job as an
    // AUXILIARY process, so a non-zero status here would be a failure the user
    // never asked about.
    return 0;
}

/*
 * AOK-Workstation: zsh, describing itself to a checkpoint.
 *
 * A native program is a C function running on a host thread, so a checkpoint
 * cannot photograph it the way it photographs an emulated task -- there is no
 * serialising a host C stack. The rule (docs/roadmap.md, and struct
 * native_program in kernel/native.h) is that a native program either knows how
 * to dump its own state or the checkpoint refuses while it is running.
 *
 * zsh knows how, and has for a different reason: fork-by-relaunch already
 * turns a live shell into a script that rebuilds it -- parameters, functions,
 * aliases, options, traps, keymaps, zstyles, the lot (deps/zsh/Src/aok_fork.c).
 * A checkpoint wants exactly those bytes, and a restored shell reads them
 * through AOK_ZSH_STATE_FD, which is the same channel a re-launched child
 * already uses. So this is a plumbing function and nothing more.
 *
 * A TEMP FILE rather than a pipe, and that is not a preference: aok_write_state
 * writes straight down the descriptor, a full state is comfortably larger than
 * a pipe buffer, and there is nobody at the other end to drain it -- this
 * thread IS the shell. A pipe would deadlock the checkpoint against the shell
 * it is trying to save.
 *
 * Runs on the shell's own thread, called from its parking place in
 * native_checkpoint(). Everything it reads is __thread and exists nowhere else.
 */
// Declared here rather than by including zsh's headers: zsh.mdh pulls in the
// whole shell's namespace, and this file is deliberately outside it (see the
// note at the top about what the glue may and may not see).
void aok_write_state(int fd, int flags);

char *native_zsh_ckpt_dump(void) {
    FILE *f = tmpfile();
    if (f == NULL)
        return NULL;
    int fd = fileno(f);
    if (fd < 0) {
        fclose(f);
        return NULL;
    }
    aok_write_state(fd, 0);

    long size = lseek(fd, 0, SEEK_END);
    if (size < 0 || lseek(fd, 0, SEEK_SET) < 0) {
        fclose(f);
        return NULL;
    }
    char *out = malloc((size_t) size + 1);
    if (out == NULL) {
        fclose(f);
        return NULL;
    }
    ssize_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, out + got, (size_t) (size - got));
        if (n <= 0)
            break;
        got += n;
    }
    fclose(f);
    if (got != size) {
        free(out);
        return NULL;
    }
    out[size] = '\0';
    return out;
}

// And where its descriptors belong: a shell parked in the middle of a
// redirection of its own -- `echo suspend > /proc/ish/checkpoint` is always
// parked there -- has them moved for the moment. See aok_redir_top in
// deps/zsh/Src/exec.c. Declared here for the reason aok_write_state is.
int aok_ckpt_fds(int *pairs, int max);

int native_zsh_ckpt_fds(int *pairs, int max) {
    return aok_ckpt_fds(pairs, max);
}
