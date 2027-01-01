// What Nextvi needs of AOK. It is the editor behind `vi`
// (deps/smallclue/third-party/nextvi), and an ordinary Unix program: it runs once,
// with its state in some hundred and fifty globals, and the process exits. Here it is a
// C function called on a thread of the app's own process (kernel/native.h), as many times
// as somebody types `vi`, and in as many terminals at once.
//
// So its globals are thread-local: NEXTVI_TLS in its vi.h, which
// deps/meson/smallclue/meson.build defines. Until 2027-01-01 they were not, and this file
// put six of them back to zero before each run. That was for the first report there was,
// that every `vi` after the first drew its file and ended (`xquit` was still set). It left
// the rest as the last run had them, options and registers and all, and did nothing for
// two at once: a `vi` in a second terminal took the first one's buffers, and the app
// crashed.
//
// ------------------------------------------------------- the shell escape
//
// `!!` and `:!cmd` run a command with pipes on its stdin and stdout, which
// Nextvi does with fork, dup2 and execvp. The fork is the problem: a native
// program is one thread of the app's process, and fork() cannot return twice
// into C that is not being duplicated -- so upstream Nextvi reports "fork
// failed" for the shell escape, which is what it does inside AOK today.
//
// A Nextvi whose term.c carries the NEXTVI_PLATFORM_SPAWN seam calls this
// instead, and it is the same work done from the parent side rather than in a
// child that cannot exist (kernel/native_io.h). With it, `!!tr a-z A-Z` filters
// the line exactly as a host build of the same Nextvi does.
//
// This is AOK's half of that interface and is compiled whether or not the
// submodule currently has the other half -- meson.build detects that and says
// so at configure time, rather than this quietly deciding for itself.
//
// pipe_in and pipe_out are the two-element arrays pipe() filled in, or NULL
// where Nextvi did not want that direction. The child reads from pipe_in[0]
// and writes to pipe_out[1]; the other end of each is the editor's, and the
// child must not keep it or the editor never sees EOF. stdout and stderr both
// go to pipe_out[1], as the forked child did.

#include <errno.h>
#include <string.h>

#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/native.h"
#include "kernel/native_io.h"

int nextvi_platform_spawn(char **argv, const int *pipe_in, const int *pipe_out) {
    if (argv == NULL || argv[0] == NULL) {
        errno = EINVAL;
        return -1;
    }

    // Written in the order the forked child ran them: redirect first, then drop
    // both ends of both pipes. Closing before the dup2s would take away the
    // descriptor being copied.
    struct native_spawn_action actions[7];
    size_t n = 0;
    if (pipe_in != NULL)
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_DUP2, .fd = 0, .from = pipe_in[0] };
    if (pipe_out != NULL) {
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_DUP2, .fd = 1, .from = pipe_out[1] };
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_DUP2, .fd = 2, .from = pipe_out[1] };
    }
    if (pipe_in != NULL) {
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_CLOSE, .fd = pipe_in[0] };
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_CLOSE, .fd = pipe_in[1] };
    }
    if (pipe_out != NULL) {
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_CLOSE, .fd = pipe_out[0] };
        actions[n++] = (struct native_spawn_action) {
            .kind = NATIVE_SPAWN_CLOSE, .fd = pipe_out[1] };
    }
    struct native_spawn_opts opts = {
        .pgid = NATIVE_SPAWN_PGID_INHERIT,
        .actions = actions,
        .action_count = n,
    };

    // execvp semantics, against the GUEST's PATH -- the host's would find the
    // Mac's binaries.
    char resolved[MAX_PATH];
    const char *path = argv[0];
    if (strchr(path, '/') == NULL) {
        if (native_path_search(path, resolved, sizeof(resolved)) < 0) {
            errno = ENOENT;
            return -1;
        }
        path = resolved;
    }

    dword_t pid = 0;
    int err = native_spawn_opts(path, argv, native_env_vector(), &opts, &pid);
    if (err < 0) {
        errno = err == _ENOENT ? ENOENT : (err == _ENOMEM ? ENOMEM : EIO);
        return -1;
    }
    return (int) pid;
}
