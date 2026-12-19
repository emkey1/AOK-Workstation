// native_dash_exec_pid.c -- native dash's exec keeps the pid, as Linux's does.
//
// A native program is a C function on a guest task's thread, and its exec was
// spawn-then-wait: the program it exec'd ran as a CHILD, so
// `/AOK/native/sh -c 'echo $$; exec readlink /proc/self'` printed two
// different pids. Anything relying on exec keeping the pid broke under the
// native sh: pid files written as `echo $$ > f; exec daemon`, a supervisor
// waiting on the pid it started, GIO_LAUNCHED_DESKTOP_FILE_PID. dash's exec
// now replaces the task's image in place (native_exec_in_place, kernel/native.h)
// and the next dash on the thread takes back what the first left there
// (deps/dash/src/aok_heap.c).
//
//   1. pid: `exec` of a guest program keeps the shell's pid. The control is the
//      guest's own /bin/sh, which must keep it too.
//   2. a fresh shell: `exec /AOK/native/dash -c ...` on the same thread starts
//      without the first one's variables or functions, and still keeps the pid,
//      three levels deep.
//   3. a background job outlives the exec: its handoff from the parent shell
//      (deps/dash/src/aok_fork.c) is not freed with the parent's heap.
//
// Skips wherever the native shell is missing, real Linux included (for 1's
// control alone).
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define DASH "/AOK/native/dash"

static int failures;

// Runs SHELL -c SCRIPT in a child with stdout on a pipe; returns the child's
// pid, with its output (to EOF) in OUT and its exit status in STATUS.
static pid_t run(const char *shell, const char *script, char *out, size_t cap, int *status) {
    int p[2];
    if (pipe(p) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        close(p[0]);
        close(p[1]);
        execl(shell, "sh", "-c", script, (char *) NULL);
        _exit(127);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n + 1 < cap && (r = read(p[0], out + n, cap - 1 - n)) != 0) {
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        n += (size_t) r;
    }
    out[n] = '\0';
    close(p[0]);
    waitpid(pid, status, 0);
    return pid;
}

static void check(const char *name, int ok, const char *detail) {
    printf("%s: %s%s%s\n", name, ok ? "PASS" : "FAIL", detail ? " -- " : "", detail ? detail : "");
    if (!ok)
        failures++;
}

// 1: `exec self --pid` prints the pid the exec'd program has; the fork gave
// the shell's.
static void pid_case(const char *name, const char *shell, const char *self) {
    char script[600], out[256], detail[400];
    int status;
    snprintf(script, sizeof script, "exec '%s' --pid", self);
    pid_t pid = run(shell, script, out, sizeof out, &status);
    long got = strtol(out, NULL, 10);
    snprintf(detail, sizeof detail, "shell pid %d, exec'd program's %ld", (int) pid, got);
    check(name, got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, detail);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--pid") == 0) {
        printf("%d\n", (int) getpid());
        return 0;
    }
    char self[512];
    ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
    if (len <= 0) {
        printf("native_dash_exec_pid: SKIP (no /proc/self/exe)\n");
        return 0;
    }
    self[len] = '\0';

    pid_case("control_guest_sh_exec_keeps_pid", "/bin/sh", self);
    if (access(DASH, X_OK) != 0) {
        printf("native_dash_exec_pid: %s (no %s; the guest control alone ran)\n",
               failures ? "FAIL" : "SKIP", DASH);
        return failures ? 1 : 0;
    }
    pid_case("native_dash_exec_keeps_pid", DASH, self);

    // 2. X and f are the first shell's; the second must not see them, and the
    // third prints the pid all three had.
    char out[1024], expect[256], detail[1400];
    int status;
    pid_t pid = run(DASH,
        "X=first; f() { echo func; }; echo \"one $$\"; exec " DASH " -c '"
        "echo \"two ${X-unset} $$\"; command -v f >/dev/null && echo two-has-f; "
        "Y=second; exec " DASH " -c \"echo three \\${Y-unset} \\$\\$\"'",
        out, sizeof out, &status);
    snprintf(expect, sizeof expect, "one %d\ntwo unset %d\nthree unset %d\n",
             (int) pid, (int) pid, (int) pid);
    snprintf(detail, sizeof detail, "got [%s], wanted [%s]", out, expect);
    check("native_dash_exec_chain_is_fresh_and_keeps_pid",
          strcmp(out, expect) == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0, detail);

    // 3. The job runs after its parent shell has exec'd in place: its output
    // arrives once the parent's image is `true`, and before the pipe's EOF.
    run(DASH, "V=handed; { sleep 1; echo \"bg $V\"; } & exec true", out, sizeof out, &status);
    snprintf(detail, sizeof detail, "got [%s]", out);
    check("native_dash_background_job_survives_exec",
          strcmp(out, "bg handed\n") == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0, detail);

    if (failures)
        printf("native_dash_exec_pid: FAIL failures=%d\n", failures);
    else
        printf("native_dash_exec_pid: PASS\n");
    return failures ? 1 : 0;
}
