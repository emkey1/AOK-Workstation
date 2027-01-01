// Native zsh looks for a root's zsh functions when it starts, and keeps what it
// found for the shells after it. What it keeps has to be what is there: a directory
// made, removed or renamed since the last shell is in the next one's $fpath or not,
// and another root's tree at the same path is another tree.
//
// The tree is a tmpfs of its own in a mount namespace, so nothing here touches the
// root's. Needs root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ZSH "/AOK/native/zsh"
#define TREE "/usr/share/zsh"
#define FUNCTIONS TREE "/functions"

static int failures;

// The directories of the tree that a new shell has, as "functions A A/B".
static const char *found(void) {
    static char out[16384], got[1024];
    int ends[2];
    if (pipe(ends) != 0)
        exit(1);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(ends[1], 1);
        close(ends[0]);
        close(ends[1]);
        unsetenv("FPATH");
        unsetenv("AOK_ZSH_FPATH");
        execl(ZSH, "zsh", "-fc", "print -l $fpath", (char *) NULL);
        _exit(127);
    }
    close(ends[1]);
    size_t used = 0;
    ssize_t n;
    while (used + 1 < sizeof(out) && (n = read(ends[0], out + used, sizeof(out) - 1 - used)) > 0)
        used += n;
    out[used] = '\0';
    close(ends[0]);
    waitpid(pid, NULL, 0);
    got[0] = '\0';
    for (char *line = strtok(out, "\n"); line != NULL; line = strtok(NULL, "\n")) {
        if (strncmp(line, FUNCTIONS, strlen(FUNCTIONS)) != 0)
            continue;
        const char *rest = line + strlen(FUNCTIONS);
        snprintf(got + strlen(got), sizeof(got) - strlen(got), "%s%s", got[0] ? " " : "", *rest == '/' ? rest + 1 : ".");
    }
    return got;
}

static void expect(const char *what, const char *want) {
    // Twice: what the first shell finds is what the second is told.
    for (int i = 0; i < 2; i++) {
        const char *got = found();
        if (strcmp(got, want) != 0) {
            printf("native_zsh_fpath: %s, shell %d: got \"%s\", expected \"%s\"\n", what, i + 1, got, want);
            failures++;
        }
    }
}

static void make(const char *path) {
    if (mkdir(path, 0755) != 0) {
        printf("native_zsh_fpath: %s: %s\n", path, strerror(errno));
        failures++;
    }
}

// Long ago, which is when a directory's time is something to go by.
static void age(const char *path, time_t when) {
    struct timespec t[2] = {{.tv_sec = when}, {.tv_sec = when}};
    utimensat(AT_FDCWD, path, t, 0);
}

static void tree(time_t when, const char *sub) {
    char path[256];
    if (mount("tmpfs", TREE, "tmpfs", 0, NULL) != 0) {
        printf("native_zsh_fpath: mount: %s\n", strerror(errno));
        exit(1);
    }
    make(FUNCTIONS);
    snprintf(path, sizeof(path), FUNCTIONS "/%s", sub);
    make(path);
    close(open(FUNCTIONS "/_a_function", O_CREAT | O_WRONLY, 0644));
    age(path, when);
    age(FUNCTIONS, when);
}

int main(void) {
    if (access(ZSH, X_OK) != 0 || geteuid() != 0) {
        printf("native_zsh_fpath: SKIP (needs root and " ZSH ")\n");
        return 0;
    }
    if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        printf("native_zsh_fpath: SKIP (no mount namespace: %s)\n", strerror(errno));
        return 0;
    }
    if (access(TREE, F_OK) != 0) {
        // A root without zsh has no such directory: one over /usr/share has.
        if (mount("tmpfs", "/usr/share", "tmpfs", 0, NULL) != 0 || mkdir(TREE, 0755) != 0) {
            printf("native_zsh_fpath: SKIP (nowhere to put a tree: %s)\n", strerror(errno));
            return 0;
        }
    }

    const time_t old = 1700000000;
    tree(old, "A");
    expect("a tree", ". A");
    make(FUNCTIONS "/A/B");
    expect("one made two levels down", ". A A/B");
    age(FUNCTIONS "/A/B", old);
    age(FUNCTIONS "/A", old + 1);
    expect("the same, long ago", ". A A/B");
    rmdir(FUNCTIONS "/A/B");
    expect("and removed", ". A");
    age(FUNCTIONS "/A", old + 2);
    expect("the same, long ago again", ". A");
    rename(FUNCTIONS "/A", FUNCTIONS "/C");
    expect("one renamed", ". C");
    age(FUNCTIONS, old + 3);
    expect("the same, long ago", ". C");

    // Another tree in its place, as old as the first.
    tree(old, "D");
    expect("another root's tree", ". D");
    umount(TREE);
    expect("the first again", ". C");
    umount(TREE);

    if (failures != 0) {
        printf("native_zsh_fpath: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("native_zsh_fpath: PASS\n");
    return 0;
}
