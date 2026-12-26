// LD_PRELOAD compatibility shim: redirects `mount(2)` of type "overlay" to a
// FUSE overlay daemon on AOK kernels that were not rebuilt with the native
// overlay patch. Fail-closed: every other call is a pure pass-through, and a
// missing /dev/fuse or daemon returns EOPNOTSUPP rather than faking success.
// Enable per-login-shell with `aok-compat shim on` (never /etc/ld.so.preload).
#define _GNU_SOURCE
#include "overlay_opts.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define SHIM_BIN "/usr/local/lib/aok-compat/aok-overlayfs"
#define STATE_FILE "/var/lib/aok-compat/mounts"

static int native_overlay_cached = -1;

static int has_native_overlay(void) {
    if (native_overlay_cached >= 0)
        return native_overlay_cached;
    native_overlay_cached = 0;
    FILE *f = fopen("/proc/filesystems", "r");
    if (f != NULL) {
        char line[256];
        while (fgets(line, sizeof(line), f) != NULL) {
            char *end = strchr(line, '\n');
            if (end != NULL) *end = '\0';
            const char *p = strstr(line, "overlay");
            if (p != NULL && p > line && (p[-1] == ' ' || p[-1] == '\t') && p[7] == '\0')
                native_overlay_cached = 1;
        }
        fclose(f);
    }
    return native_overlay_cached;
}

static char *absolute_dir(const char *s) {
    if (s[0] == '/') return strdup(s);
    return realpath(s, NULL);
}

static void note_mount(const char *target, pid_t pid) {
    FILE *f = fopen(STATE_FILE, "a");
    if (f != NULL) {
        fprintf(f, "%d %s\n", (int) pid, target);
        fclose(f);
    }
}

int mount(const char *source, const char *target, const char *fstype,
        unsigned long flags, const void *data) {
    static int (*real_mount)(const char *, const char *, const char *, unsigned long, const void *);
    if (real_mount == NULL)
        real_mount = dlsym(RTLD_NEXT, "mount");
    if (real_mount == NULL) {
        errno = ENOSYS;
        return -1;
    }
    if (getenv("AOK_COMPAT_SHIM_OFF") != NULL || fstype == NULL ||
            strcmp(fstype, "overlay") != 0 || has_native_overlay())
        return real_mount(source, target, fstype, flags, data);

    const char *opts = data != NULL ? (const char *) data : "";
    struct aok_ov_opts o = {0};
    char *lowers[AOK_OV_MAX_LOWER] = {0};
    char *upper = NULL, *work = NULL;
    unsigned nlowers = 0;
    if (aok_ov_opts_parse(opts, &o) < 0) {
        errno = EINVAL;
        return -1;
    }
    for (unsigned i = 0; i < o.nlower; i++) {
        lowers[i] = absolute_dir(o.lower[i]);
        if (lowers[i] == NULL) { errno = ENOENT; goto fail; }
        nlowers++;
    }
    if (o.upper != NULL) upper = absolute_dir(o.upper);
    if (o.work != NULL) work = absolute_dir(o.work);
    if ((o.upper != NULL && upper == NULL) || (o.work != NULL && work == NULL)) {
        errno = ENOENT;
        goto fail;
    }
    char full_opts[4096] = "lowerdir=";
    size_t at = strlen(full_opts);
    for (unsigned i = 0; i < nlowers; i++) {
        int n = snprintf(full_opts + at, sizeof(full_opts) - at, "%s%s",
                i != 0 ? ":" : "", lowers[i]);
        if (n < 0 || (size_t) n >= sizeof(full_opts) - at) { errno = EINVAL; goto fail; }
        at += (size_t) n;
    }
    if (upper != NULL) {
        int n = snprintf(full_opts + at, sizeof(full_opts) - at, ",upperdir=%s,workdir=%s", upper, work);
        if (n < 0 || (size_t) n >= sizeof(full_opts) - at) { errno = EINVAL; goto fail; }
    }

    int fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fuse_fd < 0)
        goto fail; // ENOENT: no /dev/fuse, honest failure

    const char *bin = getenv("AOK_COMPAT_OVERLAYFS_BIN");
    if (bin == NULL) bin = SHIM_BIN;
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(fuse_fd);
        errno = e;
        goto fail;
    }
    if (pid == 0) {
        dup2(fuse_fd, 3);
        if (fuse_fd != 3) close(fuse_fd);
        execl(bin, bin, "-o", full_opts, (char *) NULL);
        _exit(127);
    }
    close(fuse_fd); // child owns fd 3

    char fuseargs[256];
    snprintf(fuseargs, sizeof(fuseargs), "fd=3,rootmode=40000,user_id=%u,group_id=%u",
            (unsigned) geteuid(), (unsigned) getegid());
    int err = real_mount("aok-overlayfs", target, "fuse", flags, fuseargs);
    int saved = errno;
    if (err < 0) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        errno = saved;
        goto fail;
    }
    note_mount(target, pid);
    aok_ov_opts_free(&o);
    for (unsigned i = 0; i < nlowers; i++) free(lowers[i]);
    free(upper); free(work);
    return 0;

fail:
    aok_ov_opts_free(&o);
    for (unsigned i = 0; i < nlowers; i++) free(lowers[i]);
    free(upper); free(work);
    return -1;
}

int umount2(const char *target, int flags) {
    static int (*real_umount2)(const char *, int);
    if (real_umount2 == NULL)
        real_umount2 = dlsym(RTLD_NEXT, "umount2");
    if (real_umount2 == NULL) {
        errno = ENOSYS;
        return -1;
    }
    int err = real_umount2(target, flags);
    if (err != 0 || target == NULL)
        return err;
    FILE *f = fopen(STATE_FILE, "r");
    if (f == NULL)
        return 0;
    char line[1024], keep[4096] = "";
    int pid;
    char path[900];
    while (fgets(line, sizeof(line), f) != NULL) {
        if (sscanf(line, "%d %899s", &pid, path) == 2 && strcmp(path, target) == 0) {
            kill(pid, SIGTERM);
            waitpid(pid, NULL, 0);
        } else if (strlen(keep) + strlen(line) < sizeof(keep)) {
            strcat(keep, line);
        }
    }
    fclose(f);
    f = fopen(STATE_FILE, "w");
    if (f != NULL) { fputs(keep, f); fclose(f); }
    return 0;
}
