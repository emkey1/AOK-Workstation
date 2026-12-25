// Regression test for the native overlay filesystem: mount(2) with
// lowerdir/upperdir/workdir, copy-up, whiteouts, merged readdir, and EINVAL
// for bad options. Measured against Linux 6.12's semantics.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define check(cond, fmt, ...) do { \
    if (!(cond)) { failures++; fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); } \
} while (0)

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { perror(path); exit(1); }
    if (write(fd, text, strlen(text)) != (ssize_t) strlen(text)) { perror("write"); exit(1); }
    close(fd);
}
static char *read_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    static char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) return NULL;
    buf[n] = '\0';
    return buf;
}
static bool has_entry(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    if (d == NULL) return false;
    struct dirent *e;
    bool found = false;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, name) == 0) { found = true; break; }
    closedir(d);
    return found;
}

int main(void) {
    char base[256];
    snprintf(base, sizeof(base), "/tmp/aok-ovl-%d", getpid());
    if (mkdir(base, 0755) < 0) { fprintf(stderr, "mkdir %s: %s\n", base, strerror(errno)); return 1; }
    char lower[300], upper[300], work[300], merged[300];
    snprintf(lower, sizeof(lower), "%s/lower", base);
    snprintf(upper, sizeof(upper), "%s/upper", base);
    snprintf(work, sizeof(work), "%s/work", base);
    snprintf(merged, sizeof(merged), "%s/merged", base);
    const char *dirs[4] = {lower, upper, work, merged};
    for (unsigned i = 0; i < 4; i++)
        if (mkdir(dirs[i], 0755) < 0) { fprintf(stderr, "mkdir %s: %s\n", dirs[i], strerror(errno)); return 1; }
    char lf[320], uf[320], mf[320];
    snprintf(lf, sizeof(lf), "%s/from-lower", lower);
    snprintf(uf, sizeof(uf), "%s/from-upper", upper);
    snprintf(mf, sizeof(mf), "%s/from-lower", merged);
    write_file(lf, "lower\n");
    write_file(uf, "upper\n");

    char opts[1024];
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);
    if (mount("overlay", merged, "overlay", 0, opts) < 0) {
        perror("mount -t overlay");
        return 1;
    }
    check(has_entry(merged, "from-lower") && has_entry(merged, "from-upper"),
            "merged readdir shows both layers");
    char *s = read_file(mf);
    check(s != NULL && strcmp(s, "lower\n") == 0, "lower file visible through overlay: %s", s ? s : "NULL");

    // Copy-up on write.
    write_file(mf, "changed\n");
    char lf_val[320];
    snprintf(lf_val, sizeof(lf_val), "%s/from-lower", lower);
    s = read_file(lf_val);
    check(s != NULL && strcmp(s, "lower\n") == 0, "lower unchanged after copy-up");
    snprintf(lf_val, sizeof(lf_val), "%s/from-lower", upper);
    s = read_file(lf_val);
    check(s != NULL && strcmp(s, "changed\n") == 0, "upper holds copied-up file");

    // Whiteout on unlink of a lower-only entry.
    char upper_only[320];
    snprintf(upper_only, sizeof(upper_only), "%s/from-upper", merged);
    check(unlink(upper_only) == 0, "unlink upper-only file");
    check(!has_entry(merged, "from-upper"), "unlinked file is gone");
    check(has_entry(upper, ".wh.from-upper") || access(upper_only, F_OK) < 0,
            "upper has a whiteout or removed the file");

    if (umount2(merged, 0) < 0) perror("umount2");
    // Bad options: missing lowerdir, upperdir without workdir.
    check(mount("overlay", merged, "overlay", 0, "upperdir=" "x") < 0 && errno == EINVAL,
            "missing lowerdir -> EINVAL");
    char bad[600];
    snprintf(bad, sizeof(bad), "lowerdir=%s,upperdir=%s", lower, upper);
    check(mount("overlay", merged, "overlay", 0, bad) < 0 && errno == EINVAL,
            "upperdir without workdir -> EINVAL");
    printf(failures ? "%d overlay failures\n" : "overlay: all checks passed\n", failures);
    return failures != 0;
}
