// The native cp and mv keep what GNU's keep of a file beside its bytes: its
// extended attributes, its capabilities and its ACLs. SmallCLUE's kept none, so
// `cp -a` of a tree -- which is ours wherever native-links.sh has run -- made
// ping lose its capability and a shared directory its ACL, and said nothing.
//
// What GNU coreutils 9 does, checked against 9.7 by running this with
// AOK_CP=/bin/cp AOK_MV=/bin/mv:
//   cp           nothing; a copy into a directory with a default ACL gets that
//   cp -p        the ACL, which is part of the mode, and no other attribute
//   cp -a        everything, a directory's default ACL too
//   --preserve=xattr   the attributes and not the ACL
//   mv to another filesystem  everything
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define NAME "native_cp_xattr"
#define ACCESS "system.posix_acl_access"
#define DEFAULT "system.posix_acl_default"

static int failures;
#define SMALLCLUE "/AOK/native/smallclue"
// Links to it by these names, as native-links.sh makes.
static char cp[300], mv[300];

struct acl { uint32_t version; struct { uint16_t tag, perm; uint32_t id; } e[5]; };
static struct acl acl_for(unsigned uid) {
    return (struct acl) {2, {{1, 7, ~0u}, {2, 6, uid}, {4, 5, ~0u}, {16, 7, ~0u}, {32, 0, ~0u}}};
}

static void run(const char *prog, ...) {
    char *argv[8] = {(char *) prog};
    va_list ap;
    va_start(ap, prog);
    for (int i = 1; i < 7 && (argv[i] = va_arg(ap, char *)) != NULL; i++)
        ;
    va_end(ap);
    pid_t pid = fork();
    if (pid == 0) {
        execv(prog, argv);
        _exit(127);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    if (status != 0) {
        printf(NAME ": %s %s %s: status %#x\n", prog, argv[1], argv[2], status);
        failures++;
    }
}

// Has `path` the attribute `name`, and as `like` has it?
static int same(const char *path, const char *name, const char *like) {
    char a[256], b[256];
    ssize_t n = getxattr(path, name, a, sizeof(a)), m = getxattr(like, name, b, sizeof(b));
    return n > 0 && n == m && memcmp(a, b, (size_t) n) == 0;
}
static void want(const char *how, const char *path, const char *like, int user, int caps, int acl) {
    int got_user = same(path, "user.note", like), got_caps = same(path, "security.capability", like),
        got_acl = same(path, ACCESS, like);
    if (got_user != user || got_caps != caps || got_acl != acl) {
        printf(NAME ": %s: user.note %d (wanted %d), capability %d (%d), ACL %d (%d)\n", how,
                got_user, user, got_caps, caps, got_acl, acl);
        failures++;
    }
    struct stat a, b;
    if (stat(path, &a) != 0 || stat(like, &b) != 0 || a.st_size != b.st_size) {
        printf(NAME ": %s: not copied\n", how);
        failures++;
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    int theirs = getenv("AOK_CP") != NULL && getenv("AOK_MV") != NULL;
    if (geteuid() != 0 || (!theirs && access(SMALLCLUE, X_OK) != 0)) {
        printf(NAME ": SKIP (needs root and " SMALLCLUE ")\n");
        return 0;
    }
    char dir[] = "/tmp/native_cp_xattr.XXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0) {
        printf(NAME ": FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    snprintf(cp, sizeof(cp), "%s/cp", dir);
    snprintf(mv, sizeof(mv), "%s/mv", dir);
    if (symlink(theirs ? getenv("AOK_CP") : SMALLCLUE, cp) != 0 ||
            symlink(theirs ? getenv("AOK_MV") : SMALLCLUE, mv) != 0) {
        printf(NAME ": FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    mkdir("s", 0755);
    mkdir("other", 0755);
    mkdir("gives", 0755);
    int mounted = mount("none", "other", "tmpfs", 0, NULL) == 0;
    int fd = open("s/f", O_CREAT | O_WRONLY, 0750);
    int bad = fd < 0 || write(fd, "x", 1) != 1;
    close(fd);
    unsigned char caps[20] = {1, 0, 0, 2, 0, 0x20};
    struct acl on_file = acl_for(1000), on_dir = acl_for(1001);
    bad |= chown("s/f", 7, 8) != 0;
    bad |= setxattr("s/f", "user.note", "hello", 5, 0) != 0;
    bad |= setxattr("s/f", "security.capability", caps, sizeof(caps), 0) != 0;
    bad |= setxattr("s/f", ACCESS, &on_file, sizeof(on_file), 0) != 0;
    bad |= setxattr("s", DEFAULT, &on_dir, sizeof(on_dir), 0) != 0;
    bad |= setxattr("gives", DEFAULT, &on_dir, sizeof(on_dir), 0) != 0;
    if (bad) {
        printf(NAME ": FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    close(open("bare", O_CREAT | O_WRONLY, 0640));

    run(cp, "s/f", "plain", NULL);
    want("cp", "plain", "s/f", 0, 0, 0);
    run(cp, "-p", "s/f", "p", NULL);
    want("cp -p", "p", "s/f", 0, 0, 1);
    run(cp, "--preserve=xattr", "s/f", "x", NULL);
    want("cp --preserve=xattr", "x", "s/f", 1, 1, 0);
    run(cp, "-a", "--no-preserve=xattr", "s/f", "nx", NULL);
    want("cp -a --no-preserve=xattr", "nx", "s/f", 0, 0, 1);
    run(cp, "-a", "s", "a", NULL);
    want("cp -a", "a/f", "s/f", 1, 1, 1);
    if (!same("a", DEFAULT, "s")) {
        printf(NAME ": cp -a: the directory's default ACL is gone\n");
        failures++;
    }
    run(cp, "bare", "gives/bare", NULL);
    if (getxattr("gives/bare", ACCESS, NULL, 0) <= 0) {
        printf(NAME ": cp into a directory with a default ACL: not inherited\n");
        failures++;
    }
    if (mounted) {
        run(cp, "-a", "s/f", "keep", NULL);
        run(mv, "s", "other/s", NULL);
        want("mv to another filesystem", "other/s/f", "keep", 1, 1, 1);
        umount("other");
    }
    if (chdir("/") == 0)
        run("/bin/rm", "-rf", dir, NULL);
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
