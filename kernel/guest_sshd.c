// sshd for native mode.
//
// ssh, scp, sftp and ssh-keygen are NATIVE programs: host code compiled into
// the app and dispatched from the guest's execve. sshd cannot be one, and the
// reason is a single line in sshd-session.c:
//
//     pmonitor->m_pid = fork();
//
// a fork-and-continue, with both sides carrying on in sshd's own C code. A
// native program is a function call on a guest task's thread inside the app's
// ONE address space, so it cannot have two sides see different memory at the
// same addresses -- structurally the same wall the bash port hit. An ordinary
// emulated guest ELF forks normally, so the problem does not arise. The cost
// is connection setup and per-packet crypto speed, which is real for scp
// throughput and marginal for typing at a prompt, because the shell on the far
// end is native zsh either way. The crypto runs on the host when the Crypto
// Accel switch is on: the binaries are built to call kernel/ish_accel.c for
// chacha20-poly1305 themselves (tools/build-guest-sshd.sh, AOK_GUEST_ACCEL).
//
// Native mode has no distribution in it: /lib is empty and there is no libc to
// link against, so the binaries are static. They are built from the SAME
// vendored OpenSSH tree the native client comes from, by
// tools/build-guest-sshd.sh, which also explains why they are three binaries
// and not one.
//
// 21 MB of static aarch64 ELF compresses to 2.5 MB as one LZMA tar, so that is
// what ships: fs/aok.c serves the archive from the app bundle at
// /AOK/tools/guest-sshd-aarch64.tar.lzma, and this unpacks it into the root the
// first time a build runs. Unpacking into the root rather than running from
// /AOK is deliberate -- sshd checks the ownership and mode of what it execs,
// and the root is where a user can replace it with their own build.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "fs/fd.h"
#include "fs/path.h"
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/guest_sshd.h"
#include "kernel/hostinfo.h"
#include "platform/platform.h"
#include "debug.h"

// Where the three roles go. sshd execs the other two by the paths compiled
// into it, so this is not a free choice: see tools/build-guest-sshd.sh.
static const struct {
    const char *member;
    const char *dest;
} guest_sshd_files[] = {
    {"sshd",         "/usr/sbin/sshd"},
    {"sshd-session", "/usr/libexec/sshd-session"},
    {"sshd-auth",    "/usr/libexec/sshd-auth"},
};
#define GUEST_SSHD_FILE_COUNT \
    (sizeof(guest_sshd_files) / sizeof(guest_sshd_files[0]))

// The ustar header, which is all of tar this needs.
// tools/build-guest-sshd.sh writes --format=ustar deliberately: bsdtar's
// default pax format interleaves 'x' extended headers, and while the loop
// below skips those, plain ustar is one less thing to be surprised by.
struct ustar_header {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char chksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char padding[12];
};
_Static_assert(sizeof(struct ustar_header) == 512, "ustar header is one block");

#define USTAR_BLOCK 512

// A tar numeric field: octal digits, then a NUL or a space, and some writers
// pad with leading spaces. Returns false on a field that is not that, so a
// corrupt archive stops the walk instead of seeking to a wild offset.
static bool parse_octal(const char *field, size_t size, uint64_t *out) {
    uint64_t value = 0;
    size_t i = 0;
    while (i < size && field[i] == ' ')
        i++;
    if (i == size || field[i] < '0' || field[i] > '7')
        return false;
    for (; i < size; i++) {
        char c = field[i];
        if (c == '\0' || c == ' ')
            break;
        if (c < '0' || c > '7')
            return false;
        if (value > (UINT64_MAX - (uint64_t) (c - '0')) / 8)
            return false;
        value = value * 8 + (uint64_t) (c - '0');
    }
    *out = value;
    return true;
}

static bool path_exists(const char *path) {
    struct statbuf stat;
    return generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_) == 0;
}

// The archive, through the guest VFS, as the running task -- so the CLI and
// the app read it identically. Deliberately not native_root.c's read_file:
// that one caps at 1 MB, and this is 2.5.
#define ARCHIVE_MAX (32u * 1024 * 1024)

static char *read_archive(const char *path, size_t *len_out) {
    *len_out = 0;
    struct fd *fd = generic_open(path, O_RDONLY_, 0);
    if (IS_ERR(fd))
        return NULL;
    size_t cap = 1 << 20, len = 0;
    char *buf = malloc(cap);
    while (buf != NULL) {
        if (len == cap) {
            if (cap >= ARCHIVE_MAX) {
                free(buf);
                buf = NULL;
                break;
            }
            char *bigger = realloc(buf, cap * 2);
            if (bigger == NULL) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = bigger;
            cap *= 2;
        }
        ssize_t n = generic_read(fd, buf + len, cap - len);
        if (n < 0) {
            free(buf);
            buf = NULL;
            break;
        }
        if (n == 0)
            break;
        len += (size_t) n;
    }
    fd_close(fd);
    if (buf == NULL || len == 0) {
        free(buf);
        return NULL;
    }
    *len_out = len;
    return buf;
}

// Make every missing directory above PATH. One level is not enough: the first
// thing this ever wrote was /etc/ssh/sshd_config.d/10-aok-port.conf into a
// root whose /etc/ssh did not exist yet either, and a single mkdir of the leaf
// fails with ENOENT. That happens whenever the setting is applied before
// provisioning has built the skeleton -- which is the order the CLI's
// ISH_GUEST_SSHD takes, so that one run can both ask for sshd and install it.
static void ensure_parents(const char *path) {
    char dir[MAX_PATH];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == NULL || slash == dir)
        return;
    *slash = '\0';
    for (char *p = dir + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (!path_exists(dir))
            generic_mkdirat(AT_PWD, dir, 0755);
        *p = '/';
    }
    if (!path_exists(dir))
        generic_mkdirat(AT_PWD, dir, 0755);
}

// Write LEN bytes to PATH with MODE, through a temporary and a rename, so a
// reader -- or an sshd already running from the old copy -- never sees half a
// file.
static int write_guest_file(const char *path, const char *data, size_t len,
                            mode_t_ mode) {
    ensure_parents(path);

    char tmp[MAX_PATH];
    snprintf(tmp, sizeof(tmp), "%s.aok-new", path);
    generic_unlinkat(AT_PWD, tmp);
    struct fd *fd = generic_open(tmp, O_WRONLY_ | O_CREAT_ | O_EXCL_ | O_NOFOLLOW_, mode);
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);

    size_t done = 0;
    int err = 0;
    while (done < len) {
        ssize_t n = generic_write(fd, data + done, len - done);
        if (n <= 0) {
            err = n < 0 ? (int) n : _EIO;
            break;
        }
        done += (size_t) n;
    }
    fd_close(fd);

    if (err == 0)
        err = generic_setattrat(AT_PWD, tmp, make_attr(mode, mode), false);
    if (err == 0)
        err = generic_renameat(AT_PWD, tmp, AT_PWD, path, 0);
    if (err < 0)
        generic_unlinkat(AT_PWD, tmp);
    return err;
}

// The destination for a member name, or NULL for one this does not want. Only
// the basename is compared, so a tar made with a leading ./ or a directory
// prefix still lands correctly.
static const char *dest_for_member(const char *name) {
    const char *slash = strrchr(name, '/');
    const char *base = slash != NULL ? slash + 1 : name;
    for (size_t i = 0; i < GUEST_SSHD_FILE_COUNT; i++) {
        if (strcmp(base, guest_sshd_files[i].member) == 0)
            return guest_sshd_files[i].dest;
    }
    return NULL;
}

static long installed_build(void) {
    struct fd *fd = generic_open(GUEST_SSHD_STAMP, O_RDONLY_, 0);
    if (IS_ERR(fd))
        return -1;
    char buf[64] = {};
    ssize_t n = generic_read(fd, buf, sizeof(buf) - 1);
    fd_close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return strtol(buf, NULL, 10);
}

bool guest_sshd_installed(void) {
    for (size_t i = 0; i < GUEST_SSHD_FILE_COUNT; i++) {
        if (!path_exists(guest_sshd_files[i].dest))
            return false;
    }
    return installed_build() >= (long) buildTimestamp();
}

int guest_sshd_install(bool force) {
    if (!force && guest_sshd_installed())
        return 0;
    if (!path_exists(GUEST_SSHD_ARCHIVE_PATH))
        return _ENOENT;

    size_t packed_len = 0;
    char *packed = read_archive(GUEST_SSHD_ARCHIVE_PATH, &packed_len);
    if (packed == NULL)
        return _EIO;

    size_t tar_len = 0;
    char *tar = host_lzma_decompress(packed, packed_len, &tar_len);
    free(packed);
    if (tar == NULL)
        return _ENOSYS;

    // Walk the blocks. Every member this wants must be found, or the install
    // is reported as a failure rather than leaving two of three binaries in
    // place for sshd to fail on at the first connection.
    unsigned found = 0;
    int err = 0;
    size_t off = 0;
    while (off + USTAR_BLOCK <= tar_len) {
        const struct ustar_header *header =
            (const struct ustar_header *) (tar + off);
        if (header->name[0] == '\0')
            break; // the end-of-archive block

        uint64_t size = 0;
        if (!parse_octal(header->size, sizeof(header->size), &size)) {
            err = _EINVAL;
            break;
        }
        size_t data_off = off + USTAR_BLOCK;
        if (size > tar_len - data_off) {
            err = _EINVAL;
            break;
        }

        if (header->typeflag == '0' || header->typeflag == '\0') {
            char name[sizeof(header->name) + 1];
            memcpy(name, header->name, sizeof(header->name));
            name[sizeof(header->name)] = '\0';
            const char *dest = dest_for_member(name);
            if (dest != NULL) {
                err = write_guest_file(dest, tar + data_off, (size_t) size, 0755);
                if (err < 0)
                    break;
                found++;
            }
        }

        // Member data is padded out to a whole block.
        off = data_off + (((size_t) size + USTAR_BLOCK - 1) & ~(size_t) (USTAR_BLOCK - 1));
    }
    free(tar);

    if (err == 0 && found != GUEST_SSHD_FILE_COUNT)
        err = _EINVAL;
    if (err < 0) {
        printk("guest sshd: install failed (%d, %u of %zu members)\n",
               err, found, GUEST_SSHD_FILE_COUNT);
        return err;
    }

    char stamp[64];
    int len = snprintf(stamp, sizeof(stamp), "%ld\n", (long) buildTimestamp());
    err = write_guest_file(GUEST_SSHD_STAMP, stamp, (size_t) len, 0644);
    if (err < 0)
        return err;
    printk("guest sshd: installed %zu binaries\n", GUEST_SSHD_FILE_COUNT);
    return 0;
}

bool guest_sshd_enabled(void) {
    return path_exists(GUEST_SSHD_ENABLED);
}

int guest_sshd_set_enabled(bool enabled, unsigned port) {
    if (!enabled) {
        // The port file stays: it is the user's choice, and leaving it means
        // turning sshd back on does not silently move the port.
        int err = generic_unlinkat(AT_PWD, GUEST_SSHD_ENABLED);
        return (err == _ENOENT) ? 0 : err;
    }

    // 1..65535, not 1024.., because AOK's roots have always used 1022. A
    // bind that low is refused to a non-root process on macOS but not on iOS,
    // which is where this runs; see ISHGuestSshdPortMin in
    // app/UserPreferences.m for what assuming otherwise cost.
    if (port < 1 || port > 65535)
        return _EINVAL;

    char conf[128];
    int len = snprintf(conf, sizeof(conf),
                       "# Written by AOK-Workstation's Settings. Included before the rest of\n"
                       "# sshd_config, so this wins.\n"
                       "Port %u\n", port);
    int err = write_guest_file("/etc/ssh/sshd_config.d/10-aok-port.conf", conf,
                               (size_t) len, 0644);
    if (err < 0)
        return err;

    static const char flag[] =
        "# AOK-Workstation starts sshd in this root while this file exists; see\n"
        "# /etc/rc.d/S50sshd and /AOK/docs/native-mode.md. Settings writes and\n"
        "# removes it, and so can you.\n";
    return write_guest_file(GUEST_SSHD_ENABLED, flag, sizeof(flag) - 1, 0644);
}

// Whether 11-aok-password.conf turns password login on: its first
// PasswordAuthentication line, as sshd reads it. Missing or anything else is
// off, which is sshd_config's own setting.
bool guest_sshd_password_login(void) {
    struct fd *fd = generic_open(GUEST_SSHD_PASSWORD_CONF, O_RDONLY_, 0);
    if (IS_ERR(fd))
        return false;
    char buf[512] = {};
    ssize_t n = generic_read(fd, buf, sizeof(buf) - 1);
    fd_close(fd);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    for (char *line = buf; line != NULL && *line != '\0'; ) {
        char *end = strchr(line, '\n');
        if (end != NULL)
            *end = '\0';
        while (*line == ' ' || *line == '\t')
            line++;
        if (strncasecmp(line, "PasswordAuthentication", 22) == 0 &&
                (line[22] == ' ' || line[22] == '\t')) {
            char *value = line + 22;
            while (*value == ' ' || *value == '\t')
                value++;
            return strncasecmp(value, "yes", 3) == 0;
        }
        line = end != NULL ? end + 1 : NULL;
    }
    return false;
}

int guest_sshd_set_password_login(bool enabled) {
    // Written either way rather than removed when off: "no" here is the
    // switch's answer, and it outranks a "yes" someone put lower down.
    char conf[192];
    int len = snprintf(conf, sizeof(conf),
                       "# Written by AOK-Workstation's Settings (sshd -> Password Login). Included\n"
                       "# before the rest of sshd_config, so this wins.\n"
                       "PasswordAuthentication %s\n", enabled ? "yes" : "no");
    return write_guest_file(GUEST_SSHD_PASSWORD_CONF, conf, (size_t) len, 0644);
}

// ---- one host key for every filesystem -------------------------------------

static const char *const host_key_kinds[] = {"ed25519", "ecdsa", "rsa", "mldsa44_ed25519"};
#define HOST_KEY_KINDS (sizeof(host_key_kinds) / sizeof(host_key_kinds[0]))
#define HOST_KEY_MAX 16384
#define HOST_KEY_OWN ".aok-own"

static void host_key_path(char *path, size_t size, const char *kind, const char *suffix) {
    snprintf(path, size, "/etc/ssh/ssh_host_%s_key%s", kind, suffix);
}

// The whole of a small file in the root, or a negative errno; one that is
// empty or too big to be a key is _EINVAL. BUF has room for HOST_KEY_MAX.
static ssize_t read_guest_key(const char *path, char *buf) {
    struct fd *fd = generic_open(path, O_RDONLY_ | O_NONBLOCK_, 0);
    if (IS_ERR(fd))
        return PTR_ERR(fd);
    size_t len = 0;
    ssize_t n;
    while ((n = generic_read(fd, buf + len, HOST_KEY_MAX - len)) > 0) {
        len += (size_t) n;
        if (len == HOST_KEY_MAX)
            break;
    }
    fd_close(fd);
    if (n < 0)
        return n;
    return len == 0 || len == HOST_KEY_MAX ? _EINVAL : (ssize_t) len;
}

static ssize_t read_stored_key(const char *store, const char *kind, const char *suffix, char *buf) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s/ssh_host_%s_key%s", store, kind, suffix);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno_map();
    size_t len = 0;
    ssize_t n;
    while ((n = read(fd, buf + len, HOST_KEY_MAX - len)) > 0) {
        len += (size_t) n;
        if (len == HOST_KEY_MAX)
            break;
    }
    int err = n < 0 ? errno_map() : 0;
    close(fd);
    if (err < 0)
        return err;
    return len == 0 || len == HOST_KEY_MAX ? _EINVAL : (ssize_t) len;
}

static int write_stored_key(const char *store, const char *kind, const char *suffix,
                            const char *data, size_t len) {
    char path[MAX_PATH], tmp[MAX_PATH + 8];
    snprintf(path, sizeof(path), "%s/ssh_host_%s_key%s", store, kind, suffix);
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return errno_map();
    int err = 0;
    for (size_t done = 0; done < len && err == 0; ) {
        ssize_t n = write(fd, data + done, len - done);
        if (n < 0)
            err = errno_map();
        else
            done += (size_t) n;
    }
    if (close(fd) < 0 && err == 0)
        err = errno_map();
    if (err == 0 && rename(tmp, path) < 0)
        err = errno_map();
    if (err < 0)
        unlink(tmp);
    return err;
}

// The root's KIND key into STORE. The public half goes first: a private key in
// STORE is what says the pair is there.
static int store_host_key(const char *store, const char *kind, char *buf) {
    char path[MAX_PATH];
    host_key_path(path, sizeof(path), kind, ".pub");
    ssize_t len = read_guest_key(path, buf);
    if (len >= 0) {
        int err = write_stored_key(store, kind, ".pub", buf, (size_t) len);
        if (err < 0)
            return err;
    }
    host_key_path(path, sizeof(path), kind, "");
    len = read_guest_key(path, buf);
    if (len < 0)
        return (int) len;
    return write_stored_key(store, kind, "", buf, (size_t) len);
}

void guest_host_keys_forget(const char *store) {
    static const char *const suffixes[] = {"", ".pub", ".new", ".pub.new"};
    for (size_t i = 0; i < HOST_KEY_KINDS; i++) {
        for (size_t j = 0; j < sizeof(suffixes) / sizeof(suffixes[0]); j++) {
            char path[MAX_PATH];
            snprintf(path, sizeof(path), "%s/ssh_host_%s_key%s", store, host_key_kinds[i], suffixes[j]);
            unlink(path);
        }
    }
}

int guest_host_keys_share(const char *store) {
    char path[MAX_PATH];
    host_key_path(path, sizeof(path), "ed25519", "");
    if (!path_exists(path))
        return _ENOENT;
    char *buf = malloc(HOST_KEY_MAX);
    if (buf == NULL)
        return _ENOMEM;
    guest_host_keys_forget(store);
    int err = 0;
    for (size_t i = 0; i < HOST_KEY_KINDS && err == 0; i++) {
        err = store_host_key(store, host_key_kinds[i], buf);
        if (err == _ENOENT && i > 0)
            err = 0;
    }
    if (err < 0)
        guest_host_keys_forget(store);
    memset(buf, 0, HOST_KEY_MAX);
    free(buf);
    return err;
}

// Move KEY and its public half between their usual names and .aok-own. The
// private key moves last, as it is what says that a pair is there.
static int move_host_key(const char *kind, const char *from, const char *to) {
    static const char *const halves[] = {".pub", ""};
    for (size_t i = 0; i < 2; i++) {
        char old[MAX_PATH], new[MAX_PATH], suffix[32];
        snprintf(suffix, sizeof(suffix), "%s%s", halves[i], from);
        host_key_path(old, sizeof(old), kind, suffix);
        snprintf(suffix, sizeof(suffix), "%s%s", halves[i], to);
        host_key_path(new, sizeof(new), kind, suffix);
        int err = generic_renameat(AT_PWD, old, AT_PWD, new, 0);
        if (err < 0 && !(err == _ENOENT && i == 0))
            return err;
    }
    return 0;
}

int guest_host_keys_apply(const char *store) {
    char *shared = malloc(HOST_KEY_MAX), *mine = malloc(HOST_KEY_MAX);
    int first_err = shared == NULL || mine == NULL ? _ENOMEM : 0;
    for (size_t i = 0; i < HOST_KEY_KINDS && first_err != _ENOMEM; i++) {
        const char *kind = host_key_kinds[i];
        char path[MAX_PATH];
        host_key_path(path, sizeof(path), kind, "");
        ssize_t mine_len = read_guest_key(path, mine);
        ssize_t len = read_stored_key(store, kind, "", shared);
        int err = 0;
        if (len == _ENOENT) {
            if (mine_len >= 0)
                err = store_host_key(store, kind, mine);
        } else if (len < 0) {
            err = (int) len;
        } else if (len != mine_len || memcmp(shared, mine, (size_t) len) != 0) {
            if (mine_len != _ENOENT)
                err = move_host_key(kind, "", HOST_KEY_OWN);
            // Public half first here too: a boot cut short in between has no
            // private key yet, and the next one does this again.
            if (err == 0) {
                ssize_t pub = read_stored_key(store, kind, ".pub", mine);
                host_key_path(path, sizeof(path), kind, ".pub");
                if (pub >= 0)
                    err = write_guest_file(path, mine, (size_t) pub, 0644);
            }
            if (err == 0) {
                host_key_path(path, sizeof(path), kind, "");
                err = write_guest_file(path, shared, (size_t) len, 0600);
            }
        }
        if (err < 0 && first_err == 0)
            first_err = err;
    }
    if (shared != NULL)
        memset(shared, 0, HOST_KEY_MAX);
    if (mine != NULL)
        memset(mine, 0, HOST_KEY_MAX);
    free(shared);
    free(mine);
    return first_err;
}

int guest_host_keys_restore(void) {
    int first_err = 0;
    for (size_t i = 0; i < HOST_KEY_KINDS; i++) {
        char path[MAX_PATH];
        host_key_path(path, sizeof(path), host_key_kinds[i], HOST_KEY_OWN);
        if (!path_exists(path))
            continue;
        int err = move_host_key(host_key_kinds[i], HOST_KEY_OWN, "");
        if (err < 0 && first_err == 0)
            first_err = err;
    }
    return first_err;
}
