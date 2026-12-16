//
//  GuestProvisioning.m
//  AOK-Workstation
//
//  What the app writes into a root as it boots: directories, device nodes and
//  symlinks made if missing, /etc/hostname and /etc/hosts, and the time zone,
//  which follows the device's while the choice is still AOK's to make.
//

#import "AppDelegateInternal.h"
#include "fs/path.h"
#include "kernel/BatteryStatus.h"
#include "kernel/fs.h"

static int EnsurePathRemoved(const char *path, const struct statbuf *stat) {
    if (S_ISDIR(stat->mode))
        return generic_rmdirat(AT_PWD, path);
    return generic_unlinkat(AT_PWD, path);
}

int EnsureDirectory(const char *path, mode_t_ mode) {
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_);
    if (err == _ENOENT)
        return generic_mkdirat(AT_PWD, path, mode & 07777);
    if (err < 0)
        return err;

    if (!S_ISDIR(stat.mode)) {
        err = EnsurePathRemoved(path, &stat);
        if (err < 0)
            return err;
        return generic_mkdirat(AT_PWD, path, mode & 07777);
    }

    if ((stat.mode & 07777) != (mode & 07777))
        return generic_setattrat(AT_PWD, path, make_attr(mode, mode & 07777), false);
    return 0;
}

int EnsureCharacterDevice(const char *path, mode_t_ mode, dev_t_ device) {
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_);
    if (err == _ENOENT)
        return generic_mknodat(AT_PWD, path, mode, device);
    if (err < 0)
        return err;

    mode_t_ permissions = mode & 07777;
    // Compare against the type the CALLER asked for, not S_IFCHR. Every caller
    // but one passes S_IFCHR, but /dev/aokswap0 is a block device, and an
    // unconditional S_ISCHR test would decide the block node was the wrong type
    // and recreate it on every single boot.
    bool wrongType = (stat.mode & S_IFMT) != (mode & S_IFMT);
    bool wrongDevice = stat.rdev != device;
    if (wrongType || wrongDevice) {
        err = EnsurePathRemoved(path, &stat);
        if (err < 0)
            return err;
        return generic_mknodat(AT_PWD, path, mode, device);
    }

    if ((stat.mode & 07777) != permissions)
        return generic_setattrat(AT_PWD, path, make_attr(mode, permissions), false);
    return 0;
}

// Ensure PATH is a regular file with non-empty contents: writes CONTENTS when the file is
// missing OR exists as a regular file but is zero-length. A file that already has content
// (e.g. a value the user set) is left untouched. Docker-exported rootfs images ship
// /etc/hostname and /etc/hosts as empty 0-byte files (both are runtime bind-mounts inside
// the container, so the exported image layer is empty), so a missing-only check would
// leave them empty -- which gives the whole system an empty hostname.
static int EnsureRegularFileNonEmpty(const char *path, const char *contents, mode_t_ mode) {
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_);
    if (err >= 0) {
        if (!S_ISREG(stat.mode))
            return _EEXIST;
        if (stat.size > 0)
            return 0;
        // exists but empty -- fall through and write the default contents
    } else if (err != _ENOENT) {
        return err;
    }

    struct fd *fd = generic_open(path, O_WRONLY_ | O_CREAT_ | O_TRUNC_, mode & 07777);
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);
    if (contents != NULL && contents[0] != '\0') {
        ssize_t written = generic_write(fd, contents, strlen(contents));
        if (written < 0) {
            fd_close(fd);
            return (int) written;
        }
    }
    fd_close(fd);
    return 0;
}

// ---- the guest's time zone follows the device's ---------------------------
//
// A root brings a zone of its own -- Devuan's /etc/localtime names Etc/UTC, an Arch
// tarball has none -- and that file is the guest's only source: the kernel reports
// tz 0, as Linux does (kernel/time.c). So a Devuan root on a Mac in London told the
// time an hour behind the menu bar. Each boot now points /etc/localtime at the
// device's zone, but only while the choice is still AOK's to make:
//
//   - there is no /etc/localtime;
//   - it is the distribution's UTC, and AOK has never set a zone in this root;
//   - it is still the zone AOK set last time, so a root follows a device that
//     travels.
//
// Any other zone is somebody's choice, and stays. So does everything in a root that
// lacks the zone's file: no tzdata (a fresh Alpine), or one too old for the name.
//
// What AOK set is recorded in /etc/aok-localtime -- in the root, not in the app's
// preferences, because the question it answers is about this root's /etc/localtime.
// It sits beside that file, travels with the root through export, import and
// snapshots, and is where someone wondering why the link moved will look. Its mere
// existence is what tells the distribution's UTC from a UTC chosen after AOK had set
// a zone, so it is never removed.
//
// The link is absolute, /usr/share/zoneinfo/<zone>, as Debian's tzdata writes it and
// reads it back. /etc/timezone is rewritten to match where it exists and never
// created: Debian 13's tzdata stopped creating it and keeps it current only where it
// is present, and a stale copy contradicts the link for anything that reads both --
// Python's tzlocal warns when they differ.
static const char kGuestLocaltimeMarker[] = "/etc/aok-localtime";

// An IANA name that is safe to put after /usr/share/zoneinfo/: no leading or
// trailing slash, no empty, "." or ".." component, nothing outside the characters
// zone names use. The name comes from the host, but it becomes a path in the guest.
static bool GuestZoneNameIsSafe(const char *name) {
    size_t len = strlen(name);
    if (len == 0 || len >= 128 || name[0] == '/' || name[len - 1] == '/')
        return false;
    for (const char *p = name; *p != '\0'; p++) {
        if (!isalnum((unsigned char) *p) && strchr("/_+-.", *p) == NULL)
            return false;
    }
    for (const char *component = name;;) {
        const char *slash = strchr(component, '/');
        size_t clen = slash != NULL ? (size_t) (slash - component) : strlen(component);
        if (clen == 0 || (clen == 1 && component[0] == '.') ||
                (clen == 2 && component[0] == '.' && component[1] == '.'))
            return false;
        if (slash == NULL)
            return true;
        component = slash + 1;
    }
}

// The zone a /etc/localtime link names: whatever follows "zoneinfo/". That covers
// /usr/share/zoneinfo/<zone> (Debian, Arch, this code), ../usr/share/zoneinfo/<zone>
// (timedatectl) and /etc/zoneinfo/<zone> (Alpine's setup-timezone). The posix/ and
// right/ trees name the same zones.
static bool GuestZoneNameFromLink(const char *target, char *zone, size_t size) {
    const char *name = NULL;
    for (const char *at = strstr(target, "zoneinfo/"); at != NULL; at = strstr(at + 1, "zoneinfo/")) {
        if (at == target || at[-1] == '/')
            name = at + strlen("zoneinfo/");
    }
    if (name == NULL)
        return false;
    if (strncmp(name, "posix/", 6) == 0 || strncmp(name, "right/", 6) == 0)
        name += 6;
    size_t len = strlen(name);
    if (len == 0 || len >= size)
        return false;
    memcpy(zone, name, len + 1);
    return true;
}

static bool GuestZoneIsUTC(const char *zone) {
    return strcmp(zone, "UTC") == 0 || strcmp(zone, "Etc/UTC") == 0;
}

// Up to SIZE bytes of a guest file. The length read, or a negative errno.
static ssize_t ReadGuestFile(const char *path, char *buf, size_t size) {
    struct fd *fd = generic_open(path, O_RDONLY_, 0);
    if (IS_ERR(fd))
        return (ssize_t) PTR_ERR(fd);
    size_t total = 0;
    while (total < size) {
        ssize_t n = generic_read(fd, buf + total, size - total);
        if (n < 0) {
            fd_close(fd);
            return n;
        }
        if (n == 0)
            break;
        total += (size_t) n;
    }
    fd_close(fd);
    return (ssize_t) total;
}

// Replace PATH with CONTENTS: written beside it, then renamed over it, so a boot cut
// short leaves the old file or the new one and never a truncated one.
static int WriteGuestFileReplacing(const char *path, const char *contents, mode_t_ mode) {
    char temp[MAX_PATH];
    snprintf(temp, sizeof(temp), "%s.aok-new", path);
    generic_unlinkat(AT_PWD, temp);
    struct fd *fd = generic_open(temp, O_WRONLY_ | O_CREAT_ | O_TRUNC_, mode & 07777);
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);
    size_t len = strlen(contents);
    ssize_t written = generic_write(fd, contents, len);
    fd_close(fd);
    if (written < 0 || (size_t) written != len) {
        generic_unlinkat(AT_PWD, temp);
        return written < 0 ? (int) written : _EIO;
    }
    int err = generic_renameat(AT_PWD, temp, AT_PWD, path, 0);
    if (err < 0)
        generic_unlinkat(AT_PWD, temp);
    return err;
}

// Whether the regular file at PATH holds exactly the zone ZONE's data. For a
// /etc/localtime that is a copy rather than a link, which is how some images and
// older Alpine instructions leave it.
static bool GuestFileIsZone(const char *path, const char *zone) {
    char zonefile[MAX_PATH];
    snprintf(zonefile, sizeof(zonefile), "/usr/share/zoneinfo/%s", zone);
    struct statbuf a, b;
    if (generic_statat(AT_PWD, path, &a, 0) < 0 || generic_statat(AT_PWD, zonefile, &b, 0) < 0)
        return false;
    // A zone file is a few KB; anything much bigger is not one.
    if (!S_ISREG(a.mode) || !S_ISREG(b.mode) || a.size != b.size || a.size == 0 || a.size > (1 << 20))
        return false;
    size_t size = (size_t) a.size;
    char *left = malloc(size), *right = malloc(size);
    bool same = left != NULL && right != NULL &&
                ReadGuestFile(path, left, size) == (ssize_t) size &&
                ReadGuestFile(zonefile, right, size) == (ssize_t) size &&
                memcmp(left, right, size) == 0;
    free(left);
    free(right);
    return same;
}

// The zone /etc/aok-localtime records, if the file exists at all. A marker that
// exists but names nothing readable still means "AOK has set a zone here".
static bool ReadGuestLocaltimeMarker(char *zone, size_t size) {
    zone[0] = '\0';
    char buf[512];
    ssize_t n = ReadGuestFile(kGuestLocaltimeMarker, buf, sizeof(buf) - 1);
    if (n < 0)
        return n != _ENOENT;
    buf[n] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
        line[strcspn(line, " \t\r")] = '\0';
        if (line[0] == '\0' || line[0] == '#')
            continue;
        if (strlen(line) < size)
            strcpy(zone, line);
        break;
    }
    return true;
}

static void ProvisionGuestTimeZone(void) {
    char zone[128];
    if (!hostTimeZoneName(zone, sizeof(zone)) || !GuestZoneNameIsSafe(zone))
        return;
    char zonefile[MAX_PATH];
    snprintf(zonefile, sizeof(zonefile), "/usr/share/zoneinfo/%s", zone);
    struct statbuf stat;
    if (generic_statat(AT_PWD, zonefile, &stat, 0) < 0 || !S_ISREG(stat.mode))
        return;

    char applied[128];
    bool applied_before = ReadGuestLocaltimeMarker(applied, sizeof(applied));

    bool apply = false;
    int err = generic_statat(AT_PWD, "/etc/localtime", &stat, AT_SYMLINK_NOFOLLOW_);
    if (err == _ENOENT) {
        apply = true;
    } else if (err < 0) {
        return;
    } else if (S_ISLNK(stat.mode)) {
        char target[MAX_PATH];
        ssize_t len = generic_readlinkat(AT_PWD, "/etc/localtime", target, sizeof(target) - 1);
        if (len < 0)
            return;
        target[len] = '\0';
        char current[128];
        // A link to something that is not a zone is an arrangement of somebody's own.
        if (!GuestZoneNameFromLink(target, current, sizeof(current)))
            return;
        if (strcmp(current, zone) == 0)
            return;
        apply = applied_before ? strcmp(current, applied) == 0 : GuestZoneIsUTC(current);
    } else if (S_ISREG(stat.mode)) {
        if (GuestFileIsZone("/etc/localtime", zone))
            return;
        if (applied_before)
            apply = applied[0] != '\0' && GuestFileIsZone("/etc/localtime", applied);
        else
            apply = GuestFileIsZone("/etc/localtime", "Etc/UTC") || GuestFileIsZone("/etc/localtime", "UTC");
    }
    if (!apply)
        return;

    // The link goes in beside the old file and is renamed over it, as tzdata does,
    // so there is no moment without an /etc/localtime.
    static const char temp[] = "/etc/localtime.aok-new";
    generic_unlinkat(AT_PWD, temp);
    if (generic_symlinkat(zonefile, AT_PWD, temp) < 0)
        return;
    if (generic_renameat(AT_PWD, temp, AT_PWD, "/etc/localtime", 0) < 0) {
        generic_unlinkat(AT_PWD, temp);
        return;
    }

    // Recorded only once the link is in place: if the boot dies between the two, the
    // root has the right zone and merely stops following, rather than keeping UTC.
    char marker[512];
    // The same text the provision-ultimate-* scripts write.
    snprintf(marker, sizeof(marker),
             "# /etc/localtime names this zone because it is the device's. AOK-Workstation\n"
             "# moves it along with the device, at boot, for as long as it still names\n"
             "# this zone; choose any other and it is left alone from then on. Keep this\n"
             "# file: without it a UTC /etc/localtime looks like the distribution's own.\n"
             "%s\n", zone);
    WriteGuestFileReplacing(kGuestLocaltimeMarker, marker, 0644);

    if (generic_statat(AT_PWD, "/etc/timezone", &stat, AT_SYMLINK_NOFOLLOW_) >= 0 && S_ISREG(stat.mode)) {
        char line[160];
        snprintf(line, sizeof(line), "%s\n", zone);
        WriteGuestFileReplacing("/etc/timezone", line, stat.mode & 07777);
    }
}

// Provision the /etc files a distro image ships empty, before init starts, on EVERY
// boot path (real /sbin/init and the fake-init fallback) -- called from ensureBooted.
// Docker-exported distro images ship /etc/hostname and /etc/hosts empty and the guest's
// hostname.sh only *reads* /etc/hostname, so an empty file there leaves the system with
// an empty hostname.
void ProvisionGuestHostFiles(void) {
    EnsureDirectory("/etc", 0755);
    EnsureRegularFileNonEmpty("/etc/hostname", "localhost\n", 0644);
    EnsureRegularFileNonEmpty("/etc/hosts", "127.0.0.1\tlocalhost\n127.0.1.1\tlocalhost\n", 0644);

    // /etc/environment is the same shape of hole: a Devuan/Debian minirootfs ships it
    // zero-length and carries no /etc/default/locale either, so a fresh root boots in
    // the C/POSIX locale with no UTF-8 charmap. UTF-8-aware tools then either mangle
    // non-ASCII (less, python3, git, man-db) or refuse to start at all -- btop exits
    // with "ERROR: No UTF-8 locale detected!" before drawing a single frame. Naming
    // the locale is the whole fix: glibc has C.UTF-8 built in on these images and musl
    // needs no locale data at all, so nothing has to be generated.
    //
    // This is the file that reaches the default launch command, and that is the
    // reason to write this one rather than any other: the app launches
    // "/bin/login -f root", login builds the session environment through PAM, and
    // pam_env reads /etc/environment with no configuration at all (/etc/pam.d/login's
    // plain "session required pam_env.so readenv=1"). It does NOT reach an ssh
    // session -- stock sshd_config on these images leaves UsePAM at the upstream
    // default of "no", so sshd runs no PAM stack; the rootfs carries an
    // /etc/profile.d/00-aok-locale.sh for that, written by
    // tools/build-devuan-minirootfs.sh and provision-ultimate-devuan.sh. LANG only,
    // never LC_ALL, which would outrank -- and so block -- any per-category locale
    // the user sets later.
    //
    // Only ever written when the file is missing or empty, so a root that already
    // configures its locale (including one built from the fixed
    // tools/build-devuan-minirootfs.sh, or provisioned by provision-ultimate-*.sh)
    // keeps exactly what it has.
    EnsureRegularFileNonEmpty("/etc/environment", "LANG=C.UTF-8\n", 0644);

    // The same default for the logins PAM never touches, in every root rather
    // than only the Devuan images that ship it: ssh (sshd runs with UsePAM no),
    // Alpine's busybox login, and a launch command that is a bare shell. Only
    // fills a vacuum, so a locale the ssh client forwards or PAM set wins. zsh
    // reads none of /etc/profile.d, so its global zshenv gets the same line --
    // /etc/zshenv, the file native zsh falls back to, and only when the distro
    // has no /etc/zsh/zshenv of its own and nothing is there yet.
    static const char locale_sh[] =
        "# Written by AOK-Workstation: a UTF-8 locale when nothing else named one. Reaches\n"
        "# sessions PAM never touches (ssh, busybox login). Rewritten only when\n"
        "# missing or empty; to turn it off, replace this with a comment.\n"
        "[ -n \"${LANG:-}${LC_ALL:-}\" ] || export LANG=C.UTF-8\n";
    struct statbuf localeDir;
    if (generic_statat(AT_PWD, "/etc/profile.d", &localeDir, 0) >= 0 && S_ISDIR(localeDir.mode))
        EnsureRegularFileNonEmpty("/etc/profile.d/00-aok-locale.sh", locale_sh, 0644);
    struct statbuf distroZshenv;
    if (generic_statat(AT_PWD, "/etc/zsh/zshenv", &distroZshenv, 0) < 0)
        EnsureRegularFileNonEmpty("/etc/zshenv", locale_sh, 0644);

    // /AOK/persist/bin on a login shell's PATH. BootEnvironmentForCommand puts
    // it first, but that PATH never reaches the terminal: "/bin/login -f root"
    // builds a fresh environment and the login shell's /etc/profile then sets
    // PATH outright (Alpine and Devuan alike). So in the app's own terminals
    // `ws-wayland`, `ws-clock` and every program a user dropped into
    // /AOK/persist/bin answered "not found". Every distro's /etc/profile sources
    // /etc/profile.d/*.sh after setting PATH, which makes this the one place that
    // reaches app terminals, ssh logins and `su -` in every root. "10" sorts after
    // native-links.sh's 05 snippet, so the user's own programs stay first, as in
    // the app's PATH. Written only when missing or empty; a user who wants it gone
    // replaces the contents with a comment. Non-login contexts (cron, init
    // services, `ssh host cmd`) and zsh, which never reads /etc/profile.d, are
    // what /AOK/tools/persist-links.sh is for.
    struct statbuf profileDir;
    if (generic_statat(AT_PWD, "/etc/profile.d", &profileDir, 0) >= 0 && S_ISDIR(profileDir.mode)) {
        EnsureRegularFileNonEmpty("/etc/profile.d/10-aok-persist-bin.sh",
            "# Written by AOK-Workstation: puts /AOK/persist/bin (your own programs, and the\n"
            "# ws-* Workspace launchers) first on PATH in login shells. Rewritten only\n"
            "# when missing or empty; to turn it off, replace this with a comment.\n"
            "if [ -d /AOK/persist/bin ]; then\n"
            "    case \":$PATH:\" in\n"
            "        *:/AOK/persist/bin:*) ;;\n"
            "        *) PATH=\"/AOK/persist/bin:$PATH\"; export PATH ;;\n"
            "    esac\n"
            "fi\n",
            0644);
        // An Arch root, which cannot install a package until
        // /AOK/fixes/arch/fix-pacman.sh has been run (pacman's Landlock
        // sandbox, a dangling resolv.conf, an empty keyring: fs/aok.c has the
        // README). The script shipped in the very build a tester reported
        // "pacman fails, tried DisableSandbox, didn't help" from -- nothing
        // told them it was there. An interactive login says so, for as long
        // as any of the three is still true, and then never again.
        struct statbuf pacmanConf;
        if (generic_statat(AT_PWD, "/etc/pacman.conf", &pacmanConf, 0) >= 0) {
            EnsureRegularFileNonEmpty("/etc/profile.d/20-aok-arch-pacman.sh",
                "# Written by AOK-Workstation: tells an interactive login that pacman needs a\n"
                "# one-time setup in this root, until /AOK/fixes/arch/fix-pacman.sh has\n"
                "# done it. Rewritten only when missing or empty; to turn it off,\n"
                "# replace this with a comment.\n"
                "case $- in\n"
                "    *i*)\n"
                "        if [ -f /etc/pacman.conf ] && [ -r /AOK/fixes/arch/fix-pacman.sh ] && {\n"
                "                ! grep -q '^DisableSandbox' /etc/pacman.conf ||\n"
                "                [ ! -e /etc/resolv.conf ] ||\n"
                "                [ ! -s /etc/pacman.d/gnupg/trustdb.gpg ]; }; then\n"
                "            echo 'AOK-Workstation: pacman needs a one-time setup before it can install anything here.'\n"
                "            echo '         As root:  sh /AOK/fixes/arch/fix-pacman.sh'\n"
                "            echo '         Why:      /AOK/fixes/arch/README.txt'\n"
                "        fi ;;\n"
                "esac\n",
                0644);
        }
    }

    // The clock's zone, which a root ships as UTC or not at all.
    ProvisionGuestTimeZone();

    // Seed the kernel hostname from /etc/hostname right now instead of
    // waiting for the guest's own hostname.sh, which runs a minute or more
    // into an emulated boot. Anything started before that -- most visibly a
    // Wayland-applet foot shell, whose bash samples the hostname exactly
    // once at startup for PS1's \h -- otherwise bakes the host fallback
    // ("localhost") into its prompt for the life of the shell, while a
    // Workspace Terminal opened after boot shows the real name: two shells
    // on one rootfs apparently disagreeing about the hostname. The guest's
    // later sethostname simply re-sets the same value. The app-store
    // screenshot hostnameOverride (set before boot, in didFinishLaunching)
    // keeps precedence: only seed when nothing has set the override yet.
    extern bool uts_boot_hostname_is_set(void);
    extern void uts_set_boot_hostname(const char *hostname);
    if (!uts_boot_hostname_is_set()) {
        struct fd *fd = generic_open("/etc/hostname", O_RDONLY_, 0);
        if (!IS_ERR(fd)) {
            char buf[256];
            ssize_t n = generic_read(fd, buf, sizeof(buf) - 1);
            fd_close(fd);
            if (n > 0) {
                buf[n] = '\0';
                buf[strcspn(buf, "\r\n")] = '\0';
                if (buf[0] != '\0' && buf[0] != '#')
                    uts_set_boot_hostname(buf);
            }
        }
    }
}

int EnsureSymlink(const char *path, const char *target) {
    char existing[MAX_PATH];
    ssize_t len = generic_readlinkat(AT_PWD, path, existing, sizeof(existing) - 1);
    if (len == _ENOENT)
        return generic_symlinkat(target, AT_PWD, path);
    if (len >= 0) {
        existing[len] = '\0';
        if (strcmp(existing, target) == 0)
            return 0;
        struct statbuf stat;
        int err = generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_);
        if (err < 0)
            return err;
        err = EnsurePathRemoved(path, &stat);
        if (err < 0)
            return err;
        return generic_symlinkat(target, AT_PWD, path);
    }

    if (len == _EINVAL) {
        struct statbuf stat;
        int err = generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_);
        if (err < 0)
            return err;
        err = EnsurePathRemoved(path, &stat);
        if (err < 0)
            return err;
        return generic_symlinkat(target, AT_PWD, path);
    }
    return (int) len;
}
