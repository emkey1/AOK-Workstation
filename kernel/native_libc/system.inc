// Part of kernel/native_libc.c, which #includes it here: identity, scalar system calls, limits, timers, and the passwd, group and login databases.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ------------------------------------------------------------------ identity
//
// `whoami` answered "mobile" -- the iOS user account. Every one of these was
// reaching the host: getuid returned the app's uid, getpid the app's pid, and
// getpwuid read the DEVICE's passwd database rather than the guest's. Same
// class as uname and getmntinfo, and the guard's denylist had no idea it
// existed either.
//
// The task carries the guest's credentials (kernel/task.h), and the guest's
// /etc/passwd and /etc/group are ordinary files reachable through the VFS.

uid_t nlibc_getuid(void)  { return (uid_t) native_syscall(NATIVE_SYS_getuid); }
uid_t nlibc_geteuid(void) { return (uid_t) native_syscall(NATIVE_SYS_geteuid); }
gid_t nlibc_getgid(void)  { return (gid_t) native_syscall(NATIVE_SYS_getgid); }
gid_t nlibc_getegid(void) { return (gid_t) native_syscall(NATIVE_SYS_getegid); }
pid_t nlibc_getpid(void)  { return (pid_t) native_syscall(NATIVE_SYS_getpid); }
pid_t nlibc_getppid(void) { return (pid_t) native_syscall(NATIVE_SYS_getppid); }

int nlibc_getgroups(int size, gid_t list[]) {
    NATIVE_FRAME;
    if (size == 0)
        return (int) nlibc_ret(native_syscall(NATIVE_SYS_getgroups, 0, 0));
    if (size < 0 || list == NULL)
        return nlibc_fail(_EINVAL);
    // The guest's gid_t is 32 bits, as Darwin's is.
    size_t bytes = (size_t) size * sizeof(uint32_t);
    guest_addr_t guest_list = native_scratch_alloc(bytes);
    if (guest_list == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_getgroups, size, guest_list);
    if (res < 0)
        return nlibc_fail((int) res);
    if (res > 0 && native_scratch_get(list, guest_list, (size_t) res * sizeof(uint32_t)) < 0)
        return nlibc_fail(_EFAULT);
    return (int) res;
}

int nlibc_setuid(uid_t uid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setuid, uid));
}
int nlibc_setgid(gid_t gid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setgid, gid));
}

// The effective half of the same family, as setresuid/setresgid with -1 for the
// real and saved ids -- which is what glibc's seteuid and setegid are.
//
// setegid is the one that was actually live, and it is worth saying how it got
// missed, because the evidence points the wrong way. Both functions appear in
// uidswap.c, which is server-only and is NOT linked; that is a per-FILE reading
// and it is wrong for setegid, because openbsd-compat/bsd-setres_id.c ALSO
// calls it -- config.h defines BROKEN_SETREGID, so its setresgid() takes the
// `setegid(egid); setgid(rgid);` branch, and misc.c's subprocess() (the runner
// behind KnownHostsCommand, `Match exec` and ssh-keygen -Y) pulls that in.
// setgid was routed and setegid was not, so a pair that must move together was
// half on the guest and half on the host. Its twin seteuid really is dead --
// config.h's SETEUID_BREAKS_SETUID skips the matching branch in setresuid --
// and is routed anyway, since a family split is exactly how this happened.
//
// The consequence of leaving them is not a wrong answer but a wrong SUBJECT: a
// native "child" is a host thread of this app, so a host setegid that succeeded
// would move the credentials of every other guest task at once.
int nlibc_seteuid(uid_t uid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setresuid,
            (uid_t) -1, uid, (uid_t) -1));
}
int nlibc_setegid(gid_t gid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setresgid,
            (gid_t) -1, gid, (gid_t) -1));
}

int nlibc_setgroups(int size, const gid_t *list) {
    NATIVE_FRAME;
    if (size < 0)
        return nlibc_fail(_EINVAL);
    guest_addr_t guest_list = 0;
    if (size > 0) {
        if (list == NULL)
            return nlibc_fail(_EFAULT);
        // The guest's gid_t is 32 bits, as Darwin's is -- the same assumption
        // nlibc_getgroups makes going the other way.
        guest_list = native_scratch_put(list, (size_t) size * sizeof(uint32_t));
        if (guest_list == 0)
            return nlibc_fail(_ENOMEM);
    }
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setgroups, size, guest_list));
}

// The guest's /etc/group memberships of `user`, plus `group`, as the calling
// task's supplementary groups. This was a no-op returning success, so native
// sudo kept the INVOKER's groups: `sudo -u root id` run by uid 1500 printed
// groups=0(root),1500(tester), where real sudo leaves root's groups only.
int nlibc_initgroups(const char *user, gid_t group) {
    int room = 64;
    for (;;) {
        int *list = malloc((size_t) room * sizeof(int));
        if (list == NULL) {
            errno = ENOMEM;
            return -1;
        }
        int n = room;
        if (nlibc_getgrouplist(user, (int) group, list, &n) < 0 && n > room) {
            free(list);
            room = n;
            continue;
        }
        gid_t *gids = malloc((size_t) n * sizeof(gid_t));
        if (gids == NULL) {
            free(list);
            errno = ENOMEM;
            return -1;
        }
        for (int i = 0; i < n; i++)
            gids[i] = (gid_t) list[i];
        int r = nlibc_setgroups(n, gids);
        free(gids);
        free(list);
        return r;
    }
}

// /etc/passwd and /etc/group, read from the GUEST. One entry is cached at a
// time, which is what getpwuid's contract allows -- the returned pointer is
// only valid until the next call.
static __thread char nlibc_pw_line[512];
static __thread struct passwd nlibc_pw;
static __thread char nlibc_gr_line[512];
static __thread struct group nlibc_gr;
// Thread-local like the line it points into: the member pointers are cut out of
// nlibc_gr_line in place, so they live exactly as long as gr_name does. It was
// a single shared NULL, which is not a lifetime problem but an ANSWER problem
// -- see nlibc_gr_set_members.
#define NLIBC_GR_MAX_MEMBERS 64
static __thread char *nlibc_gr_members[NLIBC_GR_MAX_MEMBERS + 1];

// Fill gr_mem from /etc/group's fourth field, the comma-separated member list.
//
// This used to be hardcoded empty, and an empty member list is not a missing
// feature here, it is a WRONG ANSWER to a security question: anything asking
// "is this user in this group?" walks gr_mem, and every such question answered
// no. sudo's `%wheel ALL=(ALL:ALL) ALL` matched nobody, so a correctly
// configured sudoers refused a user who was plainly in wheel.
//
// Split in place, which is why the array is thread-local: the pointers are into
// nlibc_gr_line, so they share gr_name's lifetime exactly -- valid until the
// next lookup on this thread, which is what these interfaces promise.
static void nlibc_gr_set_members(char **f, size_t n) {
    size_t count = 0;
    if (n >= 4 && f[3] != NULL) {
        char *cursor = f[3];
        while (count < NLIBC_GR_MAX_MEMBERS && *cursor != '\0') {
            char *comma = strchr(cursor, ',');
            if (comma != NULL)
                *comma = '\0';
            if (*cursor != '\0')
                nlibc_gr_members[count++] = cursor;
            if (comma == NULL)
                break;
            cursor = comma + 1;
        }
    }
    nlibc_gr_members[count] = NULL;
    nlibc_gr.gr_mem = nlibc_gr_members;
}

static char *nlibc_next_field(char **cursor) {
    char *start = *cursor;
    if (start == NULL)
        return NULL;
    char *colon = strchr(start, ':');
    if (colon != NULL) {
        *colon = '\0';
        *cursor = colon + 1;
    } else {
        *cursor = NULL;
    }
    return start;
}

// Walks a colon-separated database, handing each line to `match`.
static bool nlibc_scan_db(const char *path, char *linebuf, size_t linelen,
        bool (*match)(char **fields, size_t n, const void *key), const void *key) {
    struct fd *fd = NULL;
    if (native_open(path, O_RDONLY_, &fd) < 0)
        return false;
    char buf[4096];
    size_t held = 0;
    bool found = false;
    for (;;) {
        ssize_t n = native_read(fd, buf + held, sizeof(buf) - held - 1);
        if (n < 0)
            break;
        size_t avail = held + (size_t) n;
        buf[avail] = '\0';
        char *line = buf, *nl;
        while ((nl = strchr(line, '\n')) != NULL) {
            *nl = '\0';
            if (line[0] != '\0' && line[0] != '#') {
                snprintf(linebuf, linelen, "%s", line);
                char *cursor = linebuf;
                char *fields[8] = {0};
                size_t nf = 0;
                while (nf < 8) {
                    char *f = nlibc_next_field(&cursor);
                    if (f == NULL) break;
                    fields[nf++] = f;
                }
                if (match(fields, nf, key)) {
                    found = true;
                    goto done;
                }
            }
            line = nl + 1;
        }
        if (n == 0)
            break;
        held = strlen(line);
        memmove(buf, line, held);
    }
done:
    native_close(fd);
    return found;
}

struct nlibc_pw_key { const char *name; uid_t uid; bool by_name; };

// nlibc_pw and its line buffer below are PER TASK. getpwuid's contract lets it
// return a pointer to storage the next call may reuse -- per THREAD, which is
// what callers assume. Shared across native programs it is worse than stale:
// two concurrent ssh runs crashed the whole app about 8 times in 20, strlen(0)
// inside pwcopy(), because one program's scan cleared the struct while the
// other was copying out of it. Native bash crashed the same way through
// get_current_user_info.

static bool nlibc_pw_match(char **f, size_t n, const void *keyv) {
    const struct nlibc_pw_key *key = keyv;
    if (n < 7)
        return false;
    if (key->by_name ? strcmp(f[0], key->name) != 0
                     : (uid_t) strtoul(f[2], NULL, 10) != key->uid)
        return false;
    nlibc_pw.pw_name = f[0];
    nlibc_pw.pw_passwd = f[1];
    nlibc_pw.pw_uid = (uid_t) strtoul(f[2], NULL, 10);
    nlibc_pw.pw_gid = (gid_t) strtoul(f[3], NULL, 10);
    nlibc_pw.pw_gecos = f[4];
    nlibc_pw.pw_dir = f[5];
    nlibc_pw.pw_shell = f[6];
    return true;
}

struct passwd *nlibc_getpwuid(uid_t uid) {
    struct nlibc_pw_key key = { NULL, uid, false };
    memset(&nlibc_pw, 0, sizeof(nlibc_pw));
    if (!nlibc_scan_db("/etc/passwd", nlibc_pw_line, sizeof(nlibc_pw_line),
                       nlibc_pw_match, &key))
        return NULL;
    return &nlibc_pw;
}

struct passwd *nlibc_getpwnam(const char *name) {
    if (name == NULL)
        return NULL;
    struct nlibc_pw_key key = { name, 0, true };
    memset(&nlibc_pw, 0, sizeof(nlibc_pw));
    if (!nlibc_scan_db("/etc/passwd", nlibc_pw_line, sizeof(nlibc_pw_line),
                       nlibc_pw_match, &key))
        return NULL;
    return &nlibc_pw;
}

// /etc/shadow, on the same terms as /etc/passwd above: read from the GUEST,
// one entry cached at a time, valid until the next call.
//
// Darwin has no shadow file and no getspnam, which is why SmallCLUE's su,
// sudo and passwd were compiled only under __linux__ -- the dependency was
// never really the OS, it was this lookup and a crypt(3) that speaks $6$
// (kernel/sha_crypt.c, now). deps/smallclue-shim/shadow.h declares the struct
// so those callers compile; this is what they end up calling.
//
// A locked account's field is "*" or "!..." -- not a hash, and no password can
// produce it, which is exactly the property an authentication check relies on.
// Nothing here special-cases that: the caller compares crypt() output against
// the stored field and a locked field simply never matches.
static __thread char nlibc_sp_line[512];
static __thread struct spwd nlibc_sp;

static bool nlibc_sp_match(char **f, size_t n, const void *keyv) {
    const char *name = keyv;
    if (n < 2 || strcmp(f[0], name) != 0)
        return false;
    memset(&nlibc_sp, 0, sizeof(nlibc_sp));
    nlibc_sp.sp_namp = f[0];
    nlibc_sp.sp_pwdp = f[1];
    // The ageing fields are -1 ("unset"), which is what a shadow line with
    // empty fields means and what every caller here treats as "no policy".
    nlibc_sp.sp_lstchg = nlibc_sp.sp_min = nlibc_sp.sp_max = -1;
    nlibc_sp.sp_warn = nlibc_sp.sp_inact = nlibc_sp.sp_expire = -1;
    return true;
}

struct spwd *nlibc_getspnam(const char *name) {
    if (name == NULL)
        return NULL;
    memset(&nlibc_sp, 0, sizeof(nlibc_sp));
    if (!nlibc_scan_db("/etc/shadow", nlibc_sp_line, sizeof(nlibc_sp_line),
                       nlibc_sp_match, name))
        return NULL;
    return &nlibc_sp;
}

// /etc/.pwd.lock, the advisory lock passwd takes before rewriting the shadow
// file. A real lckpwdf holds a write lock on that file for at most 15 seconds;
// this holds the descriptor for the life of the process, which is the same
// guarantee for a program that locks, rewrites and exits.
static __thread int nlibc_pwd_lock_fd = -1;

int nlibc_lckpwdf(void) {
    if (nlibc_pwd_lock_fd >= 0)
        return -1;                 // already held: a real one returns -1 too
    int fd = nlibc_open("/etc/.pwd.lock", O_WRONLY | O_CREAT, 0600);
    if (fd < 0)
        return -1;
    nlibc_pwd_lock_fd = fd;
    return 0;
}

int nlibc_ulckpwdf(void) {
    if (nlibc_pwd_lock_fd < 0)
        return -1;
    nlibc_close(nlibc_pwd_lock_fd);
    nlibc_pwd_lock_fd = -1;
    return 0;
}

// The _r forms, which is what a thread-aware runtime calls -- Rust's std uses
// getpwuid_r for home_dir(), and unrouted it read the Mac's /etc/passwd and
// handed a native program the developer's home directory.
//
// Built on the same per-task scan rather than a second parser: the copy out to
// the caller's buffer is the only part that differs, and duplicating the
// /etc/passwd parsing is how the two would come to disagree.
static int nlibc_pw_copy_out(struct passwd *src, struct passwd *out, char *buf,
                             size_t buflen, struct passwd **result) {
    *result = NULL;
    if (src == NULL)
        return 0;               // not found is success with a NULL result
    // Zeroed rather than filled field by field, because Darwin's struct passwd
    // carries pw_change, pw_class and pw_expire that Linux's does not and that
    // /etc/passwd has no column for. Leaving them as the caller's stack is how
    // a BSD-shaped consumer ends up reading a garbage pointer.
    memset(out, 0, sizeof(*out));
    const char *fields[] = { src->pw_name, src->pw_passwd, src->pw_gecos,
                             src->pw_dir, src->pw_shell,
#ifdef __APPLE__
                             src->pw_class,
#endif
    };
    char **slots[] = { &out->pw_name, &out->pw_passwd, &out->pw_gecos,
                       &out->pw_dir, &out->pw_shell,
#ifdef __APPLE__
                       // Empty rather than NULL: BSD callers pass it to
                       // strlen without checking.
                       &out->pw_class,
#endif
    };
    size_t used = 0;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        const char *f = fields[i] != NULL ? fields[i] : "";
        size_t n = strlen(f) + 1;
        if (used + n > buflen)
            return ERANGE;      // the caller's cue to retry with more room
        memcpy(buf + used, f, n);
        *slots[i] = buf + used;
        used += n;
    }
    out->pw_uid = src->pw_uid;
    out->pw_gid = src->pw_gid;
    *result = out;
    return 0;
}

int nlibc_getpwuid_r(uid_t uid, struct passwd *out, char *buf, size_t buflen,
                     struct passwd **result) {
    if (out == NULL || buf == NULL || result == NULL)
        return EINVAL;
    return nlibc_pw_copy_out(nlibc_getpwuid(uid), out, buf, buflen, result);
}

int nlibc_getpwnam_r(const char *name, struct passwd *out, char *buf,
                     size_t buflen, struct passwd **result) {
    if (out == NULL || buf == NULL || result == NULL)
        return EINVAL;
    return nlibc_pw_copy_out(nlibc_getpwnam(name), out, buf, buflen, result);
}

struct nlibc_gr_key { const char *name; gid_t gid; bool by_name; };

static bool nlibc_gr_match(char **f, size_t n, const void *keyv) {
    const struct nlibc_gr_key *key = keyv;
    if (n < 3)
        return false;
    if (key->by_name ? strcmp(f[0], key->name) != 0
                     : (gid_t) strtoul(f[2], NULL, 10) != key->gid)
        return false;
    nlibc_gr.gr_name = f[0];
    nlibc_gr.gr_passwd = f[1];
    nlibc_gr.gr_gid = (gid_t) strtoul(f[2], NULL, 10);
    nlibc_gr_set_members(f, n);
    return true;
}

struct group *nlibc_getgrgid(gid_t gid) {
    struct nlibc_gr_key key = { NULL, gid, false };
    memset(&nlibc_gr, 0, sizeof(nlibc_gr));
    if (!nlibc_scan_db("/etc/group", nlibc_gr_line, sizeof(nlibc_gr_line),
                       nlibc_gr_match, &key))
        return NULL;
    return &nlibc_gr;
}

struct group *nlibc_getgrnam(const char *name) {
    if (name == NULL)
        return NULL;
    struct nlibc_gr_key key = { name, 0, true };
    memset(&nlibc_gr, 0, sizeof(nlibc_gr));
    if (!nlibc_scan_db("/etc/group", nlibc_gr_line, sizeof(nlibc_gr_line),
                       nlibc_gr_match, &key))
        return NULL;
    return &nlibc_gr;
}

// uid/gid -> NAME, for anything that renders an owner rather than checking one.
//
// getpwuid and getgrgid were routed and these two were not, which is the same
// whole-family miss as execlp and setegid. What it would have cost is the
// `whoami` bug in a different costume: sftp-common.c's ls_file() renders a
// remote listing, so the SERVER's uid 501 would have been resolved against the
// MAC's account database and printed as the Mac user's name, with root matching
// only by coincidence.
//
// That branch is not reached in this build -- every ls_file() caller compiled
// in passes remote = 1, and the only remote = 0 caller is sftp-server.c, which
// meson excludes. Not reached is not the same as not wrong, and a native sshd
// brings sftp-server.c with it.
static __thread char nlibc_uid_name[64];
static __thread char nlibc_gid_name[64];

const char *nlibc_user_from_uid(uid_t uid, int nouser) {
    struct passwd *pw = nlibc_getpwuid(uid);
    if (pw != NULL && pw->pw_name != NULL) {
        snprintf(nlibc_uid_name, sizeof(nlibc_uid_name), "%s", pw->pw_name);
        return nlibc_uid_name;
    }
    if (nouser)
        return NULL;   // the contract: NULL rather than a number, if asked
    snprintf(nlibc_uid_name, sizeof(nlibc_uid_name), "%u", (unsigned) uid);
    return nlibc_uid_name;
}

const char *nlibc_group_from_gid(gid_t gid, int nogroup) {
    struct group *gr = nlibc_getgrgid(gid);
    if (gr != NULL && gr->gr_name != NULL) {
        snprintf(nlibc_gid_name, sizeof(nlibc_gid_name), "%s", gr->gr_name);
        return nlibc_gid_name;
    }
    if (nogroup)
        return NULL;
    snprintf(nlibc_gid_name, sizeof(nlibc_gid_name), "%u", (unsigned) gid);
    return nlibc_gid_name;
}

// Which groups a user belongs to, from the GUEST's /etc/group.
//
// Written when nlibc_getgrent's parser filled gr_mem with an empty list, so a
// walk over it would have reported the base gid and nothing else. That is fixed
// now (nlibc_gr_set_members), but this stays: it reads the fourth field through
// the same index-keyed scan the getgrent walker uses, which re-reads the file
// once per group. That is O(n^2) over /etc/group and entirely fine at its size;
// it is also what makes the answer reflect the file as it is now.
//
// Only groupaccess.c calls this, and groupaccess.c is sshd's AllowGroups
// matching, so nothing in the current link reaches it. Written anyway for the
// same reason as openpty: the day sshd is compiled in, the host's answer would
// be the iOS account's group membership, and the failure would be silent and
// security-bearing.
struct nlibc_grouplist_key {
    size_t want, seen;
    gid_t gid;
    char members[512];
};

static bool nlibc_gr_list_match(char **f, size_t n, const void *keyv) {
    struct nlibc_grouplist_key *key = (struct nlibc_grouplist_key *) keyv;
    if (n < 3)
        return false;
    if (key->seen++ != key->want)
        return false;
    key->gid = (gid_t) strtoul(f[2], NULL, 10);
    snprintf(key->members, sizeof(key->members), "%s", n > 3 && f[3] ? f[3] : "");
    return true;
}

int nlibc_getgrouplist(const char *name, int basegid, int *groups, int *ngroups) {
    if (name == NULL || ngroups == NULL) {
        errno = EFAULT;
        return -1;
    }
    int room = *ngroups, found = 0;
    // The primary group is always first, whether or not /etc/group lists it.
    if (groups != NULL && found < room)
        groups[found] = basegid;
    found++;

    char line[512];
    for (size_t index = 0; ; index++) {
        struct nlibc_grouplist_key key = { index, 0, 0, { 0 } };
        if (!nlibc_scan_db("/etc/group", line, sizeof(line),
                           nlibc_gr_list_match, &key))
            break;              // walked off the end of the file
        if ((int) key.gid == basegid)
            continue;           // already reported
        bool member = false;
        for (char *cursor = key.members; cursor != NULL && *cursor != '\0'; ) {
            char *comma = strchr(cursor, ',');
            if (comma != NULL)
                *comma = '\0';
            if (strcmp(cursor, name) == 0) {
                member = true;
                break;
            }
            cursor = comma != NULL ? comma + 1 : NULL;
        }
        if (!member)
            continue;
        bool already = false;   // a gid listed twice is one membership
        for (int i = 0; groups != NULL && i < found && i < room; i++)
            if (groups[i] == (int) key.gid)
                already = true;
        if (already)
            continue;
        if (groups != NULL && found < room)
            groups[found] = (int) key.gid;
        found++;
    }

    // getgrouplist's contract: *ngroups is always the number needed, and the
    // return is -1 when that exceeds the room offered.
    bool overflow = found > room;
    *ngroups = found;
    return overflow ? -1 : found;
}

// Password hashing, and the one entry here that is a REFUSAL rather than an
// implementation.
//
// Darwin's crypt() is DES-only: it cannot produce the $6$ SHA-512, $5$, $1$ or
// $2b$ hashes a Linux /etc/shadow holds, so its answer could never match the
// guest's stored one. That is not a case of the host reading the wrong file --
// it is the host computing a different function.
//
// The only caller in the tree is openbsd-compat/xcrypt.c, reached from
// auth-passwd.c, which is sshd's password check and is not compiled in. So
// nothing calls this today; it is here because the gate reads the archive, and
// because a native sshd is planned. Failing closed is the only safe answer for
// an authentication primitive: a plausible-looking wrong hash that HAPPENED to
// match a locked account's "*" or "!" field would be an authentication bypass,
// so NULL it is -- what glibc returns for an unsupported salt, and what
// xcrypt's callers must already tolerate.
//
// Implemented for $5$ and $6$ since, over CommonCrypto's SHA-2
// (kernel/sha_crypt.c), because a native sudo and passwd cannot authenticate
// without it. Everything else -- $1$, $2b$, and the $y$ yescrypt that Debian
// 12 now defaults to -- is still the refusal described above, for the reason
// described above: a confident wrong answer here is an authentication bypass.
//
// The buffer is thread-local rather than static. crypt(3)'s interface hands
// back storage the caller does not own, and a native program is a function
// call on a guest task's own thread -- one shared buffer would let two tasks
// authenticating at once read each other's result.
char *nlibc_crypt(const char *key, const char *salt) {
    static _Thread_local char buf[256];
    char *out = aok_sha_crypt(key, salt, buf, sizeof(buf));
    if (out == NULL)
        errno = EINVAL;
    return out;
}

// =========================================================== the rest of it
//
// Everything below exists because "route what the current program happens to
// call" is how the shim got a 77-entry syscall list against a 217-syscall
// kernel (see tools/gen-native-syscalls.py). The numbers are all reachable
// now; these are the libc entry points on top of them, added by walking the
// syscall table rather than by waiting for a program to miss one.
//
// Shapes, in rough order of how much care each needs:
//   - a syscall with scalar arguments, which is a one-liner;
//   - a syscall with a struct, which needs the guest's layout written out;
//   - a constant AOK's kernel has no syscall for, answered here;
//   - a refusal, where the honest answer is that it cannot work in-process.

// ------------------------------------------------------------ scalar syscalls

int nlibc_fchmod(int fd_no, mode_t mode) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchmod, fd_no, mode));
}
int nlibc_fchown(int fd_no, uid_t uid, gid_t gid) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchown, fd_no, uid, gid));
}
int nlibc_fchdir(int fd_no) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchdir, fd_no));
}
int nlibc_fsync(int fd_no) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fsync, fd_no));
}
int nlibc_fdatasync(int fd_no) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fdatasync, fd_no));
}
int nlibc_ftruncate(int fd_no, off_t len) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_ftruncate, fd_no, len));
}
int nlibc_syncfs(int fd_no) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_syncfs, fd_no));
}

// sync(2). The guest's answer is a known constant rather than a call: AOK's
// arm64 table has `[81] = syscall_success_stub, // sync` (kernel/calls.c, and
// the same at 36 on i386 and 162 on amd64), because a fakefs has no device
// buffers of its own to flush. So this returns having done nothing, which is
// precisely what the guest's own sync(2) does.
//
// It is written here rather than dispatched because the number is not in the
// generated header: tools/gen-native-syscalls.py excludes the stub handlers on
// purpose, and success_stub is one of them. That exclusion is right for
// "unimplemented" and merely inconvenient for "deliberately a no-op", which is
// what this comment exists to record -- the value below is not a guess about
// the guest, it is the guest's table read out.
//
// Unrouted this was the HOST's sync(2), which flushes the DEVICE's buffers:
// `zmodload zsh/files; sync` in a guest shell made the Mac write out its
// filesystems.
void nlibc_sync(void) {
}

// The extended-attribute family. These reach the guest's calls (kernel/xattr.c)
// like every other path call here, through native_syscall with the strings and
// buffers marshalled into guest memory -- so zsh's zsh/attr module and any
// native tool see exactly what a guest program sees, on the guest's files.
//
// Before AOK had extended attributes they answered ENOTSUP outright, and before
// THAT they were unrouted: `zmodload zsh/attr; zlistattr /Users` reached the
// Mac's own filesystem from a guest prompt. The routing is the point; the
// answers are whatever the kernel's are.
//
// Darwin's calls take a position (resource forks only; anything else must pass
// 0) and an options word where Linux has separate l-forms and different flag
// values, and report "no such attribute" as ENOATTR rather than ENODATA.

#if !defined(__linux__)
#ifndef XATTR_NOFOLLOW
#define XATTR_NOFOLLOW 0x0001
#define XATTR_CREATE 0x0002
#define XATTR_REPLACE 0x0004
#endif
#ifndef ENOATTR
#define ENOATTR 93
#endif
#endif

static long nlibc_xattr_ret(sqword_t res) {
#if !defined(__linux__)
    if (res == _ENODATA) {
        errno = ENOATTR;
        return -1;
    }
#endif
    return nlibc_ret(res);
}

static ssize_t nlibc_xattr_get(int nr, sqword_t target, const char *name, void *value, size_t size) {
    NLIBC_PATH(guest_name, name);
    guest_addr_t guest_value = 0;
    if (size != 0) {
        if (size > 65536)
            size = 65536;
        guest_value = native_scratch_alloc(size);
        if (guest_value == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(nr, target, guest_name, guest_value, size);
    if (res > 0 && size != 0 && native_scratch_get(value, guest_value, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return nlibc_xattr_ret(res);
}

static int nlibc_xattr_set(int nr, sqword_t target, const char *name, const void *value,
        size_t size, int guest_flags) {
    NLIBC_PATH(guest_name, name);
    guest_addr_t guest_value = 0;
    if (size != 0 && size <= 65536) {
        if (value == NULL)
            return nlibc_fail(_EFAULT);
        guest_value = native_scratch_put(value, size);
        if (guest_value == 0)
            return nlibc_fail(_ENOMEM);
    }
    return (int) nlibc_xattr_ret(native_syscall(nr, target, guest_name, guest_value, size,
            guest_flags));
}

static ssize_t nlibc_xattr_list(int nr, sqword_t target, char *names, size_t size) {
    guest_addr_t guest_list = 0;
    if (size != 0) {
        if (size > 65536)
            size = 65536;
        guest_list = native_scratch_alloc(size);
        if (guest_list == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(nr, target, guest_list, size);
    if (res > 0 && size != 0 && native_scratch_get(names, guest_list, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return nlibc_xattr_ret(res);
}

static int nlibc_xattr_remove(int nr, sqword_t target, const char *name) {
    NLIBC_PATH(guest_name, name);
    return (int) nlibc_xattr_ret(native_syscall(nr, target, guest_name));
}

#if defined(__linux__)
ssize_t nlibc_getxattr(const char *path, const char *name, void *value, size_t size) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_get(NATIVE_SYS_getxattr, guest_path, name, value, size);
}
ssize_t nlibc_fgetxattr(int fd_no, const char *name, void *value, size_t size) {
    NATIVE_FRAME;
    return nlibc_xattr_get(NATIVE_SYS_fgetxattr, fd_no, name, value, size);
}
int nlibc_setxattr(const char *path, const char *name, const void *value,
        size_t size, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_set(NATIVE_SYS_setxattr, guest_path, name, value, size, flags);
}
int nlibc_fsetxattr(int fd_no, const char *name, const void *value,
        size_t size, int flags) {
    NATIVE_FRAME;
    return nlibc_xattr_set(NATIVE_SYS_fsetxattr, fd_no, name, value, size, flags);
}
ssize_t nlibc_listxattr(const char *path, char *names, size_t size) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_list(NATIVE_SYS_listxattr, guest_path, names, size);
}
ssize_t nlibc_flistxattr(int fd_no, char *names, size_t size) {
    NATIVE_FRAME;
    return nlibc_xattr_list(NATIVE_SYS_flistxattr, fd_no, names, size);
}
int nlibc_removexattr(const char *path, const char *name) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_remove(NATIVE_SYS_removexattr, guest_path, name);
}
int nlibc_fremovexattr(int fd_no, const char *name) {
    NATIVE_FRAME;
    return nlibc_xattr_remove(NATIVE_SYS_fremovexattr, fd_no, name);
}
#else
// Darwin's options: XATTR_NOFOLLOW 1, XATTR_CREATE 2, XATTR_REPLACE 4. The
// others (NOSECURITY, NODEFAULT, SHOWCOMPRESSION) ask about things a Linux
// filesystem does not have, and are ignored.
static int nlibc_xattr_flags(int options) {
    return ((options & XATTR_CREATE) ? 1 : 0) | ((options & XATTR_REPLACE) ? 2 : 0);
}
ssize_t nlibc_getxattr(const char *path, const char *name, void *value,
        size_t size, uint32_t position, int options) {
    NATIVE_FRAME;
    if (position != 0)
        return nlibc_fail(_EINVAL);
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_get((options & XATTR_NOFOLLOW) ? NATIVE_SYS_lgetxattr : NATIVE_SYS_getxattr,
            guest_path, name, value, size);
}
ssize_t nlibc_fgetxattr(int fd_no, const char *name, void *value,
        size_t size, uint32_t position, int options) {
    NATIVE_FRAME;
    (void) options;
    if (position != 0)
        return nlibc_fail(_EINVAL);
    return nlibc_xattr_get(NATIVE_SYS_fgetxattr, fd_no, name, value, size);
}
int nlibc_setxattr(const char *path, const char *name, const void *value,
        size_t size, uint32_t position, int options) {
    NATIVE_FRAME;
    if (position != 0)
        return nlibc_fail(_EINVAL);
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_set((options & XATTR_NOFOLLOW) ? NATIVE_SYS_lsetxattr : NATIVE_SYS_setxattr,
            guest_path, name, value, size, nlibc_xattr_flags(options));
}
int nlibc_fsetxattr(int fd_no, const char *name, const void *value,
        size_t size, uint32_t position, int options) {
    NATIVE_FRAME;
    if (position != 0)
        return nlibc_fail(_EINVAL);
    return nlibc_xattr_set(NATIVE_SYS_fsetxattr, fd_no, name, value, size,
            nlibc_xattr_flags(options));
}
ssize_t nlibc_listxattr(const char *path, char *names, size_t size, int options) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_list((options & XATTR_NOFOLLOW) ? NATIVE_SYS_llistxattr : NATIVE_SYS_listxattr,
            guest_path, names, size);
}
ssize_t nlibc_flistxattr(int fd_no, char *names, size_t size, int options) {
    NATIVE_FRAME;
    (void) options;
    return nlibc_xattr_list(NATIVE_SYS_flistxattr, fd_no, names, size);
}
int nlibc_removexattr(const char *path, const char *name, int options) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return nlibc_xattr_remove((options & XATTR_NOFOLLOW) ? NATIVE_SYS_lremovexattr : NATIVE_SYS_removexattr,
            guest_path, name);
}
int nlibc_fremovexattr(int fd_no, const char *name, int options) {
    NATIVE_FRAME;
    (void) options;
    return nlibc_xattr_remove(NATIVE_SYS_fremovexattr, fd_no, name);
}
#endif

// nice(3). The host's renices the THREAD this emulator is running on -- so a
// guest background job would deprioritise the whole of AOK-Workstation, while the
// guest's own view of its nice level (what guest `ps` and `nice` report) never
// moved. Wrong subject, in the same shape as the setegid entry further up.
//
// So these go to AOK's kernel, which keeps a nice value for each task and shows
// it. iOS decides which thread runs, so it has no other effect. `nice` and
// `renice` call the two below, whose host versions change the app as a whole,
// and iOS does not let an app raise its priority again.
//
// PRIO_PROCESS, PRIO_PGRP and PRIO_USER are 0, 1 and 2 on both, and `who` 0
// means "me". The call answers 20 minus the value, so that no answer is negative.
int nlibc_getpriority(int which, id_t who) {
    sqword_t res = native_syscall(NATIVE_SYS_getpriority, (dword_t) which, who);
    if (res < 0)
        return nlibc_fail((int) res);
    return 20 - (int) res;
}
int nlibc_setpriority(int which, id_t who, int priority) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setpriority, (dword_t) which, who, (dword_t) priority));
}
// nice() adds, and answers with the new value.
int nlibc_nice(int incr) {
    if (incr > 40)
        incr = 40;
    if (incr < -40)
        incr = -40;
    int now = 20 - (int) native_syscall(NATIVE_SYS_getpriority, 0, 0);
    sqword_t res = native_syscall(NATIVE_SYS_setpriority, 0, 0, (dword_t) (now + incr));
    if (res < 0)
        return nlibc_fail(res == _EACCES ? _EPERM : (int) res);
    return 20 - (int) native_syscall(NATIVE_SYS_getpriority, 0, 0);
}
pid_t nlibc_gettid(void) {
    return (pid_t) nlibc_ret(native_syscall(NATIVE_SYS_gettid));
}
int nlibc_sched_yield(void) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_sched_yield));
}
mode_t nlibc_umask(mode_t mask) {
    // umask cannot fail and returns the PREVIOUS mask, so there is no error to
    // translate -- and translating one would turn a legitimate mask into -1.
    return (mode_t) native_syscall(NATIVE_SYS_umask, mask);
}
int nlibc_setreuid(uid_t r, uid_t e) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setreuid, r, e));
}
int nlibc_setregid(gid_t r, gid_t e) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_setregid, r, e));
}

// Darwin's flock operation numbers are 1/2/4/8 and the guest's are 1/2/4/8 as
// well -- LOCK_SH/EX/NB/UN agree -- so this is one of the few where passing the
// value through is correct rather than lazy.
int nlibc_flock(int fd_no, int operation) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_flock, fd_no, operation));
}

// kill(-pgrp), which is what killpg IS on Linux; there is no syscall of its own.
int nlibc_killpg(pid_t pgrp, int sig) {
    if (pgrp < 0)
        return nlibc_fail(_EINVAL);
    return nlibc_kill(-pgrp, sig);
}

int nlibc_faccessat(int dirfd, const char *path, int mode, int flags) {
    NATIVE_FRAME;
    if (path == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_path = native_scratch_str(path);
    if (guest_path == 0)
        return nlibc_fail(_ENOMEM);
    // AT_EACCESS is 0x10 on Darwin and 0x200 on the guest; the rest of the mode
    // bits (R_OK/W_OK/X_OK/F_OK) agree.
    dword_t guest_flags = (flags & AT_EACCESS) ? 0x200 : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_faccessat2,
            nlibc_at_fd(dirfd), guest_path, mode, guest_flags));
}

// --------------------------------------------------------- resource limits
//
// The RESOURCE numbers disagree, and only from 5 upward, which is the sort of
// difference that looks like it works: RLIMIT_CPU through RLIMIT_CORE are 0-4
// on both, so anything testing those alone would pass while NOFILE silently
// asked about something else. Darwin's RLIMIT_AS is 5 where the guest's is 9,
// and Darwin's NOFILE is 8 where the guest's is 7.
static int nlibc_rlimit_to_guest(int resource) {
    switch (resource) {
        case RLIMIT_CPU:     return 0;
        case RLIMIT_FSIZE:   return 1;
        case RLIMIT_DATA:    return 2;
        case RLIMIT_STACK:   return 3;
        case RLIMIT_CORE:    return 4;
        case RLIMIT_NPROC:   return 6;
        case RLIMIT_NOFILE:  return 7;
        case RLIMIT_MEMLOCK: return 8;
        case RLIMIT_AS:      return 9;
        default:             return -1;
    }
}

// The guest's rlim_t is 64-bit and its RLIM_INFINITY is ~0ULL; Darwin's is
// RLIM_INFINITY too but spelled differently, so the sentinel is translated
// rather than copied.
struct nlibc_guest_rlimit { uint64_t cur, max; };
#define NLIBC_GUEST_RLIM_INFINITY (~(uint64_t) 0)

static rlim_t nlibc_rlim_to_host(uint64_t v) {
    return v == NLIBC_GUEST_RLIM_INFINITY ? RLIM_INFINITY : (rlim_t) v;
}
static uint64_t nlibc_rlim_to_guest(rlim_t v) {
    return v == RLIM_INFINITY ? NLIBC_GUEST_RLIM_INFINITY : (uint64_t) v;
}

int nlibc_getrlimit_guest(int guest_res, struct rlimit *out) {
    NATIVE_FRAME;
    if (out == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_rl = native_scratch_alloc(sizeof(struct nlibc_guest_rlimit));
    if (guest_rl == 0)
        return nlibc_fail(_ENOMEM);
    // prlimit64 with pid 0 and a NULL "new" is the modern getrlimit, and it is
    // the one whose struct is unambiguously 64-bit on every guest ABI.
    sqword_t res = native_syscall(NATIVE_SYS_prlimit64, 0, guest_res, 0, guest_rl);
    if (res < 0)
        return nlibc_fail((int) res);
    struct nlibc_guest_rlimit rl = {};
    if (native_scratch_get(&rl, guest_rl, sizeof(rl)) < 0)
        return nlibc_fail(_EFAULT);
    out->rlim_cur = nlibc_rlim_to_host(rl.cur);
    out->rlim_max = nlibc_rlim_to_host(rl.max);
    return 0;
}

int nlibc_getrlimit(int resource, struct rlimit *out) {
    int guest_res = nlibc_rlimit_to_guest(resource);
    return guest_res < 0 ? nlibc_fail(_EINVAL) : nlibc_getrlimit_guest(guest_res, out);
}

int nlibc_setrlimit_guest(int guest_res, const struct rlimit *in) {
    NATIVE_FRAME;
    if (in == NULL)
        return nlibc_fail(_EFAULT);
    struct nlibc_guest_rlimit rl = {
        .cur = nlibc_rlim_to_guest(in->rlim_cur),
        .max = nlibc_rlim_to_guest(in->rlim_max),
    };
    guest_addr_t guest_rl = native_scratch_put(&rl, sizeof(rl));
    if (guest_rl == 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_prlimit64, 0, guest_res,
            guest_rl, 0));
}

int nlibc_setrlimit(int resource, const struct rlimit *in) {
    int guest_res = nlibc_rlimit_to_guest(resource);
    return guest_res < 0 ? nlibc_fail(_EINVAL) : nlibc_setrlimit_guest(guest_res, in);
}

// The descriptor ceiling, which on Darwin is its own call and on Linux is just
// RLIMIT_NOFILE. bash asks for it when it builds its fd bitmap.
int nlibc_getdtablesize(void) {
    struct rlimit rl;
    if (nlibc_getrlimit(RLIMIT_NOFILE, &rl) < 0)
        return 256;   // a plausible floor rather than an error; the caller sizes
                      // a table with it and cannot do anything useful with -1
    if (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > INT_MAX)
        return INT_MAX;
    return (int) rl.rlim_cur;
}

// ------------------------------------------------------------------- timers
//
// struct itimerval is two timevals, and a timeval is two 64-bit words on both
// sides for a 64-bit guest -- but the guest's is written out here rather than
// assumed, because that stops being true the moment a 32-bit guest task calls.
struct nlibc_guest_timeval { sqword_t sec, usec; };
struct nlibc_guest_itimerval { struct nlibc_guest_timeval interval, value; };

static void nlibc_itimer_to_guest(const struct itimerval *in,
        struct nlibc_guest_itimerval *out) {
    out->interval.sec = in->it_interval.tv_sec;
    out->interval.usec = in->it_interval.tv_usec;
    out->value.sec = in->it_value.tv_sec;
    out->value.usec = in->it_value.tv_usec;
}
static void nlibc_itimer_to_host(const struct nlibc_guest_itimerval *in,
        struct itimerval *out) {
    out->it_interval.tv_sec = in->interval.sec;
    out->it_interval.tv_usec = in->interval.usec;
    out->it_value.tv_sec = in->value.sec;
    out->it_value.tv_usec = in->value.usec;
}

// ITIMER_REAL/VIRTUAL/PROF are 0/1/2 on both sides.
int nlibc_setitimer(int which, const struct itimerval *in, struct itimerval *out) {
    NATIVE_FRAME;
    guest_addr_t guest_new = 0, guest_old = 0;
    if (in != NULL) {
        struct nlibc_guest_itimerval it = {};
        nlibc_itimer_to_guest(in, &it);
        guest_new = native_scratch_put(&it, sizeof(it));
        if (guest_new == 0)
            return nlibc_fail(_ENOMEM);
    }
    if (out != NULL) {
        guest_old = native_scratch_alloc(sizeof(struct nlibc_guest_itimerval));
        if (guest_old == 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_setitimer, which, guest_new, guest_old);
    if (res < 0)
        return nlibc_fail((int) res);
    if (out != NULL) {
        struct nlibc_guest_itimerval it = {};
        if (native_scratch_get(&it, guest_old, sizeof(it)) < 0)
            return nlibc_fail(_EFAULT);
        nlibc_itimer_to_host(&it, out);
    }
    return 0;
}

int nlibc_getitimer(int which, struct itimerval *out) {
    NATIVE_FRAME;
    if (out == NULL)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_it = native_scratch_alloc(sizeof(struct nlibc_guest_itimerval));
    if (guest_it == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_getitimer, which, guest_it);
    if (res < 0)
        return nlibc_fail((int) res);
    struct nlibc_guest_itimerval it = {};
    if (native_scratch_get(&it, guest_it, sizeof(it)) < 0)
        return nlibc_fail(_EFAULT);
    nlibc_itimer_to_host(&it, out);
    return 0;
}

// Linux has no alarm syscall on asm-generic; alarm IS setitimer(ITIMER_REAL),
// which is how glibc and musl implement it too. The return value is the number
// of seconds left on the previous timer, rounded UP -- a timer with 1ns to run
// must not report 0, which would mean "no alarm was set".
unsigned int nlibc_alarm(unsigned int seconds) {
    struct itimerval new_it = {}, old_it = {};
    new_it.it_value.tv_sec = seconds;
    if (nlibc_setitimer(ITIMER_REAL, &new_it, &old_it) < 0)
        return 0;
    unsigned int left = (unsigned int) old_it.it_value.tv_sec;
    if (old_it.it_value.tv_usec != 0)
        left++;
    return left;
}

// struct tms is four clock_t. The guest's are 64-bit words on a 64-bit ABI.
struct nlibc_guest_tms { sqword_t utime, stime, cutime, cstime; };

clock_t nlibc_times(struct tms *out) {
    NATIVE_FRAME;
    guest_addr_t guest_tms = 0;
    if (out != NULL) {
        guest_tms = native_scratch_alloc(sizeof(struct nlibc_guest_tms));
        if (guest_tms == 0)
            return (clock_t) nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_times, guest_tms);
    if (res < 0)
        return (clock_t) nlibc_fail((int) res);
    if (out != NULL) {
        struct nlibc_guest_tms t = {};
        if (native_scratch_get(&t, guest_tms, sizeof(t)) < 0)
            return (clock_t) nlibc_fail(_EFAULT);
        out->tms_utime = t.utime;
        out->tms_stime = t.stime;
        out->tms_cutime = t.cutime;
        out->tms_cstime = t.cstime;
    }
    return (clock_t) res;
}

// ------------------------------------------------------------------ vectored
//
// readv/writev take an array of iovecs holding HOST pointers, and marshalling
// those into guest space would mean copying every buffer and rebuilding the
// array. Looping over the plain calls is the same system calls in the same
// order with the same short-read semantics, and it is what the guest sees
// either way.
// klogctl(2): the GUEST's kernel ring buffer, which AOK answers itself.
//
// SmallCLUE's dmesg has had a real implementation all along, behind
// `#if defined(__linux__)`. A native program is compiled for the HOST, so that
// test was false and it fell to the #else -- printing "not supported on this
// platform" while the very same guest's /usr/bin/dmesg printed AOK's boot line
// perfectly, because AOK implements syslog(2). The platform test was asking
// about the compiler's target when what matters is which kernel the call
// reaches, and for a native program those are two different systems.
//
// Only the three READ types take a buffer; the rest (SIZE_BUFFER, CLEAR,
// CONSOLE_*) pass a null guest address, exactly as the guest's own dmesg does.
int nlibc_klogctl(int type, char *bufp, int len) {
    NATIVE_FRAME;
    if (len < 0)
        return nlibc_fail(_EINVAL);
    int reads_buffer = type == 2 || type == 3 || type == 4;  // READ, READ_ALL, READ_CLEAR
    guest_addr_t guest_buf = 0;
    if (reads_buffer) {
        if (bufp == NULL)
            return nlibc_fail(_EFAULT);
        guest_buf = native_scratch_alloc((size_t) len);
        if (guest_buf == 0 && len > 0)
            return nlibc_fail(_ENOMEM);
    }
    sqword_t res = native_syscall(NATIVE_SYS_syslog, type, guest_buf, len);
    if (reads_buffer && res > 0 &&
            native_scratch_get(bufp, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return (int) nlibc_ret(res);
}

ssize_t nlibc_readv(int fd_no, const struct iovec *iov, int count) {
    if (iov == NULL || count < 0)
        return nlibc_fail(_EINVAL);
    ssize_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len == 0)
            continue;
        ssize_t n = nlibc_read(fd_no, iov[i].iov_base, iov[i].iov_len);
        if (n < 0)
            return total > 0 ? total : -1;   // errno is already set
        total += n;
        if ((size_t) n < iov[i].iov_len)
            break;                            // short read ends the whole call
    }
    return total;
}

ssize_t nlibc_writev(int fd_no, const struct iovec *iov, int count) {
    if (iov == NULL || count < 0)
        return nlibc_fail(_EINVAL);
    ssize_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len == 0)
            continue;
        ssize_t n = nlibc_write(fd_no, iov[i].iov_base, iov[i].iov_len);
        if (n < 0)
            return total > 0 ? total : -1;
        total += n;
        if ((size_t) n < iov[i].iov_len)
            break;
    }
    return total;
}

ssize_t nlibc_pread(int fd_no, void *buf, size_t n, off_t off) {
    NATIVE_FRAME;
    if (buf == NULL && n > 0)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_buf = native_scratch_alloc(n);
    if (guest_buf == 0 && n > 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_pread, fd_no, guest_buf, n, off);
    if (res < 0)
        return nlibc_fail((int) res);
    if (res > 0 && native_scratch_get(buf, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return (ssize_t) res;
}

ssize_t nlibc_pwrite(int fd_no, const void *buf, size_t n, off_t off) {
    NATIVE_FRAME;
    if (buf == NULL && n > 0)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_buf = native_scratch_put(buf, n);
    if (guest_buf == 0 && n > 0)
        return nlibc_fail(_ENOMEM);
    return (ssize_t) nlibc_ret(native_syscall(NATIVE_SYS_pwrite, fd_no,
            guest_buf, n, off));
}

// Rust's standard library asks for these two by name since 1.100.
ssize_t nlibc_preadv(int fd_no, const struct iovec *iov, int count, off_t off) {
    if (iov == NULL || count < 0)
        return nlibc_fail(_EINVAL);
    ssize_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len == 0)
            continue;
        ssize_t n = nlibc_pread(fd_no, iov[i].iov_base, iov[i].iov_len, off + (off_t) total);
        if (n < 0)
            return total > 0 ? total : -1;
        total += n;
        if ((size_t) n < iov[i].iov_len)
            break;
    }
    return total;
}

ssize_t nlibc_pwritev(int fd_no, const struct iovec *iov, int count, off_t off) {
    if (iov == NULL || count < 0)
        return nlibc_fail(_EINVAL);
    ssize_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len == 0)
            continue;
        ssize_t n = nlibc_pwrite(fd_no, iov[i].iov_base, iov[i].iov_len, off + (off_t) total);
        if (n < 0)
            return total > 0 ? total : -1;
        total += n;
        if ((size_t) n < iov[i].iov_len)
            break;
    }
    return total;
}

// ------------------------------------------------------------------ identity

int nlibc_gethostname(char *name, size_t len) {
    // The guest's nodename, from uname -- there is no gethostname syscall, and
    // the host's would answer with the Mac's name.
    struct utsname u;
    if (nlibc_uname(&u) < 0)
        return -1;
    if (name == NULL)
        return nlibc_fail(_EFAULT);
    size_t need = strlen(u.nodename) + 1;
    if (need > len)
        return nlibc_fail(_ENAMETOOLONG);
    memcpy(name, u.nodename, need);
    return 0;
}

// getentropy over getrandom. Its contract is all-or-nothing for up to 256
// bytes, where getrandom may return fewer, so this loops.
int nlibc_getentropy(void *buf, size_t len) {
    NATIVE_FRAME;
    if (len > 256)
        return nlibc_fail(_EIO);
    if (buf == NULL && len > 0)
        return nlibc_fail(_EFAULT);
    guest_addr_t guest_buf = native_scratch_alloc(len);
    if (guest_buf == 0 && len > 0)
        return nlibc_fail(_ENOMEM);
    size_t got = 0;
    while (got < len) {
        sqword_t res = native_syscall(NATIVE_SYS_getrandom, guest_buf + got,
                len - got, 0);
        if (res < 0)
            return nlibc_fail((int) res);
        if (res == 0)
            return nlibc_fail(_EIO);
        got += (size_t) res;
    }
    if (len > 0 && native_scratch_get(buf, guest_buf, len) < 0)
        return nlibc_fail(_EFAULT);
    return 0;
}

// --------------------------------------------------------------- string bits
//
// strchrnul is a GNU extension. Darwin grew one, but only in iOS 18.4 and macOS
// 15.4, and this app deploys to iOS 15.0 -- so building against a current SDK
// turns the call into a WEAK import that is NULL on every older device, and
// calling it jumps to address 0.
//
// That is not hypothetical. Reported on an A10X iPad Pro (iPad7,2) running
// iOS 17.7.11: the app launched, and died the moment the terminal started.
//
//     jit_crash_fn                      <- EXC_BAD_ACCESS, "let it crash"
//     xdupmbstowcs2   xmbsrtowcs.c:173  <- end_or_backslash = strchrnul(p, ...)
//     remove_pattern  "${REPLY%/*}"
//     ... sourcing /usr/share/bash-completion/bash_completion from /etc/profile
//
// The same binary is fine on anything from 18.4 up, which is exactly what makes
// this the kind of bug that ships: it cannot be reproduced on a current device.
//
// bash carries its own replacement (lib/sh/strchrnul.c) for platforms without
// one, but its configure ran against an SDK that DECLARES the function, so
// generated/config.h says HAVE_STRCHRNUL and the replacement is never compiled.
// Answering it here instead fixes it for every native program at once, and for
// any future one, without a vendored-tree change: the force-included header
// renames the callers, so nothing reaches libSystem for it.
//
// Nothing else in the binary is gated above the deployment target -- all 455
// imported symbols were checked against the SDK's availability annotations, and
// strchrnul was the only one.
char *nlibc_strchrnul(const char *s, int c) {
    // A NUL search terminates at the NUL, which is the same answer either way.
    while (*s != '\0' && *s != (char) c)
        s++;
    return (char *) s;
}

// ----------------------------------------------------------- temporary names
//
// mkdtemp and mktemp share mkstemp's contract: the pattern is the caller's
// buffer and the name used has to be written back into it.
// The template is validated ONCE and refilled by position thereafter, because
// the six characters stop being "XXXXXX" the moment they are first filled.
// Checking the literal on every attempt -- as this did -- made the retry loops
// below unreachable: the alphabet is lowercase and digits, so a filled template
// can never match "XXXXXX" again, every retry failed EINVAL, and mkdtemp
// answered NULL for the first collision instead of trying a second name.
static bool nlibc_template_offset(const char *template, size_t *off) {
    size_t len = strlen(template);
    if (len < 6 || strcmp(template + len - 6, "XXXXXX") != 0)
        return false;
    *off = len - 6;
    return true;
}

// arc4random, not rand, and the difference is the whole point of the retry.
//
// rand() is one sequence for the whole host process, and a re-launched shell
// RESTORES ITS PARENT'S SEED on purpose: $RANDOM has to keep answering what a
// forked child would have answered, so AOK_ZSH_INHERIT carries the seed and the
// draw count and the child calls srand with them. Every other caller of rand()
// in that task then replays the parent's sequence too -- so a parent and its
// child asked for a temporary name and were handed the SAME one, measured as
// /tmp/zsht0rkmr in both. Collisions were not rare here, they were the norm,
// which is exactly when a retry loop matters.
//
// arc4random is not seeded from the guest and is not replayed, so the child
// draws its own names. It reaches the host untouched (the shim header does not
// rewrite it) and that is correct rather than a leak: entropy has no guest
// semantics to diverge from.
static void nlibc_fill_template_at(char *template, size_t off) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = 0; i < 6; i++)
        template[off + i] = alphabet[arc4random_uniform(sizeof(alphabet) - 1)];
}

char *nlibc_mkdtemp(char *template) {
    if (template == NULL) {
        nlibc_fail(_EINVAL);
        return NULL;
    }
    size_t off;
    if (!nlibc_template_offset(template, &off)) {
        nlibc_fail(_EINVAL);
        return NULL;
    }
    for (int attempt = 0; attempt < 128; attempt++) {
        nlibc_fill_template_at(template, off);
        if (nlibc_mkdir(template, 0700) == 0)
            return template;
        if (errno != EEXIST)
            return NULL;
    }
    nlibc_fail(_EEXIST);
    return NULL;
}

// mktemp only reports a name that did not exist a moment ago, which is why it
// is the unsafe one everywhere. Same contract here; the race is the caller's.
char *nlibc_mktemp(char *template) {
    if (template == NULL) {
        nlibc_fail(_EINVAL);
        return NULL;
    }
    size_t off;
    if (!nlibc_template_offset(template, &off)) {
        nlibc_fail(_EINVAL);
        return NULL;
    }
    for (int attempt = 0; attempt < 128; attempt++) {
        nlibc_fill_template_at(template, off);
        struct stat st;
        if (nlibc_stat(template, &st) < 0 && errno == ENOENT)
            return template;
    }
    template[0] = '\0';
    return template;
}

// -------------------------------------------------------------- system limits
//
// pathconf and confstr have no syscall behind them on any system: they report
// constants the C library knows. Answering from the host's headers would be
// answering about iOS, so the guest's values are written out.
long nlibc_pathconf(const char *path, int name) {
    (void) path;
    return nlibc_fpathconf(-1, name);
}

long nlibc_fpathconf(int fd_no, int name) {
    (void) fd_no;
    switch (name) {
        case _PC_LINK_MAX:         return 127;
        case _PC_MAX_CANON:        return 255;
        case _PC_MAX_INPUT:        return 255;
        case _PC_NAME_MAX:         return 255;
        case _PC_PATH_MAX:         return 4096;   // the guest's PATH_MAX
        case _PC_PIPE_BUF:         return 4096;
        case _PC_CHOWN_RESTRICTED: return 1;
        case _PC_NO_TRUNC:         return 1;
        case _PC_VDISABLE:         return 0;
        default:                   return -1;     // "no limit", errno untouched
    }
}

size_t nlibc_confstr(int name, char *buf, size_t len) {
    // _CS_PATH is the only one anything asks for in practice, and it must be
    // the GUEST's default PATH rather than the Mac's /usr/bin:/bin.
    const char *value = name == _CS_PATH ? "/usr/local/bin:/usr/bin:/bin" : NULL;
    if (value == NULL) {
        errno = EINVAL;
        return 0;
    }
    size_t need = strlen(value) + 1;
    if (buf != NULL && len > 0) {
        size_t copy = need < len ? need : len;
        memcpy(buf, value, copy);
        buf[copy - 1] = '\0';
    }
    return need;
}

// ---------------------------------------------------------------- refusals
//
// Dynamic loading cannot work here and the honest answer is to say so. A
// native program lives inside a signed app: on iOS there is no dlopen of
// anything the app did not ship, and a plugin compiled for the GUEST would be
// guest code, which is not something host code can call into. bash's loadable
// builtins are the caller, and they degrade to "not available" rather than
// misbehaving.
void *nlibc_dlopen(const char *path, int mode) {
    (void) path; (void) mode;
    return NULL;
}
void *nlibc_dlsym(void *handle, const char *symbol) {
    (void) handle; (void) symbol;
    return NULL;
}
int nlibc_dlclose(void *handle) {
    (void) handle;
    return -1;
}
const char *nlibc_dlerror(void) {
    return "dynamic loading is not available in AOK-Workstation";
}

// ------------------------------------------------- walking passwd and group
//
// getpwent/getgrent enumerate rather than look up, which the scanner above was
// not built for -- it stops at the first match. Rather than a second parser,
// the key becomes an INDEX and the match function counts: the Nth call returns
// the Nth entry. That re-reads the file per entry, which is O(n^2) over a walk
// and completely fine for /etc/passwd; it also means the enumeration sees the
// file as it is now rather than a snapshot, which is what a real getpwent does.
//
// The state is file-scope, so two native programs walking at once would share a
// position -- the same sharing already noted for nlibc_std and the passwd cache.
struct nlibc_ent_key { size_t want, seen; };

static bool nlibc_pw_ent_match(char **f, size_t n, const void *keyv) {
    struct nlibc_ent_key *key = (struct nlibc_ent_key *) keyv;
    if (n < 7)
        return false;
    if (key->seen++ != key->want)
        return false;
    nlibc_pw.pw_name = f[0];
    nlibc_pw.pw_passwd = f[1];
    nlibc_pw.pw_uid = (uid_t) strtoul(f[2], NULL, 10);
    nlibc_pw.pw_gid = (gid_t) strtoul(f[3], NULL, 10);
    nlibc_pw.pw_gecos = f[4];
    nlibc_pw.pw_dir = f[5];
    nlibc_pw.pw_shell = f[6];
    return true;
}

static size_t nlibc_pw_pos;

void nlibc_setpwent(void) { nlibc_pw_pos = 0; }
void nlibc_endpwent(void) { nlibc_pw_pos = 0; }

struct passwd *nlibc_getpwent(void) {
    struct nlibc_ent_key key = { nlibc_pw_pos, 0 };
    memset(&nlibc_pw, 0, sizeof(nlibc_pw));
    if (!nlibc_scan_db("/etc/passwd", nlibc_pw_line, sizeof(nlibc_pw_line),
                       nlibc_pw_ent_match, &key))
        return NULL;
    nlibc_pw_pos++;
    return &nlibc_pw;
}

static bool nlibc_gr_ent_match(char **f, size_t n, const void *keyv) {
    struct nlibc_ent_key *key = (struct nlibc_ent_key *) keyv;
    if (n < 3)
        return false;
    if (key->seen++ != key->want)
        return false;
    nlibc_gr.gr_name = f[0];
    nlibc_gr.gr_passwd = f[1];
    nlibc_gr.gr_gid = (gid_t) strtoul(f[2], NULL, 10);
    nlibc_gr_set_members(f, n);
    return true;
}

static size_t nlibc_gr_pos;

void nlibc_setgrent(void) { nlibc_gr_pos = 0; }
void nlibc_endgrent(void) { nlibc_gr_pos = 0; }

struct group *nlibc_getgrent(void) {
    struct nlibc_ent_key key = { nlibc_gr_pos, 0 };
    memset(&nlibc_gr, 0, sizeof(nlibc_gr));
    if (!nlibc_scan_db("/etc/group", nlibc_gr_line, sizeof(nlibc_gr_line),
                       nlibc_gr_ent_match, &key))
        return NULL;
    nlibc_gr_pos++;
    return &nlibc_gr;
}

// ------------------------------------------------------- the login database
//
// getutxent and its relatives read the HOST's utmpx, and this is the leak that
// prints rather than merely misreports: with `log` or $WATCH set, a guest shell
// listed the MAC's sessions by name -- "mke has logged on console from ." and
// one line per open Terminal tab. Nothing in the guest put them there.
//
// The trap that makes this more than a redirection is the LAYOUT. The guest's
// /var/run/utmp is Linux's:
//
//   offset  0  int32   ut_type          (USER_PROCESS == 7)
//           4  int32   ut_pid
//           8  char    ut_line[32]
//          40  char    ut_id[4]
//          44  char    ut_user[32]
//          76  char    ut_host[256]
//         340  int32   ut_tv.tv_sec, then int32 tv_usec   (but on arm64)
//         344  int64   ut_tv.tv_sec, then int64 tv_usec   (arm64)
//                                      400 bytes per record on arm64, 384 on
//                                      the others
//
// Two sizes because glibc keeps 32-bit time fields in struct utmp where a
// 32-bit ABI may share the file (its __WORDSIZE_TIME64_COMPAT32: x86, powerpc
// and riscv); arm64 has a long ut_session and a struct timeval. musl's struct
// is the 400-byte one everywhere, but its pututxline writes nothing.
// Measured: four records from pututline on
// Devuan arm64 made a 1600-byte file. This read 384 everywhere, so an arm64
// root's utmp read as garbage from the second record on.
//
// Darwin's struct utmpx is a different shape entirely -- ut_user first and 256
// bytes wide, ut_type after ut_pid -- so pointing the host's header at the
// guest's file parses nonsense. That is exactly what un-defining HAVE_GETUTXENT
// would have done, because zsh's fallback (Src/Modules/watch.c) fread()s the
// file straight into WATCH_STRUCT_UTMP. So the file is parsed here, by offset,
// and a Darwin struct utmpx is BUILT from it.
//
// The offsets are the ones deps/smallclue/src/utmp_rec.c reads and writes
// (uptime's user count, login's records, init's), and the two agree field for
// field so a guest cannot see `uptime` and `log` disagree about who is logged
// in. SmallCLUE picks the size from uname; here the task's ABI says it.
//
// Byte order is the guest's, and the guest's is the host's: every AOK guest ABI
// (i386, amd64, arm64, riscv64, ppc64) is little-endian, as is every device this runs
// on, so the int32 fields are memcpy'd rather than assembled.

#define NLIBC_UTMP_RECORD_MAX 400
#define NLIBC_UTMP_OFF_TYPE    0
#define NLIBC_UTMP_OFF_PID     4
#define NLIBC_UTMP_OFF_LINE    8
#define NLIBC_UTMP_OFF_ID     40
#define NLIBC_UTMP_OFF_USER   44
#define NLIBC_UTMP_OFF_HOST   76
#define NLIBC_UTMP_LEN_LINE   32
#define NLIBC_UTMP_LEN_ID      4
#define NLIBC_UTMP_LEN_USER   32
#define NLIBC_UTMP_LEN_HOST  256

// Where a Linux guest keeps it. Both spellings, because /var/run is a symlink
// to /run on a systemd-era rootfs and a plain directory on others, and a
// distribution that has moved it should not silently read nothing.
static const char *const nlibc_utmp_paths[] = { "/var/run/utmp", "/run/utmp", NULL };

static __thread FILE *nlibc_utx_file;
static __thread struct utmpx nlibc_utx;

// The two numbering systems agree on every value except 3 and 4, which are
// SWAPPED: Linux has NEW_TIME 3 and OLD_TIME 4, Darwin has OLD_TIME 3 and
// NEW_TIME 4. Everything else -- EMPTY 0 through ACCOUNTING 9, and USER_PROCESS
// 7, the only one anything here tests -- lines up.
static short nlibc_utmp_type(int32_t guest_type) {
    switch (guest_type) {
        case 3:  return NEW_TIME;
        case 4:  return OLD_TIME;
        default: break;
    }
    if (guest_type < 0 || guest_type > 9)
        return EMPTY;
    return (short) guest_type;
}

static void nlibc_utmp_field(char *dst, size_t dst_size, const uint8_t *rec,
        size_t offset, size_t width) {
    size_t copy = width < dst_size - 1 ? width : dst_size - 1;
    memcpy(dst, rec + offset, copy);
    dst[copy] = '\0';
}

// Opening and reading are separate from the ENUMERATION STATE on purpose:
// getlogin below needs to walk the same file without disturbing a walk the
// program may be in the middle of, and a getutxent that saved and restored a
// position could not do that -- there is no position to save on a FILE*. So it
// gets a handle of its own instead.
static FILE *nlibc_utmp_open(void) {
    for (int i = 0; nlibc_utmp_paths[i] != NULL; i++) {
        FILE *f = nlibc_fopen(nlibc_utmp_paths[i], "r");
        if (f != NULL)
            return f;
    }
    return NULL;
}

static bool nlibc_utmp_next(FILE *f, struct utmpx *out) {
    bool wide = current->abi == GUEST_ABI_ARM64;
    size_t size = wide ? 400 : 384;
    uint8_t rec[NLIBC_UTMP_RECORD_MAX];
    if (f == NULL || fread(rec, size, 1, f) != 1)
        return false;
    // ut_type is a short followed by two bytes of padding a writer need not
    // have zeroed.
    int16_t type = 0;
    int32_t pid = 0;
    int64_t sec = 0, usec = 0;
    memcpy(&type, rec + NLIBC_UTMP_OFF_TYPE, sizeof(type));
    memcpy(&pid, rec + NLIBC_UTMP_OFF_PID, sizeof(pid));
    if (wide) {
        memcpy(&sec, rec + 344, sizeof(sec));
        memcpy(&usec, rec + 352, sizeof(usec));
    } else {
        int32_t sec32 = 0, usec32 = 0;
        memcpy(&sec32, rec + 340, sizeof(sec32));
        memcpy(&usec32, rec + 344, sizeof(usec32));
        sec = sec32;
        usec = usec32;
    }
    memset(out, 0, sizeof(*out));
    out->ut_type = nlibc_utmp_type(type);
    out->ut_pid = (pid_t) pid;
    out->ut_tv.tv_sec = (time_t) sec;
    out->ut_tv.tv_usec = (suseconds_t) usec;
    nlibc_utmp_field(out->ut_user, sizeof(out->ut_user), rec,
            NLIBC_UTMP_OFF_USER, NLIBC_UTMP_LEN_USER);
    nlibc_utmp_field(out->ut_line, sizeof(out->ut_line), rec,
            NLIBC_UTMP_OFF_LINE, NLIBC_UTMP_LEN_LINE);
    nlibc_utmp_field(out->ut_host, sizeof(out->ut_host), rec,
            NLIBC_UTMP_OFF_HOST, NLIBC_UTMP_LEN_HOST);
    memcpy(out->ut_id, rec + NLIBC_UTMP_OFF_ID, NLIBC_UTMP_LEN_ID);
    return true;
}

void nlibc_setutxent(void) {
    if (nlibc_utx_file != NULL)
        fclose(nlibc_utx_file);
    nlibc_utx_file = nlibc_utmp_open();
}

void nlibc_endutxent(void) {
    if (nlibc_utx_file != NULL) {
        fclose(nlibc_utx_file);
        nlibc_utx_file = NULL;
    }
}

struct utmpx *nlibc_getutxent(void) {
    // A real getutxent opens on first use; a caller that never calls setutxent
    // still gets the first record rather than nothing.
    if (nlibc_utx_file == NULL)
        nlibc_setutxent();
    return nlibc_utmp_next(nlibc_utx_file, &nlibc_utx) ? &nlibc_utx : NULL;
}

// Scan forward for a line, as the API says: from where the walk currently is,
// not from the start.
struct utmpx *nlibc_getutxline(const struct utmpx *want) {
    if (want == NULL)
        return NULL;
    for (struct utmpx *u = nlibc_getutxent(); u != NULL; u = nlibc_getutxent())
        if ((u->ut_type == LOGIN_PROCESS || u->ut_type == USER_PROCESS) &&
                strncmp(u->ut_line, want->ut_line, sizeof(u->ut_line)) == 0)
            return u;
    return NULL;
}

struct utmpx *nlibc_getutxid(const struct utmpx *want) {
    if (want == NULL)
        return NULL;
    for (struct utmpx *u = nlibc_getutxent(); u != NULL; u = nlibc_getutxent()) {
        switch (want->ut_type) {
            case RUN_LVL: case BOOT_TIME: case OLD_TIME: case NEW_TIME:
                if (u->ut_type == want->ut_type)
                    return u;
                break;
            case INIT_PROCESS: case LOGIN_PROCESS:
            case USER_PROCESS: case DEAD_PROCESS:
                if ((u->ut_type == INIT_PROCESS || u->ut_type == LOGIN_PROCESS ||
                     u->ut_type == USER_PROCESS || u->ut_type == DEAD_PROCESS) &&
                        memcmp(u->ut_id, want->ut_id, sizeof(u->ut_id)) == 0)
                    return u;
                break;
            default:
                return NULL;
        }
    }
    return NULL;
}

// Writing is refused rather than implemented. A record appended here would have
// to be built in the GUEST's layout, and nothing native has ever asked -- so an
// implementation would be untested code holding a lock on a file the guest's
// own login programs also write. Refusing is what a real system tells an
// unprivileged process anyway, and it is a failure the caller can see, which is
// the whole difference from appending to the DEVICE's database.
struct utmpx *nlibc_pututxline(const struct utmpx *line) {
    (void) line;
    errno = EPERM;
    return NULL;
}

// getlogin answered with the MAC's login session, and not even consistently
// with the host's own credentials: a probe running as uid 501 (mke) got "root"
// back. zsh takes this and makes it $LOGNAME (Src/params.c), so every native
// shell started with a $LOGNAME nobody in the guest chose.
//
// The algorithm is glibc's, over the guest's data: find the controlling
// terminal, then the utmp record that claims it. The fallback is the one place
// this differs, and deliberately -- glibc gives up when utmp has nothing, but
// an AOK guest usually has no utmp at all (neither test rootfs ships one), and
// "the passwd entry for the uid this task is running as" is both a true
// statement about the guest and the answer a user expects `su - aok` to change.
char *nlibc_getlogin(void) {
    static __thread char name[64];
    char *tty = nlibc_ttyname(STDIN_FILENO);
    if (tty != NULL) {
        const char *line = strrchr(tty, '/');
        line = line != NULL ? line + 1 : tty;
        // Its own handle, so this cannot move a getutxent walk the program is
        // in the middle of. See nlibc_utmp_open.
        FILE *f = nlibc_utmp_open();
        struct utmpx u;
        bool found = false;
        while (!found && nlibc_utmp_next(f, &u)) {
            if (u.ut_type == USER_PROCESS && u.ut_user[0] != '\0' &&
                    strncmp(u.ut_line, line, sizeof(u.ut_line)) == 0) {
                snprintf(name, sizeof(name), "%s", u.ut_user);
                found = true;
            }
        }
        if (f != NULL)
            fclose(f);
        if (found)
            return name;
    }
    struct passwd *pw = nlibc_getpwuid(nlibc_getuid());
    if (pw == NULL || pw->pw_name == NULL) {
        errno = ENXIO;
        return NULL;
    }
    snprintf(name, sizeof(name), "%s", pw->pw_name);
    return name;
}

int nlibc_getlogin_r(char *buf, size_t len) {
    if (buf == NULL || len == 0)
        return EINVAL;
    char *who = nlibc_getlogin();
    if (who == NULL)
        return ENXIO;
    if (strlen(who) + 1 > len)
        return ERANGE;
    memcpy(buf, who, strlen(who) + 1);
    return 0;
}
