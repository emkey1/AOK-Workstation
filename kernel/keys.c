// The kernel's keyrings: add_key(2), request_key(2) and keyctl(2).
//
// A key is a type, a description and some bytes; a keyring is a key whose
// contents are other keys. Every thread can have a thread, a process and a
// session keyring, and every user has one, and what can be found from those is
// what a task "possesses", which gives it the possessor's permissions on top of
// the owner's, the group's or everybody's.
//
// systemd gives each unit a session keyring, su, sudo and login do so through
// pam_keyinit, and runc and crun one to each container. AOK said yes to those
// calls and kept nothing, so a program that then stored a key had it nowhere.
//
// Here are the types programs make themselves: "keyring", "user" and "logon",
// which is a user key nobody can read. Those that need what is behind them
// (asymmetric, encrypted, trusted) are ENODEV, as on a kernel built without them,
// and a key that is not there is not asked of /sbin/request-key: the answer is
// what Linux gives when that program is not installed.
//
// The answers are Linux 6.18's: tests/manual/keyrings.c.
#include <stdlib.h>
#include <string.h>
#include "debug.h"
#include "fs/proc.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/calls.h"
#include "kernel/keys.h"
#include "kernel/random.h"
#include "kernel/task.h"
#include "kernel/time.h"
#include "kernel/ns_ckpt.h"
#include "kernel/user_ns.h"
#include "util/list.h"

#define KEY_VIEW 0x01
#define KEY_READ 0x02
#define KEY_WRITE 0x04
#define KEY_SEARCH 0x08
#define KEY_LINK 0x10
#define KEY_SETATTR 0x20
#define KEY_ALL 0x3f
#define KEY_POS(x) ((dword_t) (x) << 24)
#define KEY_USR(x) ((dword_t) (x) << 16)

#define KEY_SPEC_THREAD (-1)
#define KEY_SPEC_PROCESS (-2)
#define KEY_SPEC_SESSION (-3)
#define KEY_SPEC_USER (-4)
#define KEY_SPEC_USER_SESSION (-5)
#define KEY_SPEC_GROUP (-6)
#define KEY_SPEC_REQKEY_AUTH (-7)
#define KEY_SPEC_REQUESTOR (-8)

#define KEY_TYPE_MAX 32             // a type's name, its NUL counted
#define KEY_DESC_MAX 4096
#define KEY_USER_MAX 32767          // what a user key holds
#define KEY_DEPTH_MAX 6             // how deep keyrings are looked into
#define KEY_LINK_QUOTA 4

enum key_type { KEY_KEYRING, KEY_USER, KEY_LOGON };
static const char *const key_type_names[] = {"keyring", "user", "logon"};

struct key {
    struct list all;
    unsigned refs;                  // links to it, tasks that have it, and uses
    int serial;
    enum key_type type;
    char *desc;
    uid_t_ uid, gid;                // kernel ids
    dword_t perm;
    bool revoked, dead;             // (dead: KEYCTL_INVALIDATE)
    bool users;                     // a user's own keyring, held by being one
    bool restricted;                // takes no more links
    int64_t expiry;                 // 0: never. Seconds of the realtime clock
    int64_t revoked_at;
    struct user_namespace *ns;      // it was made in; not a reference
    uid_t_ charged;                 // whose quota it counts against
    size_t quota;
    char *data;                     // a user or logon key's
    size_t len;
    struct key **links;             // a keyring's
    unsigned count, room;
};

// What a user's keys come to.
struct key_user {
    struct list list;
    uid_t_ uid;
    unsigned keys;
    size_t bytes;
};

// Guards everything here and every task's `keys`. Nothing is taken inside it, and
// guest memory is not touched under it.
static lock_t keys_lock = LOCK_INITIALIZER;
static struct list keys_all = {&keys_all, &keys_all};
static struct list key_users = {&key_users, &key_users};
static int64_t keys_next_sweep = INT64_MAX;

static unsigned keys_limits[] = {300, 20000, 200, 25000000, 1000000};
static const char *const keys_limit_names[] = {"gc_delay", "maxbytes", "maxkeys", "root_maxbytes", "root_maxkeys"};
enum { KEYS_GC_DELAY, KEYS_MAXBYTES, KEYS_MAXKEYS, KEYS_ROOT_MAXBYTES, KEYS_ROOT_MAXKEYS };

const char *keys_limit_name(unsigned n) {
    return n < sizeof(keys_limits) / sizeof(keys_limits[0]) ? keys_limit_names[n] : NULL;
}
unsigned *keys_limit(unsigned n) {
    return n < sizeof(keys_limits) / sizeof(keys_limits[0]) ? &keys_limits[n] : NULL;
}

static int64_t keys_now(void) {
    return (int64_t) timespec_now(CLOCK_REALTIME).tv_sec;
}

// ---------------------------------------------------------------- keys

static struct key_user *key_user_of(uid_t_ uid) {
    struct key_user *user;
    list_for_each_entry(&key_users, user, list) {
        if (user->uid == uid)
            return user;
    }
    user = calloc(1, sizeof(*user));
    if (user != NULL) {
        user->uid = uid;
        list_add_tail(&key_users, &user->list);
    }
    return user;
}

static void key_uncharge(struct key *key) {
    struct key_user *user = key_user_of(key->charged);
    if (user == NULL)
        return;
    user->keys--;
    user->bytes -= key->quota;
    if (user->keys == 0) {
        list_remove(&user->list);
        free(user);
    }
}

static int key_charge(uid_t_ uid, unsigned keys, size_t bytes) {
    struct key_user *user = key_user_of(uid);
    if (user == NULL)
        return _ENOMEM;
    unsigned max_keys = keys_limits[uid == 0 ? KEYS_ROOT_MAXKEYS : KEYS_MAXKEYS];
    unsigned max_bytes = keys_limits[uid == 0 ? KEYS_ROOT_MAXBYTES : KEYS_MAXBYTES];
    if (user->keys + keys > max_keys || user->bytes + bytes > max_bytes) {
        if (user->keys == 0) {
            list_remove(&user->list);
            free(user);
        }
        return _EDQUOT;
    }
    user->keys += keys;
    user->bytes += bytes;
    return 0;
}

// Its contents take `size` bytes from now on.
static int key_reserve(struct key *key, size_t size) {
    size_t base = strlen(key->desc) + 1, quota = base + size;
    if (quota > key->quota) {
        int err = key_charge(key->charged, 0, quota - key->quota);
        if (err < 0)
            return err;
    } else {
        struct key_user *user = key_user_of(key->charged);
        if (user != NULL)
            user->bytes -= key->quota - quota;
    }
    key->quota = quota;
    return 0;
}

static struct key *key_find(int serial) {
    struct key *key;
    list_for_each_entry(&keys_all, key, all) {
        if (key->serial == serial)
            return key;
    }
    return NULL;
}

// Kept by number, which is how /proc/keys lists them.
static void key_enter(struct key *key) {
    struct key *after;
    list_for_each_entry(&keys_all, after, all) {
        if (after->serial > key->serial)
            break;
    }
    // (the list's own head, if nothing comes after it)
    list_add_tail(&after->all, &key->all);
}

static struct key *key_hold(struct key *key) {
    if (key != NULL)
        key->refs++;
    return key;
}

static void key_put(struct key *key) {
    if (key == NULL || --key->refs > 0)
        return;
    // A keyring lets go of what is in it. No deeper than keyrings nest.
    for (unsigned i = 0; i < key->count; i++)
        key_put(key->links[i]);
    list_remove(&key->all);
    key_uncharge(key);
    if (key->data != NULL)
        memset(key->data, 0, key->len);
    free(key->data);
    free(key->links);
    free(key->desc);
    free(key);
}

static struct key *key_new(enum key_type type, const char *desc, uid_t_ uid, uid_t_ gid, dword_t perm, int *err) {
    *err = key_charge(uid, 1, strlen(desc) + 1);
    if (*err < 0)
        return NULL;
    struct key *key = calloc(1, sizeof(*key));
    if (key != NULL)
        key->desc = strdup(desc);
    if (key == NULL || key->desc == NULL) {
        free(key);
        struct key gone = {.charged = uid, .quota = strlen(desc) + 1};
        key_uncharge(&gone);
        *err = _ENOMEM;
        return NULL;
    }
    do {
        dword_t random = 0;
        get_random((char *) &random, sizeof(random));
        key->serial = (int) (random & 0x7fffffff);
    } while (key->serial < 3 || key_find(key->serial) != NULL);
    key->type = type;
    key->uid = key->charged = uid;
    key->gid = gid;
    key->perm = perm;
    key->quota = strlen(desc) + 1;
    key->ns = current_user_ns();
    key->refs = 1;
    key_enter(key);
    return key;
}

static bool key_expired(const struct key *key) {
    return key->expiry != 0 && keys_now() >= key->expiry;
}

// Linux's key_validate.
static int key_valid(const struct key *key) {
    return key->dead ? _ENOKEY : key->revoked ? _EKEYREVOKED : key_expired(key) ? _EKEYEXPIRED : 0;
}

static bool key_allows(const struct key *key, bool possessed, unsigned need) {
    dword_t perm;
    if (key->uid == current->fsuid)
        perm = key->perm >> 16;
    else if (key->gid != (uid_t_) -1 && (key->perm & (KEY_ALL << 8)) && current_in_group(key->gid))
        perm = key->perm >> 8;
    else
        perm = key->perm;
    if (possessed)
        perm |= key->perm >> 24;
    return (perm & need) == need;
}

// ---------------------------------------------------------------- keyrings

static int ring_index(const struct key *ring, enum key_type type, const char *desc) {
    for (unsigned i = 0; i < ring->count; i++)
        if (ring->links[i]->type == type && strcmp(ring->links[i]->desc, desc) == 0)
            return (int) i;
    return -1;
}

static void ring_drop(struct key *ring, unsigned i) {
    struct key *key = ring->links[i];
    memmove(&ring->links[i], &ring->links[i + 1], (--ring->count - i) * sizeof(ring->links[0]));
    key_reserve(ring, ring->count * KEY_LINK_QUOTA);
    key_put(key);
}

static void ring_clear(struct key *ring) {
    while (ring->count > 0)
        ring_drop(ring, ring->count - 1);
}

// Whether `ring` is somewhere below `key`, or keyrings nest too deep there.
static int ring_cycle(const struct key *key, const struct key *ring, unsigned depth) {
    if (key == ring)
        return _EDEADLK;
    if (key->type != KEY_KEYRING)
        return 0;
    if (depth >= KEY_DEPTH_MAX)
        return _ELOOP;
    for (unsigned i = 0; i < key->count; i++) {
        int err = key->links[i]->type == KEY_KEYRING ? ring_cycle(key->links[i], ring, depth + 1) : 0;
        if (err < 0)
            return err;
    }
    return 0;
}

// Puts a key in a keyring, in place of one that has its type and description.
static int ring_link(struct key *ring, struct key *key) {
    if (ring->type != KEY_KEYRING)
        return _ENOTDIR;
    int err = ring_cycle(key, ring, 0);
    if (err < 0)
        return err;
    if (ring->restricted)
        return _EPERM;
    int at = ring_index(ring, key->type, key->desc);
    if (at >= 0) {
        struct key *old = ring->links[at];
        ring->links[at] = key_hold(key);
        key_put(old);
        return 0;
    }
    if (ring->count == ring->room) {
        unsigned room = ring->room == 0 ? 4 : ring->room * 2;
        struct key **links = realloc(ring->links, room * sizeof(*links));
        if (links == NULL)
            return _ENOMEM;
        ring->links = links;
        ring->room = room;
    }
    err = key_reserve(ring, (ring->count + 1) * KEY_LINK_QUOTA);
    if (err < 0)
        return err;
    ring->links[ring->count++] = key_hold(key);
    return 0;
}

// Out of every keyring. The caller holds it.
static void key_unlink_all(struct key *key) {
    struct key *ring;
    list_for_each_entry(&keys_all, ring, all) {
        for (unsigned i = 0; i < ring->count; i++) {
            if (ring->links[i] == key) {
                ring_drop(ring, i);
                break;
            }
        }
    }
}

// One long expired or revoked leaves the keyrings it is in. Run by whoever
// comes, since nobody could see that it had not happened yet.
static void keys_sweep(void) {
    int64_t now = keys_now(), delay = keys_limits[KEYS_GC_DELAY];
    if (now < keys_next_sweep)
        return;
    keys_next_sweep = INT64_MAX;
    struct key *key;
again:
    list_for_each_entry(&keys_all, key, all) {
        int64_t from = key->revoked ? key->revoked_at : key->expiry;
        if (from == 0)
            continue;
        if (from + delay > now) {
            if (from + delay < keys_next_sweep)
                keys_next_sweep = from + delay;
            continue;
        }
        unsigned refs = key->refs;
        key_hold(key);
        key_unlink_all(key);
        bool gone = key->refs == 1 || key->refs <= refs;
        key_put(key);
        if (gone)
            goto again; // (the list is not what it was)
    }
}

static void key_ends_at(int64_t when) {
    int64_t gone = when + keys_limits[KEYS_GC_DELAY];
    if (gone < keys_next_sweep)
        keys_next_sweep = gone;
}

// Looks for a key in `ring` and the keyrings below it. *err is what to say if
// there is none: that of one that was found and could not be had.
static struct key *ring_search(struct key *ring, enum key_type type, const char *desc, bool possessed,
        unsigned depth, bool pass_expired, int *err) {
    if (ring->dead || ring->revoked)
        return NULL;
    int at = ring_index(ring, type, desc);
    struct key *key = at >= 0 ? ring->links[at] :
        depth == 0 && type == KEY_KEYRING && strcmp(ring->desc, desc) == 0 ? ring : NULL;
    if (key != NULL) {
        int invalid = key_valid(key);
        if (invalid == 0 && key_allows(key, possessed, KEY_SEARCH))
            return key;
        if (invalid != _EKEYEXPIRED || !pass_expired)
            *err = invalid == 0 ? _EACCES : invalid == _ENOKEY ? _EKEYREVOKED : invalid;
    }
    if (depth >= KEY_DEPTH_MAX)
        return NULL;
    for (unsigned i = 0; i < ring->count; i++) {
        struct key *below = ring->links[i];
        if (below->type != KEY_KEYRING || !key_allows(below, possessed, KEY_SEARCH))
            continue;
        key = ring_search(below, type, desc, possessed, depth + 1, pass_expired, err);
        if (key != NULL)
            return key;
    }
    return NULL;
}

// Can `want` be found from here? A key that may not be searched for cannot.
static bool ring_reaches(const struct key *ring, const struct key *want, unsigned depth) {
    if (!key_allows(ring, true, KEY_SEARCH) || (depth > 0 && (ring->dead || ring->revoked)))
        return false;
    if (ring == want)
        return true;
    for (unsigned i = 0; i < ring->count; i++) {
        const struct key *key = ring->links[i];
        if (key == want ? key_allows(key, true, KEY_SEARCH) :
                key->type == KEY_KEYRING && depth < KEY_DEPTH_MAX && ring_reaches(key, want, depth + 1))
            return true;
    }
    return false;
}

// ---------------------------------------------------------------- a task's

// One of the calling user's two, made with the other when first asked for.
static struct key *user_ring(bool session, int *err) {
    struct user_namespace *ns = current_user_ns();
    struct key *found[2] = {NULL, NULL}, *key;
    list_for_each_entry(&keys_all, key, all) {
        if (key->users && key->uid == current->uid && key->ns == ns)
            found[strncmp(key->desc, "_uid_ses.", 9) == 0] = key;
    }
    for (int i = 0; i < 2; i++) {
        if (found[i] != NULL && !found[i]->revoked && !found[i]->dead)
            continue;
        if (found[i] != NULL) {
            found[i]->users = false;
            key_put(found[i]);
        }
        char desc[32];
        snprintf(desc, sizeof(desc), i == 0 ? "_uid.%u" : "_uid_ses.%u", current_uid_shown(current->uid));
        found[i] = key_new(KEY_KEYRING, desc, current->uid, (uid_t_) -1,
                KEY_POS(KEY_ALL & ~KEY_SETATTR) | KEY_USR(KEY_ALL), err);
        if (found[i] == NULL)
            return NULL;
        found[i]->users = true;
        if (i == 1 && (*err = ring_link(found[1], found[0])) < 0)
            return NULL;
    }
    return found[session];
}

static struct key *own_ring(const char *desc, dword_t usr, int *err) {
    return key_new(KEY_KEYRING, desc, current->uid, current->gid, KEY_POS(KEY_ALL) | KEY_USR(usr), err);
}

// A session keyring of the calling thread's own.
static int session_new(void) {
    int err = 0;
    struct key *ring = own_ring("_ses", KEY_VIEW | KEY_READ, &err);
    if (ring == NULL)
        return err;
    key_put(current->keys.session);
    current->keys.session = ring;
    return 0;
}

// Linux changes a thread keyring's owner whenever the thread's fsuid or fsgid
// changes. Seen to when a key is next asked for, which nobody can tell apart.
static void keys_follow_ids(void) {
    struct task_keys *keys = &current->keys;
    if (keys->thread == NULL)
        return;
    if (keys->fsuid != current->fsuid)
        keys->thread->uid = keys->fsuid = current->fsuid;
    if (keys->fsgid != current->fsgid)
        keys->thread->gid = keys->fsgid = current->fsgid;
}

static void keys_enter(void) {
    lock(&keys_lock, 0);
    keys_sweep();
    keys_follow_ids();
}

enum key_check { CHECK_ALL, CHECK_NOTHING };

// Linux's lookup_user_key: a key by its number or a task's keyring by its
// special one, which `create` makes if it has none. Held, for key_put.
static int key_lookup(int id, bool create, unsigned need, enum key_check check, struct key **out, bool *possessed) {
    struct task_keys *keys = &current->keys;
    struct key *key = NULL;
    bool have = true;
    int err = 0;
    *out = NULL;
    switch (id) {
        case KEY_SPEC_THREAD:
            if (keys->thread == NULL && create) {
                if ((keys->thread = own_ring("_tid", KEY_VIEW, &err)) == NULL)
                    return err;
                keys->fsuid = current->fsuid;
                keys->fsgid = current->fsgid;
            }
            key = keys->thread;
            break;
        case KEY_SPEC_PROCESS:
            if (keys->process == NULL && create && (keys->process = own_ring("_pid", KEY_VIEW, &err)) == NULL)
                return err;
            key = keys->process;
            break;
        case KEY_SPEC_SESSION: {
            struct key *user = keys->session == NULL || create ? user_ring(true, &err) : NULL;
            if (err < 0)
                return err;
            if (create && (keys->session == NULL || keys->session == user)) {
                if ((err = session_new()) < 0)
                    return err;
            } else if (keys->session == NULL) {
                keys->session = key_hold(user);
            }
            key = keys->session;
            break;
        }
        case KEY_SPEC_USER:
        case KEY_SPEC_USER_SESSION:
            key = user_ring(id == KEY_SPEC_USER_SESSION, &err);
            if (key == NULL)
                return err;
            break;
        case KEY_SPEC_REQKEY_AUTH:
        case KEY_SPEC_REQUESTOR:
            return _ENOKEY;
        case KEY_SPEC_GROUP:
        default:
            if (id < 1)
                return _EINVAL;
            key = key_find(id);
            if (key == NULL)
                break;
            // With no session keyring, a user's own stands in for it.
            struct key *session = keys->session != NULL ? keys->session : user_ring(true, &err);
            have = (keys->thread != NULL && ring_reaches(keys->thread, key, 0)) ||
                (keys->process != NULL && ring_reaches(keys->process, key, 0)) ||
                (session != NULL && ring_reaches(session, key, 0));
    }
    if (key == NULL)
        return _ENOKEY;
    if (check == CHECK_ALL) {
        err = key_valid(key);
        if (err == 0 && !key_allows(key, have, need))
            err = _EACCES;
        if (err < 0)
            return err;
    }
    *out = key_hold(key);
    if (possessed != NULL)
        *possessed = have;
    return 0;
}

void keys_task_new(struct task *task, struct task *parent) {
    task->keys = (struct task_keys) {};
    if (parent == NULL)
        return;
    lock(&keys_lock, 0);
    task->keys.session = key_hold(parent->keys.session);
    task->keys.request_dest = parent->keys.request_dest;
    unlock(&keys_lock);
}

void keys_task_thread(struct task *task) {
    lock(&keys_lock, 0);
    task->keys.process = key_hold(current->keys.process);
    if (current->keys.thread != NULL) {
        int err;
        task->keys.thread = own_ring("_tid", KEY_VIEW, &err);
        task->keys.fsuid = current->fsuid;
        task->keys.fsgid = current->fsgid;
    }
    unlock(&keys_lock);
}

void keys_task_gone(struct task *task) {
    lock(&keys_lock, 0);
    key_put(task->keys.thread);
    key_put(task->keys.process);
    key_put(task->keys.session);
    task->keys = (struct task_keys) {};
    unlock(&keys_lock);
}

void keys_exec(void) {
    lock(&keys_lock, 0);
    key_put(current->keys.thread);
    key_put(current->keys.process);
    current->keys.thread = current->keys.process = NULL;
    unlock(&keys_lock);
}

void keys_user_ns_gone(struct user_namespace *ns) {
    lock(&keys_lock, 0);
    struct key *key;
again:
    list_for_each_entry(&keys_all, key, all) {
        if (key->ns != ns)
            continue;
        key->ns = (struct user_namespace *) &keys_all; // no namespace's
        if (key->users) {
            key->users = false;
            key_put(key);
            goto again;
        }
    }
    unlock(&keys_lock);
}

// ---------------------------------------------------------------- the calls

// A type's name. Linux's order: how long it is, then a leading dot.
static int read_type(guest_addr_t addr, char type[KEY_TYPE_MAX]) {
    int err = user_read_path(addr, type, KEY_TYPE_MAX);
    if (err < 0)
        return err == _ENAMETOOLONG ? _EINVAL : err;
    return type[0] == '\0' ? _EINVAL : type[0] == '.' ? _EPERM : 0;
}

static int find_type(const char *name) {
    for (int i = 0; i < 3; i++)
        if (strcmp(name, key_type_names[i]) == 0)
            return i;
    return -1;
}

// strndup_user, for free().
static int read_desc(guest_addr_t addr, char **desc) {
    *desc = malloc(KEY_DESC_MAX);
    if (*desc == NULL)
        return _ENOMEM;
    int err = user_read_path(addr, *desc, KEY_DESC_MAX);
    if (err == 0)
        return 0;
    free(*desc);
    *desc = NULL;
    return err == _ENAMETOOLONG ? _EINVAL : err;
}

static int read_payload(guest_addr_t addr, size_t len, char **data) {
    *data = NULL;
    if (len == 0)
        return 0;
    *data = malloc(len);
    if (*data == NULL)
        return _ENOMEM;
    if (user_read(addr, *data, len)) {
        free(*data);
        *data = NULL;
        return _EFAULT;
    }
    return 0;
}

// The key's contents are `data` now, which it takes.
static int key_fill(struct key *key, char **data, size_t len) {
    int err = key_reserve(key, len);
    if (err < 0)
        return err;
    if (key->data != NULL)
        memset(key->data, 0, key->len);
    free(key->data);
    key->data = *data;
    key->len = len;
    key->expiry = 0;
    *data = NULL;
    return 0;
}

static int add_key_locked(const char *type_name, const char *desc, char **data, size_t len, int ring_id) {
    struct key *ring;
    bool possessed;
    int err = key_lookup(ring_id, true, KEY_WRITE, CHECK_ALL, &ring, &possessed);
    if (err < 0)
        return err;
    int type = find_type(type_name), serial = 0;
    const char *colon = desc != NULL ? strchr(desc, ':') : NULL;
    struct key *key = NULL;
    if (type < 0)
        err = _ENODEV;
    else if (desc == NULL)
        err = _EINVAL;
    else if (ring->type != KEY_KEYRING)
        err = _ENOTDIR;
    else if (type == KEY_KEYRING ? len != 0 : len == 0 || len > KEY_USER_MAX)
        err = _EINVAL;
    else if (ring->restricted)
        err = _EPERM;
    if (err < 0)
        goto out;
    // One that is there already is given the new contents, and is the answer.
    int at = type != KEY_KEYRING ? ring_index(ring, (enum key_type) type, desc) : -1;
    if (at >= 0 && !ring->links[at]->revoked && !ring->links[at]->dead) {
        key = key_hold(ring->links[at]);
        err = key_allows(key, possessed, KEY_WRITE) ? key_fill(key, data, len) : _EACCES;
    } else if (type == KEY_LOGON && (colon == NULL || colon == desc)) {
        err = _EINVAL; // "service:name"
    } else {
        dword_t perm = KEY_POS(KEY_ALL & ~(type == KEY_LOGON ? KEY_READ : 0)) | KEY_USR(KEY_VIEW);
        key = key_new((enum key_type) type, desc, current->fsuid, current->fsgid, perm, &err);
        if (key != NULL && type != KEY_KEYRING)
            err = key_fill(key, data, len);
        if (key != NULL && err == 0)
            err = ring_link(ring, key);
    }
    if (err == 0)
        serial = key->serial;
    key_put(key);
out:
    key_put(ring);
    return err < 0 ? err : serial;
}

int_t sys_add_key_guest(guest_addr_t type_addr, guest_addr_t desc_addr, guest_addr_t payload, qword_t len, int_t ring_id) {
    STRACE("add_key(%#llx, %#llx, %#llx, %llu, %d)", (unsigned long long) type_addr,
           (unsigned long long) desc_addr, (unsigned long long) payload, (unsigned long long) len, ring_id);
    if (len > 1024 * 1024 - 1)
        return _EINVAL;
    char type[KEY_TYPE_MAX], *desc = NULL, *data = NULL;
    int err = read_type(type_addr, type);
    if (err < 0)
        return err;
    if (desc_addr != 0) {
        err = read_desc(desc_addr, &desc);
        if (err < 0)
            return err;
        if (desc[0] == '\0') {
            free(desc);
            desc = NULL;
        } else if (desc[0] == '.' && strcmp(type, "keyring") == 0) {
            free(desc);
            return _EPERM;
        }
    }
    err = read_payload(payload, (size_t) len, &data);
    if (err == 0) {
        keys_enter();
        err = add_key_locked(type, desc, &data, (size_t) len, ring_id);
        unlock(&keys_lock);
    }
    if (data != NULL)
        memset(data, 0, (size_t) len);
    free(data);
    free(desc);
    return err;
}

int_t sys_request_key_guest(guest_addr_t type_addr, guest_addr_t desc_addr, guest_addr_t callout_addr, int_t dest_id) {
    STRACE("request_key(%#llx, %#llx, %#llx, %d)", (unsigned long long) type_addr,
           (unsigned long long) desc_addr, (unsigned long long) callout_addr, dest_id);
    char type_name[KEY_TYPE_MAX], *desc, *callout = NULL;
    int err = read_type(type_addr, type_name);
    if (err < 0 || (err = read_desc(desc_addr, &desc)) < 0)
        return err;
    if (callout_addr != 0 && (err = read_desc(callout_addr, &callout)) < 0) {
        free(desc);
        return err;
    }
    free(callout);
    keys_enter();
    struct key *dest = NULL;
    if (dest_id != 0)
        err = key_lookup(dest_id, true, KEY_WRITE, CHECK_ALL, &dest, NULL);
    int type = find_type(type_name);
    if (err == 0 && type < 0)
        err = _ENOKEY;
    if (err == 0) {
        struct task_keys *keys = &current->keys;
        struct key *from[3] = {keys->thread, keys->process, keys->session}, *key = NULL;
        int ignored = 0, why = 0;
        if (from[2] == NULL)
            from[2] = user_ring(true, &ignored);
        for (int i = 0; i < 3 && key == NULL; i++)
            if (from[i] != NULL && key_allows(from[i], true, KEY_SEARCH))
                key = ring_search(from[i], (enum key_type) type, desc, true, 0, true, &why);
        if (key == NULL)
            // To ask user space for it Linux runs /sbin/request-key. Where that is
            // not installed, this is what comes of it.
            err = callout_addr != 0 ? _ENOENT : _ENOKEY;
        else if (dest != NULL && !key_allows(key, true, KEY_LINK))
            err = _EACCES;
        else if (dest == NULL || (err = ring_link(dest, key)) == 0)
            err = key->serial;
    }
    key_put(dest);
    unlock(&keys_lock);
    free(desc);
    return err;
}

static int keyctl_join_session(guest_addr_t name_addr) {
    char *name = NULL;
    int err = 0;
    if (name_addr != 0) {
        err = read_desc(name_addr, &name);
        if (err == 0 && name[0] == '.')
            err = _EPERM;
        if (err < 0) {
            free(name);
            return err;
        }
    }
    keys_enter();
    if (name == NULL) {
        err = session_new();
        if (err == 0)
            err = current->keys.session->serial;
    } else {
        // One of that name that may be searched, whoever made it.
        struct user_namespace *ns = current_user_ns();
        struct key *key, *ring = NULL;
        list_for_each_entry(&keys_all, key, all) {
            if (key->type == KEY_KEYRING && key->ns == ns && !key->revoked && !key->dead &&
                    strcmp(key->desc, name) == 0 && key_allows(key, false, KEY_SEARCH)) {
                ring = key_hold(key);
                break;
            }
        }
        if (ring == NULL)
            ring = own_ring(name, KEY_VIEW | KEY_READ | KEY_LINK, &err);
        if (ring != NULL && ring == current->keys.session) {
            key_put(ring);
            err = 0;
        } else if (ring != NULL) {
            key_put(current->keys.session);
            current->keys.session = ring;
            err = ring->serial;
        }
    }
    unlock(&keys_lock);
    free(name);
    return err;
}

// Linux's keyctl_session_to_parent: a session keyring made by a program a shell
// started becomes the shell's.
static int keyctl_session_to_parent(void) {
    complex_lockt(&pids_lock, 0);
    keys_enter();
    struct key *ring = NULL;
    int err = key_lookup(KEY_SPEC_SESSION, false, KEY_LINK, CHECK_ALL, &ring, NULL);
    struct task *leader = current->group->leader;
    struct task *parent = leader != NULL ? leader->parent : NULL;
    if (err == 0) {
        err = _EPERM;
        if (parent == NULL || parent->pid <= 1 || parent->mm == NULL || parent->exiting) {
            // no one to give it to
        } else if (parent->group->threads.next != parent->group->threads.prev) {
            // (it has other threads)
        } else if (parent->keys.session == ring) {
            err = 0;
        } else if (parent->uid == current->euid && parent->euid == current->euid && parent->suid == current->euid &&
                parent->gid == current->egid && parent->egid == current->egid && parent->sgid == current->egid &&
                (parent->keys.session == NULL || parent->keys.session->uid == current->euid) &&
                ring->uid == current->euid) {
            key_put(parent->keys.session);
            parent->keys.session = key_hold(ring);
            err = 0;
        }
        key_put(ring);
    }
    unlock(&keys_lock);
    unlock(&pids_lock);
    return err;
}

static int keyctl_describe(int id, guest_addr_t buf, qword_t size) {
    struct key *key;
    keys_enter();
    int err = key_lookup(id, false, KEY_VIEW, CHECK_ALL, &key, NULL);
    if (err < 0) {
        unlock(&keys_lock);
        return err;
    }
    size_t room = strlen(key->desc) + 80;
    char *text = malloc(room);
    if (text != NULL)
        snprintf(text, room, "%s;%d;%d;%08x;%s", key_type_names[key->type], current_uid_shown(key->uid),
                current_gid_shown(key->gid), key->perm, key->desc);
    key_put(key);
    unlock(&keys_lock);
    if (text == NULL)
        return _ENOMEM;
    size_t len = strlen(text) + 1;
    if (buf != 0 && size >= len && user_write(buf, text, len))
        err = _EFAULT;
    free(text);
    return err < 0 ? err : (int) len;
}

static int keyctl_read(int id, guest_addr_t buf, qword_t size) {
    struct key *key;
    bool possessed;
    keys_enter();
    int err = key_lookup(id, false, 0, CHECK_NOTHING, &key, &possessed);
    if (err < 0) {
        unlock(&keys_lock);
        return err;
    }
    char *data = NULL;
    size_t len = key->type == KEY_KEYRING ? key->count * sizeof(int) : key->len;
    // What may be found may be read.
    if (!key_allows(key, false, KEY_READ) && !possessed)
        err = _EACCES;
    else if (key->type == KEY_LOGON)
        err = _EOPNOTSUPP;
    else if ((err = key_valid(key)) == 0 && buf != 0 && size != 0 && len != 0) {
        if (key->type == KEY_KEYRING && size % sizeof(int) != 0)
            err = _EINVAL;
        else if (size >= len && (data = malloc(len)) == NULL)
            err = _ENOMEM;
    }
    if (data != NULL && key->type != KEY_KEYRING)
        memcpy(data, key->data, len);
    for (unsigned i = 0; data != NULL && key->type == KEY_KEYRING && i < key->count; i++)
        memcpy(data + i * sizeof(int), &key->links[i]->serial, sizeof(int));
    key_put(key);
    unlock(&keys_lock);
    if (data != NULL) {
        if (user_write(buf, data, len))
            err = _EFAULT;
        memset(data, 0, len);
        free(data);
    }
    return err < 0 ? err : (int) len;
}

static int keyctl_update(int id, guest_addr_t payload, qword_t len) {
    if (len > PAGE_SIZE)
        return _EINVAL;
    char *data;
    int err = read_payload(payload, (size_t) len, &data);
    if (err < 0)
        return err;
    struct key *key;
    keys_enter();
    err = key_lookup(id, false, KEY_WRITE, CHECK_ALL, &key, NULL);
    if (err == 0) {
        err = key->type == KEY_KEYRING ? _EOPNOTSUPP : len == 0 ? _EINVAL : key_fill(key, &data, (size_t) len);
        key_put(key);
    }
    unlock(&keys_lock);
    if (data != NULL)
        memset(data, 0, (size_t) len);
    free(data);
    return err;
}

static int keyctl_search(int ring_id, guest_addr_t type_addr, guest_addr_t desc_addr, int dest_id) {
    char type_name[KEY_TYPE_MAX], *desc;
    int err = read_type(type_addr, type_name);
    if (err < 0 || (err = read_desc(desc_addr, &desc)) < 0)
        return err;
    struct key *ring = NULL, *dest = NULL;
    bool possessed = false;
    keys_enter();
    err = key_lookup(ring_id, false, KEY_SEARCH, CHECK_ALL, &ring, &possessed);
    if (err == 0 && dest_id != 0)
        err = key_lookup(dest_id, true, KEY_WRITE, CHECK_ALL, &dest, NULL);
    int type = find_type(type_name);
    if (err == 0 && type < 0)
        err = _ENOKEY;
    if (err == 0 && ring->type != KEY_KEYRING)
        err = _ENOTDIR;
    if (err == 0) {
        int why = _ENOKEY;
        struct key *key = ring_search(ring, (enum key_type) type, desc, possessed, 0, false, &why);
        if (key == NULL)
            err = why;
        else if (dest != NULL && !key_allows(key, possessed, KEY_LINK))
            err = _EACCES;
        else if (dest == NULL || (err = ring_link(dest, key)) == 0)
            err = key->serial;
    }
    key_put(ring);
    key_put(dest);
    unlock(&keys_lock);
    free(desc);
    return err;
}

static int keyctl_chown_locked(int id, uid_t_ user, uid_t_ group) {
    struct key *key;
    if (user == (uid_t_) -1 && group == (uid_t_) -1)
        return 0;
    uid_t_ uid = user == (uid_t_) -1 ? user : current_make_kuid(user);
    uid_t_ gid = group == (uid_t_) -1 ? group : current_make_kgid(group);
    if ((user != (uid_t_) -1 && uid == USER_NS_INVALID_ID) || (group != (uid_t_) -1 && gid == USER_NS_INVALID_ID))
        return _EINVAL;
    int err = key_lookup(id, true, KEY_SETATTR, CHECK_ALL, &key, NULL);
    if (err < 0)
        return err;
    if (((user != (uid_t_) -1 && uid != key->uid) ||
            (group != (uid_t_) -1 && gid != key->gid && !current_in_group(gid))) &&
            !ns_capable(NULL, CAP_SYS_ADMIN_))
        err = _EACCES;
    if (err == 0 && user != (uid_t_) -1 && uid != key->uid) {
        err = key_charge(uid, 1, key->quota);
        if (err == 0) {
            key_uncharge(key);
            key->uid = key->charged = uid;
        }
    }
    if (err == 0 && group != (uid_t_) -1)
        key->gid = gid;
    key_put(key);
    return err;
}

static int keyctl_link_locked(int id, int ring_id) {
    struct key *ring, *key;
    int err = key_lookup(ring_id, true, KEY_WRITE, CHECK_ALL, &ring, NULL);
    if (err < 0)
        return err;
    err = key_lookup(id, true, KEY_LINK, CHECK_ALL, &key, NULL);
    if (err == 0) {
        err = ring_link(ring, key);
        key_put(key);
    }
    key_put(ring);
    return err;
}

static int ring_find_key(const struct key *ring, const struct key *key) {
    for (unsigned i = 0; i < ring->count; i++)
        if (ring->links[i] == key)
            return (int) i;
    return -1;
}

static int keyctl_unlink_locked(int id, int ring_id) {
    struct key *ring, *key;
    int err = key_lookup(ring_id, false, KEY_WRITE, CHECK_ALL, &ring, NULL);
    if (err < 0)
        return err;
    // Whatever has become of it, it can be taken out.
    err = key_lookup(id, false, 0, CHECK_NOTHING, &key, NULL);
    if (err == 0) {
        int at = ring->type == KEY_KEYRING ? ring_find_key(ring, key) : 0;
        if (ring->type != KEY_KEYRING)
            err = _ENOTDIR;
        else if (at < 0)
            err = _ENOENT;
        else
            ring_drop(ring, (unsigned) at);
        key_put(key);
    }
    key_put(ring);
    return err;
}

#define KEYCTL_MOVE_EXCL_ 1
static int keyctl_move_locked(int id, int from_id, int to_id, dword_t flags) {
    struct key *key = NULL, *from = NULL, *to = NULL;
    if (flags & ~KEYCTL_MOVE_EXCL_)
        return _EINVAL;
    int err = key_lookup(id, true, KEY_LINK, CHECK_ALL, &key, NULL);
    if (err == 0)
        err = key_lookup(from_id, false, KEY_WRITE, CHECK_ALL, &from, NULL);
    if (err == 0)
        err = key_lookup(to_id, true, KEY_WRITE, CHECK_ALL, &to, NULL);
    if (err == 0 && from != to) {
        int at = from->type == KEY_KEYRING ? ring_find_key(from, key) : -1;
        if (from->type != KEY_KEYRING || to->type != KEY_KEYRING)
            err = _ENOTDIR;
        else if (at < 0)
            err = _ENOENT;
        else if ((flags & KEYCTL_MOVE_EXCL_) && ring_index(to, key->type, key->desc) >= 0)
            err = _EEXIST;
        else if ((err = ring_link(to, key)) == 0)
            ring_drop(from, (unsigned) ring_find_key(from, key));
    }
    key_put(key);
    key_put(from);
    key_put(to);
    return err;
}

static int keyctl_request_dest_locked(int dest) {
    int was = current->keys.request_dest;
    if (dest == -1)
        return was;
    if (dest < 0 || dest > 7 || dest == 6)
        return _EINVAL;
    if (dest == 1 || dest == 2) {
        struct key *ring;
        int err = key_lookup(-dest, true, 0, CHECK_NOTHING, &ring, NULL);
        if (err < 0)
            return err;
        key_put(ring);
    }
    current->keys.request_dest = dest;
    return was;
}

static int keyctl_restrict(int id, guest_addr_t type_addr, guest_addr_t rule_addr) {
    char type[KEY_TYPE_MAX], *rule = NULL;
    int err = 0;
    if ((type_addr != 0) != (rule_addr != 0))
        err = _EINVAL;
    else if (type_addr != 0 && (err = read_type(type_addr, type)) == 0)
        err = read_desc(rule_addr, &rule);
    free(rule);
    struct key *ring;
    keys_enter();
    int found = key_lookup(id, false, KEY_SETATTR, CHECK_ALL, &ring, NULL);
    if (found < 0) {
        err = found;
    } else {
        if (err == 0 && ring->type != KEY_KEYRING)
            err = _ENOTDIR;
        else if (err == 0 && type_addr != 0)
            err = find_type(type) < 0 ? _ENOKEY : _ENOENT; // none of these has rules
        else if (err == 0 && ring->restricted)
            err = _EEXIST;
        else if (err == 0)
            ring->restricted = true;
        key_put(ring);
    }
    unlock(&keys_lock);
    return err;
}

enum { KEYCTL_GET_KEYRING_ID_, KEYCTL_JOIN_SESSION_KEYRING_, KEYCTL_UPDATE_, KEYCTL_REVOKE_, KEYCTL_CHOWN_,
    KEYCTL_SETPERM_, KEYCTL_DESCRIBE_, KEYCTL_CLEAR_, KEYCTL_LINK_, KEYCTL_UNLINK_, KEYCTL_SEARCH_, KEYCTL_READ_,
    KEYCTL_INSTANTIATE_, KEYCTL_NEGATE_, KEYCTL_SET_REQKEY_KEYRING_, KEYCTL_SET_TIMEOUT_, KEYCTL_ASSUME_AUTHORITY_,
    KEYCTL_GET_SECURITY_, KEYCTL_SESSION_TO_PARENT_, KEYCTL_REJECT_, KEYCTL_INSTANTIATE_IOV_, KEYCTL_INVALIDATE_,
    KEYCTL_RESTRICT_KEYRING_ = 29, KEYCTL_MOVE_, KEYCTL_CAPABILITIES_ };

int_t sys_keyctl_guest(dword_t cmd, guest_addr_t arg2, guest_addr_t arg3, guest_addr_t arg4, guest_addr_t arg5) {
    STRACE("keyctl(%u, %#llx, %#llx, %#llx, %#llx)", cmd, (unsigned long long) arg2, (unsigned long long) arg3,
           (unsigned long long) arg4, (unsigned long long) arg5);
    int id = (int) arg2, err;
    struct key *key;
    // Those that read or write the caller's memory lock for themselves.
    switch (cmd) {
        case KEYCTL_JOIN_SESSION_KEYRING_:
            return keyctl_join_session(arg2);
        case KEYCTL_UPDATE_:
            return keyctl_update(id, arg3, arg4);
        case KEYCTL_DESCRIBE_:
            return keyctl_describe(id, arg3, arg4);
        case KEYCTL_SEARCH_:
            return keyctl_search(id, arg3, arg4, (int) arg5);
        case KEYCTL_READ_:
            return keyctl_read(id, arg3, arg4);
        case KEYCTL_SESSION_TO_PARENT_:
            return keyctl_session_to_parent();
        case KEYCTL_RESTRICT_KEYRING_:
            return keyctl_restrict(id, arg3, arg4);
        case KEYCTL_GET_SECURITY_:
            // No security module labels it: an empty string.
            keys_enter();
            err = key_lookup(id, false, KEY_VIEW, CHECK_ALL, &key, NULL);
            if (err == 0)
                key_put(key);
            unlock(&keys_lock);
            if (err == 0 && arg3 != 0 && arg4 > 0 && user_write(arg3, "", 1))
                err = _EFAULT;
            return err < 0 ? err : 1;
        case KEYCTL_CAPABILITIES_: {
            // Invalidating, restricting and moving; and names of keyrings are each
            // user namespace's own.
            static const byte_t able[2] = {0x01 | 0x20 | 0x40 | 0x80, 0x01};
            if (arg3 > 0 && user_write(arg2, able, arg3 < 2 ? 1 : 2))
                return _EFAULT;
            byte_t none[64] = {0};
            for (qword_t at = 2; at < arg3; at += sizeof(none))
                if (user_write(arg2 + at, none, arg3 - at < sizeof(none) ? (size_t) (arg3 - at) : sizeof(none)))
                    return _EFAULT;
            return sizeof(able);
        }
        // A key is made this way by a /sbin/request-key, and there is none.
        case KEYCTL_INSTANTIATE_: case KEYCTL_NEGATE_: case KEYCTL_REJECT_: case KEYCTL_INSTANTIATE_IOV_:
            return _EPERM;
        case KEYCTL_ASSUME_AUTHORITY_:
            return id < 0 ? _EINVAL : id == 0 ? 0 : _ENOKEY;
    }

    keys_enter();
    key = NULL;
    switch (cmd) {
        case KEYCTL_GET_KEYRING_ID_:
            err = key_lookup(id, (int) arg3 != 0, KEY_SEARCH, CHECK_ALL, &key, NULL);
            if (err == 0)
                err = key->serial;
            break;
        case KEYCTL_REVOKE_:
            err = key_lookup(id, false, KEY_WRITE, CHECK_ALL, &key, NULL);
            if (err == _EACCES)
                err = key_lookup(id, false, KEY_SETATTR, CHECK_ALL, &key, NULL);
            if (err < 0)
                break;
            key->revoked = true;
            key->revoked_at = keys_now();
            key_ends_at(key->revoked_at);
            ring_clear(key);
            if (key->data != NULL)
                memset(key->data, 0, key->len);
            free(key->data);
            key->data = NULL;
            key->len = 0;
            key_reserve(key, 0);
            break;
        case KEYCTL_CHOWN_:
            err = keyctl_chown_locked(id, (uid_t_) arg3, (uid_t_) arg4);
            break;
        case KEYCTL_SETPERM_:
            if ((dword_t) arg3 & ~(dword_t) 0x3f3f3f3f) {
                err = _EINVAL;
                break;
            }
            err = key_lookup(id, true, KEY_SETATTR, CHECK_ALL, &key, NULL);
            if (err == 0 && key->uid != current->fsuid && !ns_capable(NULL, CAP_SYS_ADMIN_))
                err = _EACCES;
            if (err == 0)
                key->perm = (dword_t) arg3;
            break;
        case KEYCTL_CLEAR_:
            err = key_lookup(id, true, KEY_WRITE, CHECK_ALL, &key, NULL);
            if (err == 0 && key->type != KEY_KEYRING)
                err = _ENOTDIR;
            if (err == 0)
                ring_clear(key);
            break;
        case KEYCTL_LINK_:
            err = keyctl_link_locked(id, (int) arg3);
            break;
        case KEYCTL_UNLINK_:
            err = keyctl_unlink_locked(id, (int) arg3);
            break;
        case KEYCTL_SET_REQKEY_KEYRING_:
            err = keyctl_request_dest_locked(id);
            break;
        case KEYCTL_SET_TIMEOUT_:
            err = key_lookup(id, true, KEY_SETATTR, CHECK_ALL, &key, NULL);
            if (err == 0) {
                key->expiry = (dword_t) arg3 == 0 ? 0 : keys_now() + (dword_t) arg3;
                if (key->expiry != 0)
                    key_ends_at(key->expiry);
            }
            break;
        case KEYCTL_INVALIDATE_:
            err = key_lookup(id, false, KEY_SEARCH, CHECK_ALL, &key, NULL);
            if (err == 0) {
                key->dead = true;
                key_unlink_all(key);
            }
            break;
        case KEYCTL_MOVE_:
            err = keyctl_move_locked(id, (int) arg3, (int) arg4, (dword_t) arg5);
            break;
        // Persistent keyrings, Diffie-Hellman, public keys, watches.
        default:
            err = _EOPNOTSUPP;
    }
    key_put(key);
    unlock(&keys_lock);
    return err;
}

int_t sys_add_key(addr_t type, addr_t desc, addr_t payload, dword_t len, int_t ring) {
    return sys_add_key_guest(type, desc, payload, len, ring);
}
int_t sys_request_key(addr_t type, addr_t desc, addr_t callout, int_t dest) {
    return sys_request_key_guest(type, desc, callout, dest);
}
int_t sys_keyctl(dword_t cmd, dword_t arg2, dword_t arg3, dword_t arg4, dword_t arg5) {
    return sys_keyctl_guest(cmd, arg2, arg3, arg4, arg5);
}

// ---------------------------------------------------------------- /proc

void keys_show(struct proc_data *buf) {
    keys_enter();
    struct task_keys *keys = &current->keys;
    int64_t now = keys_now();
    struct key *key;
    list_for_each_entry(&keys_all, key, all) {
        bool have = (keys->thread != NULL && ring_reaches(keys->thread, key, 0)) ||
            (keys->process != NULL && ring_reaches(keys->process, key, 0)) ||
            (keys->session != NULL && ring_reaches(keys->session, key, 0));
        if (!key_allows(key, have, KEY_VIEW) || user_ns_from_kuid(current_user_ns(), key->uid) == USER_NS_INVALID_ID)
            continue;
        char left[16] = "perm";
        int64_t t = key->expiry - now;
        if (key->expiry != 0 && t <= 0)
            strcpy(left, "expd");
        else if (key->expiry != 0)
            snprintf(left, sizeof(left), "%u%c",
                    (unsigned) (t < 60 ? t : t < 3600 ? t / 60 : t < 86400 ? t / 3600 : t < 604800 ? t / 86400 : t / 604800),
                    t < 60 ? 's' : t < 3600 ? 'm' : t < 86400 ? 'h' : t < 604800 ? 'd' : 'w');
        proc_printf(buf, "%08x I%c-Q--%c %5u %4s %08x %5d %5d %-9.9s %s: ", key->serial, key->revoked ? 'R' : '-',
                key->dead ? 'i' : '-', key->refs, left, key->perm, current_uid_shown(key->uid),
                current_gid_shown(key->gid), key_type_names[key->type], key->desc);
        if (key->type == KEY_KEYRING && key->count == 0)
            proc_printf(buf, "empty\n");
        else
            proc_printf(buf, "%zu\n", key->type == KEY_KEYRING ? key->count : key->len);
    }
    unlock(&keys_lock);
}

void keys_show_users(struct proc_data *buf) {
    keys_enter();
    struct key_user *user;
    list_for_each_entry(&key_users, user, list) {
        uid_t_ shown = user_ns_from_kuid(current_user_ns(), user->uid);
        if (shown == USER_NS_INVALID_ID)
            continue;
        bool root = user->uid == 0;
        proc_printf(buf, "%5u: %5u %u/%u %u/%u %zu/%u\n", shown, user->keys + 1, user->keys, user->keys,
                user->keys, keys_limits[root ? KEYS_ROOT_MAXKEYS : KEYS_MAXKEYS],
                user->bytes, keys_limits[root ? KEYS_ROOT_MAXBYTES : KEYS_MAXBYTES]);
    }
    unlock(&keys_lock);
}

// ---------------------------------------------------------------- saved sessions

struct key_ckpt {
    int32_t serial;
    uint32_t type, uid, gid, perm;
    uint32_t revoked, dead, users, restricted;
    int64_t expiry, revoked_at;
    uint32_t desc_len, len, count, reserved;
    uint64_t ns;    // the user namespace's number
    // then the description, the contents, the numbers of a keyring's keys
};
struct key_task_ckpt {
    uint32_t pid;
    int32_t thread, process, session, request_dest;
    uint32_t fsuid, fsgid;
};

static int key_serial(const struct key *key) {
    return key != NULL ? key->serial : 0;
}

// A key made in a user namespace that is gone, or does not go with the session, is of no
// use to anybody in it.
static bool key_is_saved(const struct key *key, uint64_t *ns) {
    return ckpt_ns_user_saved(key->ns, ns);
}

int keys_ckpt_save(struct task *const *tasks, unsigned count, char **data, size_t *size) {
    struct ckpt_blob blob = {0};
    lock(&keys_lock, 0);
    keys_sweep();
    uint32_t keys = 0, with = 0;
    uint64_t ns;
    struct key *key;
    list_for_each_entry(&keys_all, key, all)
        keys += key_is_saved(key, &ns);
    ckpt_blob_put(&blob, &keys, sizeof(keys));
    list_for_each_entry(&keys_all, key, all) {
        if (!key_is_saved(key, &ns))
            continue;
        uint32_t links = 0;
        uint64_t link_ns;
        for (unsigned i = 0; i < key->count; i++)
            links += key_is_saved(key->links[i], &link_ns);
        struct key_ckpt k = {
            .ns = ns,
            .serial = key->serial, .type = key->type, .uid = key->uid, .gid = key->gid, .perm = key->perm,
            .revoked = key->revoked, .dead = key->dead, .users = key->users, .restricted = key->restricted,
            .expiry = key->expiry, .revoked_at = key->revoked_at,
            .desc_len = (uint32_t) strlen(key->desc), .len = (uint32_t) key->len, .count = links,
        };
        ckpt_blob_put(&blob, &k, sizeof(k));
        ckpt_blob_put(&blob, key->desc, k.desc_len);
        ckpt_blob_put(&blob, key->data, k.len);
        for (unsigned i = 0; i < key->count; i++)
            if (key_is_saved(key->links[i], &link_ns))
                ckpt_blob_put(&blob, &key->links[i]->serial, sizeof(int32_t));
    }
    for (unsigned i = 0; i < count; i++)
        with += tasks[i]->keys.thread != NULL || tasks[i]->keys.process != NULL || tasks[i]->keys.session != NULL;
    ckpt_blob_put(&blob, &with, sizeof(with));
    for (unsigned i = 0; i < count; i++) {
        const struct task_keys *t = &tasks[i]->keys;
        if (t->thread == NULL && t->process == NULL && t->session == NULL)
            continue;
        struct key_task_ckpt k = {(uint32_t) tasks[i]->pid, key_serial(t->thread), key_serial(t->process),
            key_serial(t->session), t->request_dest, t->fsuid, t->fsgid};
        ckpt_blob_put(&blob, &k, sizeof(k));
    }
    unlock(&keys_lock);
    if (blob.failed) {
        free(blob.buf);
        return _ENOMEM;
    }
    *data = blob.buf;
    *size = blob.len;
    return 0;
}

// Held, or NULL: it had none, or one that was not saved.
static struct key *key_found(int32_t serial) {
    struct key *key = serial != 0 ? key_find(serial) : NULL;
    return key != NULL ? key_hold(key) : NULL;
}

// One key, its links still numbers, in `links`.
static int key_from_ckpt(struct ckpt_blob_rd *r, int32_t **links, struct key **made) {
    struct key_ckpt k;
    void *ns;
    ckpt_blob_get(r, &k, sizeof(k));
    if (r->bad || k.serial < 1 || k.type > KEY_LOGON || k.desc_len == 0 || k.desc_len >= KEY_DESC_MAX ||
            k.len > KEY_USER_MAX || !ckpt_ns_find(CLONE_NEWUSER_, k.ns, &ns) || k.count > r->left / sizeof(int32_t) ||
            k.desc_len + k.len + k.count * sizeof(int32_t) > r->left)
        return _EINVAL;
    struct key *key = calloc(1, sizeof(*key));
    if (key == NULL)
        return _ENOMEM;
    key->desc = calloc(1, k.desc_len + 1);
    key->data = k.len > 0 ? malloc(k.len) : NULL;
    key->links = calloc(k.count + 1, sizeof(*key->links));
    *links = calloc(k.count + 1, sizeof(**links));
    struct key_user *user = key_user_of(k.uid);
    if (key->desc == NULL || (k.len > 0 && key->data == NULL) || key->links == NULL || *links == NULL || user == NULL) {
        free(key->desc);
        free(key->data);
        free(key->links);
        free(key);
        return _ENOMEM;
    }
    ckpt_blob_get(r, key->desc, k.desc_len);
    if (k.len > 0)
        ckpt_blob_get(r, key->data, k.len);
    ckpt_blob_get(r, *links, k.count * sizeof(int32_t));
    key->ns = ns;
    key->serial = k.serial;
    key->type = (enum key_type) k.type;
    key->uid = key->charged = k.uid;
    key->gid = k.gid;
    key->perm = k.perm;
    key->revoked = k.revoked != 0;
    key->dead = k.dead != 0;
    key->users = k.users != 0;
    key->restricted = k.restricted != 0;
    key->expiry = k.expiry;
    key->revoked_at = k.revoked_at;
    key->len = k.len;
    key->room = k.count + 1;
    key->refs = 1; // until everything is linked, and then only if a user's own
    key->quota = strlen(key->desc) + 1 + k.len + k.count * KEY_LINK_QUOTA;
    user->keys++;
    user->bytes += key->quota;
    key_enter(key);
    *made = key;
    key_ends_at(key->revoked ? key->revoked_at : key->expiry != 0 ? key->expiry : INT64_MAX / 2);
    return 0;
}

int keys_ckpt_restore(const char *data, size_t size, struct task *(*task_of)(void *ctx, uint32_t pid), void *ctx) {
    struct ckpt_blob_rd r = {.p = data, .left = size};
    uint32_t count, with;
    ckpt_blob_get(&r, &count, sizeof(count));
    if (r.bad || count > size / sizeof(struct key_ckpt))
        return _EINVAL;
    int32_t **links = calloc((size_t) count + 1, sizeof(*links));
    unsigned *n_links = calloc((size_t) count + 1, sizeof(*n_links));
    struct key **made = calloc((size_t) count + 1, sizeof(*made));
    int err = links == NULL || n_links == NULL || made == NULL ? _ENOMEM : 0;
    lock(&keys_lock, 0);
    uint32_t got = 0;
    // What this boot made of its own has no one to use it by now but tasks that
    // are about to have the saved ones; a number both have is the saved one's.
    for (; err == 0 && got < count; got++) {
        const char *at = r.p;
        struct key_ckpt k;
        if (r.left >= sizeof(k))
            memcpy(&k, at, sizeof(k));
        struct key *same = r.left >= sizeof(k) ? key_find(k.serial) : NULL;
        if (same != NULL) {
            list_remove(&same->all);
            int serial = same->serial;
            do {
                serial = serial == INT32_MAX ? 3 : serial + 1;
            } while (key_find(serial) != NULL);
            same->serial = serial;
            key_enter(same);
        }
        err = key_from_ckpt(&r, &links[got], &made[got]);
        if (err == 0)
            n_links[got] = k.count;
    }
    for (uint32_t i = 0; err == 0 && i < count; i++) {
        for (unsigned j = 0; err == 0 && j < n_links[i]; j++) {
            struct key *key = key_find(links[i][j]);
            if (key == NULL || made[i]->type != KEY_KEYRING || ring_cycle(key, made[i], 0) < 0)
                err = _EINVAL;
            else
                made[i]->links[made[i]->count++] = key_hold(key);
        }
    }
    ckpt_blob_get(&r, &with, sizeof(with));
    for (uint32_t i = 0; err == 0 && i < with; i++) {
        struct key_task_ckpt t;
        ckpt_blob_get(&r, &t, sizeof(t));
        struct task *task = r.bad ? NULL : task_of(ctx, t.pid);
        if (r.bad)
            err = _EINVAL;
        if (task == NULL)
            continue;
        struct task_keys was = task->keys;
        task->keys = (struct task_keys) {
            .thread = key_found(t.thread),
            .process = key_found(t.process),
            .session = key_found(t.session),
            .request_dest = t.request_dest, .fsuid = t.fsuid, .fsgid = t.fsgid,
        };
        key_put(was.thread);
        key_put(was.process);
        key_put(was.session);
    }
    // A user's own keyrings that this boot had made already give way.
    for (uint32_t i = 0; i < got; i++) {
        if (made[i] == NULL)
            continue;
        struct key *key;
        list_for_each_entry(&keys_all, key, all) {
            if (made[i]->users && key != made[i] && key->users && key->ns == made[i]->ns && key->uid == made[i]->uid &&
                    strcmp(key->desc, made[i]->desc) == 0) {
                key->users = false;
                key_put(key);
                break;
            }
        }
    }
    // Held by what holds them from here. On an error, by nothing.
    for (uint32_t i = 0; i < got; i++) {
        if (made[i] != NULL && (err < 0 || !made[i]->users)) {
            made[i]->users = false;
            key_put(made[i]);
        }
    }
    unlock(&keys_lock);
    for (uint32_t i = 0; links != NULL && i < count; i++)
        free(links[i]);
    free(links);
    free(n_links);
    free(made);
    return err;
}
