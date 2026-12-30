// Part of kernel/checkpoint.c, which #includes it here: the mounts a session
// had besides its tmpfses, saved and put back.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.
//
// Without them a session that had prepared a root of its own -- /proc, /sys
// and /dev bound into a directory, and programs run there with chroot -- came
// back with those directories empty.

struct ckpt_mount {
    uint32_t kind;  // enum mount_saved_kind
    int32_t flags;
    int32_t shared, master, unbindable;
    int32_t locked, locked_flags, covered_by;
    int32_t id, origin, on, over;
    uint32_t parked, nstype;
    uint64_t ns, sb_user_ns;
    uint32_t len[MOUNT_SAVED_STRINGS];
};

#define CKPT_MAX_MOUNTS 16384 // records: up to two for a mount

// How long a restore waits for a filesystem the boot mounts in the background
// (/AOK/roots/<name>) and the session was using. They take milliseconds each;
// this is what is left when one is never going to come.
#define CKPT_MOUNT_WAIT_MS 5000

static int ckpt_mounts_save(struct ckpt_writer *w, uint32_t *n_out) {
    struct mount_saved *saved;
    size_t count;
    int err = mounts_saved(&saved, &count);
    if (err < 0)
        return err;
    if (count > CKPT_MAX_MOUNTS)
        err = _E2BIG;
    for (size_t i = 0; i < count && err == 0; i++) {
        struct ckpt_mount m = {.kind = saved[i].kind, .flags = saved[i].flags, .shared = saved[i].shared,
            .master = saved[i].master, .unbindable = saved[i].unbindable,
            .locked = saved[i].locked, .locked_flags = saved[i].locked_flags, .covered_by = saved[i].covered_by,
            .id = saved[i].id, .origin = saved[i].origin, .on = saved[i].on, .over = saved[i].over,
            .parked = saved[i].parked, .nstype = saved[i].nstype, .ns = saved[i].ns,
            .sb_user_ns = saved[i].sb_user_ns};
        for (unsigned s = 0; s < MOUNT_SAVED_STRINGS; s++)
            m.len[s] = (uint32_t) strlen(saved[i].str[s]);
        wr(w, &m, sizeof(m));
        for (unsigned s = 0; s < MOUNT_SAVED_STRINGS; s++)
            wr(w, saved[i].str[s], m.len[s]);
        CKPT_TRACE("mount %s (%s, kind %u)\n", saved[i].str[MOUNT_SAVED_POINT],
                   saved[i].str[MOUNT_SAVED_TYPE], saved[i].kind);
    }
    mounts_saved_free(saved, count);
    *n_out = (uint32_t) count;
    return err;
}

struct ckpt_mounts {
    struct mount_saved *saved;
    size_t count;
};

static int ckpt_mounts_read(FILE *f, uint32_t n, struct ckpt_mounts *mounts) {
    if (n > CKPT_MAX_MOUNTS)
        return _EINVAL;
    mounts->saved = calloc((size_t) n + 1, sizeof(*mounts->saved));
    if (mounts->saved == NULL)
        return _ENOMEM;
    for (uint32_t i = 0; i < n; i++) {
        struct ckpt_mount m;
        int err = rd(f, &m, sizeof(m));
        if (err < 0)
            return err;
        struct mount_saved *s = &mounts->saved[mounts->count++];
        s->kind = m.kind;
        s->flags = m.flags;
        s->shared = m.shared;
        s->master = m.master;
        s->unbindable = m.unbindable;
        s->locked = m.locked;
        s->locked_flags = m.locked_flags;
        s->covered_by = m.covered_by;
        s->id = m.id;
        s->origin = m.origin;
        s->on = m.on;
        s->over = m.over;
        s->parked = m.parked;
        s->nstype = m.nstype;
        s->ns = m.ns;
        s->sb_user_ns = m.sb_user_ns;
        for (unsigned j = 0; j < MOUNT_SAVED_STRINGS; j++) {
            if (m.len[j] > MAX_PATH)
                return _EINVAL;
            if ((s->str[j] = calloc(1, (size_t) m.len[j] + 1)) == NULL)
                return _ENOMEM;
            if ((err = rd(f, s->str[j], m.len[j])) < 0)
                return err;
        }
        mount_staging_taken(s->str[MOUNT_SAVED_POINT]);
    }
    return 0;
}

// The mounts this restore made, so one that fails later can take them down
// again (ckpt_restore_unwind). Ones that were already there are not listed:
// they were this boot's, not the image's.
static char **ckpt_restore_mounted;
static unsigned ckpt_restore_mounted_n, ckpt_restore_mounted_cap;

static void ckpt_restore_mounted_add(const char *point) {
    if (ckpt_restore_mounted_n == ckpt_restore_mounted_cap) {
        unsigned cap = ckpt_restore_mounted_cap == 0 ? 32 : ckpt_restore_mounted_cap * 2;
        char **grown = realloc(ckpt_restore_mounted, cap * sizeof(*grown));
        if (grown == NULL)
            return;
        ckpt_restore_mounted = grown;
        ckpt_restore_mounted_cap = cap;
    }
    char *copy = strdup(point);
    if (copy != NULL)
        ckpt_restore_mounted[ckpt_restore_mounted_n++] = copy;
}

static void ckpt_mounts_await(const struct ckpt_mounts *mounts) {
    int waited = 0;
    for (size_t i = 0; i < mounts->count; i++) {
        const char *point = mounts->saved[i].str[MOUNT_SAVED_POINT];
        if (mounts->saved[i].kind != MOUNT_SAVED_AWAIT)
            continue;
        while (!mount_exists_at_point(point) && waited < CKPT_MOUNT_WAIT_MS) {
            usleep(10 * 1000);
            waited += 10;
        }
        if (!mount_exists_at_point(point))
            printk("WARNING: checkpoint: the session was using %s, which is not mounted now\n", point);
    }
    if (waited > 0)
        printk("checkpoint: waited %d ms for the boot's mounts\n", waited);
}

// Is the mount with this ID still to be made? One of the boot's own is there or is not.
static bool ckpt_mount_to_come(const struct ckpt_mounts *mounts, int id) {
    if (id == 0 || mount_put_back_there(id))
        return false;
    for (size_t i = 0; i < mounts->count; i++) {
        const struct mount_saved *s = &mounts->saved[i];
        if (s->id == id && s->kind != MOUNT_SAVED_AWAIT && (s->kind != MOUNT_SAVED_STATE ||
                    (s->origin == 0 && strcmp(s->str[MOUNT_SAVED_TYPE], tmpfs.name) == 0)))
            return true;
    }
    return false;
}

// Before each tmpfs, so one mounted inside a bind lands in it, and after them for
// whatever shows part of a tmpfs or is in one. A mount waits for what it is on, over
// and shows, till the last time, which also says what could not be made.
static bool ckpt_mount_of_tty(const struct mount_saved *s) {
    return s->kind == MOUNT_SAVED_BIND && strcmp(s->str[MOUNT_SAVED_TYPE], devptsfs.name) == 0;
}

static void ckpt_mounts_put_back(const struct ckpt_mounts *mounts, bool last, bool ttys_to_come) {
    unsigned made = 0;
    for (bool waiting = true;;) {
        const unsigned before = made;
        for (size_t i = 0; i < mounts->count; i++) {
            const struct mount_saved *s = &mounts->saved[i];
            if (s->kind == MOUNT_SAVED_AWAIT || s->kind == MOUNT_SAVED_STATE || mount_put_back_there(s->id) ||
                    (waiting && (ckpt_mount_to_come(mounts, s->on) || ckpt_mount_to_come(mounts, s->over) ||
                                 ckpt_mount_to_come(mounts, s->origin))))
                continue;
            int err = mount_put_back(s);
            if (err > 0) {
                ckpt_restore_mounted_add(s->str[MOUNT_SAVED_POINT]);
                made++;
            }
        }
        if (made != before)
            continue;
        if (!last || !waiting)
            break;
        waiting = false;
    }
    for (size_t i = 0; last && i < mounts->count; i++) {
        const struct mount_saved *s = &mounts->saved[i];
        if (s->kind == MOUNT_SAVED_AWAIT || s->kind == MOUNT_SAVED_STATE)
            continue;
        int err = mount_put_back(s);
        // A terminal that is a file somewhere (a container's /dev/console), which
        // there is once the tasks are: put back then, with no more to come.
        if (err == _ENOENT && ttys_to_come && ckpt_mount_of_tty(s))
            continue;
        if (err < 0) {
            printk("WARNING: checkpoint: could not mount %s on %s again (%d)\n",
                   s->str[MOUNT_SAVED_TYPE], s->str[MOUNT_SAVED_POINT], -err);
            char why[96];
            snprintf(why, sizeof(why), "the mount at %.60s did not come back", s->str[MOUNT_SAVED_POINT]);
            ckpt_note_restore(0, 0, why);
        } else if (err > 0) {
            ckpt_restore_mounted_add(s->str[MOUNT_SAVED_POINT]);
            made++;
        }
    }
    if (made > 0)
        printk("checkpoint: restored %u mounts\n", made);
}
