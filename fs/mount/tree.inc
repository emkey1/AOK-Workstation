// Part of fs/mount.c, which #includes it here: covered mounts, moving a mount with what is in it, propagation, unmounting.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- Covered mounts (struct mount's covered_by, kernel/fs.h) ---------------

// Are two points in one mount tree? Each namespace's tree is under a staging
// point of its own, and the initial one's is under none.
static bool mount_points_same_tree(const char *a, size_t a_len, const char *b, size_t b_len) {
    size_t tree_a = mount_staging_point_len(a, a_len), tree_b = mount_staging_point_len(b, b_len);
    return tree_a == tree_b && memcmp(a, b, tree_a) == 0;
}

#define MOUNT_COVER_ALL 0x7fffffff

// `top` has just been mounted: every mount below its point with an ID under
// `older_than` is underneath it now, and out of view. (The limit is for a
// recursive bind, whose copies of the submounts are made below it and are
// part of it; they are newer than it is.) Caller holds mounts_lock.
static void mount_cover_below_locked(struct mount *top, int older_than) {
    bool again = true;
    while (again) {
        again = false;
        struct mount *below;
        list_for_each_entry(&mounts, below, mounts) {
            if (below == top || below->detached || below->lazy_umount || below->id >= older_than)
                continue;
            if (below->point_len <= top->point_len ||
                    strncmp(below->point, top->point, top->point_len) != 0 ||
                    below->point[top->point_len] != '/')
                continue;
            if (!mount_points_same_tree(below->point, below->point_len, top->point, top->point_len))
                continue;
            char staging[MAX_PATH];
            mount_staging_point(staging, sizeof(staging));
            char *point = strdup(staging);
            if (point == NULL)
                return;
            below->covered_point = below->point;
            below->covered_by = top->id;
            below->point = point;
            below->point_len = strlen(point);
            below->detached = true;
            list_remove(&below->mounts);
            mount_list_insert(below);
            again = true;
            break;
        }
    }
}

// The mount on top at `point`, covering what is below it. Caller holds
// mounts_lock.
static void mount_cover_at_locked(const char *point, bool keep_newer) {
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount->detached && !mount->lazy_umount && strcmp(mount->point, point) == 0) {
            mount_cover_below_locked(mount, keep_newer ? mount->id : MOUNT_COVER_ALL);
            return;
        }
    }
}

// `top` is leaving its point: what it covered is where it was again. Not one
// that was unmounted in the meantime, which stays parked until its last user
// lets go. Caller holds mounts_lock.
static void mount_uncover_locked(const struct mount *top) {
    if (top->id <= 0)
        return;
    bool again = true;
    while (again) {
        again = false;
        struct mount *under;
        list_for_each_entry(&mounts, under, mounts) {
            if (under->covered_by != top->id)
                continue;
            under->covered_by = 0;
            if (under->lazy_umount || under->covered_point == NULL)
                continue;
            free((void *) under->point);
            under->point = under->covered_point;
            under->point_len = strlen(under->point);
            under->covered_point = NULL;
            under->detached = false;
            list_remove(&under->mounts);
            mount_list_insert(under);
            again = true;
            break;
        }
    }
}

// ---- Moving a mount with what is mounted in it -----------------------------
//
// MS_MOVE and move_mount move a tree: the mount and every mount in view below
// its point, which are mounted IN it and go where it goes. They used to move
// the one mount, and left its submounts behind at paths that no longer led
// anywhere.
//
// In three steps, because the mount itself uncovers what it was over and
// covers what it lands on in between, and neither of those is its submounts'
// business: collect (which takes them out of view), then the caller moves
// the top, then place. Caller holds mounts_lock for the first two.
struct mount_subtree {
    size_t n;
    struct mount **subs;
    char **points;      // where each goes; then, for the notice, where it was
};

static void mount_subtree_free(struct mount_subtree *tree) {
    for (size_t i = 0; tree->points != NULL && i < tree->n; i++)
        free(tree->points[i]);
    free(tree->points);
    free(tree->subs);
    *tree = (struct mount_subtree) {};
}

static bool mount_point_below(const char *point, const char *top, size_t top_len) {
    return strncmp(point, top, top_len) == 0 && point[top_len] == '/';
}

// A mount nothing has placed yet: what fsmount() made, or part of a tree
// open_tree() cloned. (Detached for neither of the other two reasons.)
static bool mount_is_unplaced(const struct mount *mount) {
    return mount->detached && mount->covered_by == 0 && !mount->lazy_umount && !mount->aside;
}
// ...and the top of it, which is at the staging point itself.
static bool mount_is_unplaced_top(const struct mount *mount) {
    return mount_is_unplaced(mount) &&
        mount_staging_point_len(mount->point, mount->point_len) == mount->point_len;
}

// Is `mount` mounted below `point`, a place in `top`? Caller holds mounts_lock.
static bool mount_below_locked(const struct mount *mount, const struct mount *top,
        const char *point, size_t len) {
    if (mount == top || !mount_point_below(mount->point, point, len) ||
            !mount_points_same_tree(mount->point, mount->point_len, point, len))
        return false;
    return mount_is_unplaced(top) ? mount_is_unplaced(mount) :
        !mount->detached && !mount->lazy_umount;
}

static struct mount *mount_by_id_locked(int id) {
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts)
        if (id > 0 && mount->id == id)
            return mount;
    return NULL;
}

static int mount_subtree_collect_locked(const struct mount *top, const char *old_point,
        const char *new_point, struct mount_subtree *tree) {
    *tree = (struct mount_subtree) {};
    size_t old_len = strlen(old_point), new_len = strlen(new_point);
    struct mount *mount;
    size_t n = 0;
    list_for_each_entry(&mounts, mount, mounts)
        if (mount_below_locked(mount, top, old_point, old_len))
            n++;
    if (n == 0)
        return 0;
    tree->subs = calloc(n, sizeof(*tree->subs));
    tree->points = calloc(n, sizeof(*tree->points));
    if (tree->subs == NULL || tree->points == NULL) {
        mount_subtree_free(tree);
        return _ENOMEM;
    }
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount_below_locked(mount, top, old_point, old_len))
            continue;
        const char *rest = mount->point + old_len;
        size_t len = new_len + strlen(rest);
        char *point = len < MAX_PATH ? malloc(len + 1) : NULL;
        if (point == NULL) {
            tree->n++;  // (so the free below reaches every point made so far)
            mount_subtree_free(tree);
            return len < MAX_PATH ? _ENOMEM : _ENAMETOOLONG;
        }
        snprintf(point, len + 1, "%s%s", new_point, rest);
        tree->subs[tree->n] = mount;
        tree->points[tree->n] = point;
        tree->n++;
    }
    // Out of view while the top moves: what it covers where it lands is what
    // was there, not these.
    for (size_t i = 0; i < tree->n; i++)
        tree->subs[i]->detached = true;
    return 0;
}

static void mount_subtree_place_locked(struct mount_subtree *tree, const char *old_point,
        const char *new_point) {
    size_t old_len = strlen(old_point), new_len = strlen(new_point);
    // A mount one of them covers comes back, when it does, below the tree's
    // new point. (Best effort, as in pivot_root: one whose point cannot be
    // had stays parked.)
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->covered_by == 0 || mount->covered_point == NULL ||
                !mount_point_below(mount->covered_point, old_point, old_len))
            continue;
        bool ours = false;
        for (size_t i = 0; i < tree->n && !ours; i++)
            ours = tree->subs[i]->id == mount->covered_by;
        if (!ours)
            continue;
        const char *rest = mount->covered_point + old_len;
        size_t len = new_len + strlen(rest);
        char *point = len < MAX_PATH ? malloc(len + 1) : NULL;
        if (point != NULL)
            snprintf(point, len + 1, "%s%s", new_point, rest);
        free((void *) mount->covered_point);
        mount->covered_point = point;
    }
    for (size_t i = 0; i < tree->n; i++) {
        struct mount *sub = tree->subs[i];
        char *was = (char *) sub->point;
        sub->point = tree->points[i];
        sub->point_len = strlen(sub->point);
        tree->points[i] = was;
        sub->detached = false;
        list_remove(&sub->mounts);
        mount_list_insert(sub);
        sub->refcount++;  // for mount_notify_relocated
    }
}

// After the unlock: each filesystem hears where it went.
static void mount_subtree_notify(struct mount_subtree *tree) {
    for (size_t i = 0; i < tree->n; i++) {
        char now[MAX_PATH];
        lock(&mounts_lock, 0);
        snprintf(now, sizeof(now), "%s", tree->subs[i]->point);
        unlock(&mounts_lock);
        mount_notify_relocated(tree->subs[i], tree->points[i], now);
    }
    mount_subtree_free(tree);
}

// ---- Propagation ------------------------------------------------------------
//
// Linux's shared subtrees. A mount is private, or in a peer group
// (shared_id), or a slave of one (master_id), or both; a mount made or
// unmounted under a member of a peer group is repeated at the same place
// under every other member, and under every slave of the group, and so on
// down through any slave that is itself shared. A bind of a shared mount is
// its peer, and so is a mount namespace's copy of one -- unless the
// namespace belongs to another user namespace, where the copy is a slave.
//
// "The same place" is by filesystem and path within it, which is all a
// mount is here: a bind of the same origin with a prefix (kernel/fs.h). A
// point under mount A is A's prefix plus the rest of the point; under a
// receiver that shows that directory -- whose own prefix is a prefix of it
// -- it is the receiver's point plus what is left.
//
// Groups are numbers handed out once. A slave names a group rather than a
// mount, so nothing has to be re-linked when a master goes: when the last
// member of a group leaves it, its slaves pass to that member's own master,
// as Linux hands them on.
//
// A mount that is covered (parked under the one mounted over it) receives
// all the same, as on Linux: what arrives is parked with it, under the same
// mount, and comes back into view when it does. Not here: mountinfo has no
// propagate_from.

static _Atomic int next_peer_group = 1;

static struct mnt_namespace *mnt_namespaces;    // all but the initial one; mounts_lock

static struct mount *mount_fs_origin(struct mount *mount) {
    return mount->bind_origin != NULL ? mount->bind_origin : mount;
}

// Is a file open for writing by this mount -- or, for what makes the filesystem
// read-only, by any mount of it? (Linux also refuses the second while a deleted file is
// still open.)
static bool mount_written_locked(struct mount *mount, bool filesystem) {
    if (!filesystem)
        return mount->writers != 0;
    struct mount *sb = mount_fs_origin(mount), *other;
    if (sb->writers != 0)
        return true;
    list_for_each_entry(&mounts, other, mounts) {
        if (other->writers != 0 && mount_fs_origin(other) == sb)
            return true;
    }
    return false;
}
static const char *mount_fs_prefix(const struct mount *mount) {
    return mount->bind_prefix != NULL ? mount->bind_prefix : "";
}
static bool mount_in_view(const struct mount *mount) {
    return !mount->detached && !mount->lazy_umount;
}
// Mounted, but under one mounted over it later (covered_by, kernel/fs.h):
// parked at a staging point, and still in its tree at covered_point.
static bool mount_is_covered(const struct mount *mount) {
    return mount->covered_by != 0 && mount->covered_point != NULL && !mount->lazy_umount;
}
// Where a mount is in its tree, covered or not.
static const char *mount_place(const struct mount *mount) {
    return mount_is_covered(mount) ? mount->covered_point : mount->point;
}

// What a mount's tree is under, if anything: the ID of the mount covering
// it, or for one in view the one stacked on top of it at its own point (the
// table keeps both in view there, the newer answering). 0 for a mount that
// is on top. What is mounted under one that is not on top is out of sight
// as surely as under one that is parked.
static int mount_under_locked(const struct mount *mount) {
    if (mount_is_covered(mount))
        return mount->covered_by;
    struct mount *top;
    list_for_each_entry(&mounts, top, mounts) {
        if (mount_in_view(top) && strcmp(top->point, mount->point) == 0)
            return top == mount ? 0 : top->id;
    }
    return 0;
}

// The namespace whose tree `point` is in: NULL for one in no tree.
static struct mnt_namespace *mnt_ns_of_point_locked(const char *point) {
    if (mount_staging_point_len(point, strlen(point)) == 0)
        return &init_mnt_ns;
    for (struct mnt_namespace *ns = mnt_namespaces; ns != NULL; ns = ns->next_ns)
        if (mnt_ns_has_point(ns, point))
            return ns;
    return NULL;
}

// What `child` is mounted on: the mount directly beneath it at its own
// point, or the one whose tree its point is in. NULL for the root of a tree.
// (The list keeps equal points newest first and one length together.)
static struct mount *mount_parent_locked(const struct mount *child) {
    for (struct list *item = child->mounts.next; item != &mounts; item = item->next) {
        struct mount *mount = list_entry(item, struct mount, mounts);
        if (mount->point_len != child->point_len)
            break;
        if (mount_in_view(mount) && strcmp(mount->point, child->point) == 0)
            return mount;
    }
    size_t tree = mount_staging_point_len(child->point, child->point_len);
    if (tree == child->point_len && child->point_len != 0)
        return NULL;
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount_in_view(mount) || mount->point_len >= child->point_len)
            continue;
        if (mount_staging_point_len(mount->point, mount->point_len) != tree)
            continue;
        if (strncmp(child->point, mount->point, mount->point_len) == 0 &&
                child->point[mount->point_len] == '/')
            return mount;
    }
    return NULL;
}

// Out of its peer group. If that leaves the group empty, its slaves are the
// slaves of whatever this mount was a slave of.
static void mount_leave_group_locked(struct mount *mount) {
    int group = mount->shared_id;
    if (group == 0)
        return;
    mount->shared_id = 0;
    struct mount *other;
    list_for_each_entry(&mounts, other, mounts)
        if (other->shared_id == group)
            return;
    list_for_each_entry(&mounts, other, mounts)
        if (other->master_id == group)
            other->master_id = mount->master_id;
}

// mount --make-{shared,slave,private,unbindable} for one mount.
static void mount_set_propagation_locked(struct mount *mount, int type) {
    switch (type) {
        case MS_SHARED_:
            if (mount->shared_id == 0)
                mount->shared_id = next_peer_group++;
            break;
        case MS_SLAVE_: {
            // A slave of the peers it leaves; with none, of what it was a
            // slave of already.
            int group = mount->shared_id;
            mount_leave_group_locked(mount);
            struct mount *other;
            list_for_each_entry(&mounts, other, mounts) {
                if (group != 0 && other->shared_id == group) {
                    mount->master_id = group;
                    break;
                }
            }
            break;
        }
        case MS_PRIVATE_:
        case MS_UNBINDABLE_:
            mount_leave_group_locked(mount);
            mount->master_id = 0;
            break;
    }
    mount->unbindable = type == MS_UNBINDABLE_;
}

// The mount at exactly `point` in the caller's tree gets propagation `type`,
// and with `recursive` so does every mount below it. EINVAL for a point that
// is not a mount point.
static int mount_change_propagation(const char *point, int type, bool recursive) {
    size_t point_len = strlen(point);
    lock(&mounts_lock, 0);
    struct mount *top = NULL, *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount_in_view(mount) && strcmp(mount->point, point) == 0) {
            top = mount;
            break;
        }
    }
    if (top == NULL) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount != top) {
            if (!recursive || !mount_in_view(mount))
                continue;
            if (strncmp(mount->point, point, point_len) != 0 || mount->point[point_len] != '/')
                continue;
            // (The initial root's "" is a prefix of every other tree's
            // points too, and those are not below it.)
            if (!mnt_ns_has_point(mnt_ns_current(), mount->point))
                continue;
        }
        mount_set_propagation_locked(mount, type);
    }
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
    return 0;
}

// Where `point`, which is under `parent`, is under `receiver`. False when
// the receiver shows another filesystem, or a part of this one that the
// point is not in.
static bool mount_propagated_point(struct mount *parent, const char *point, struct mount *receiver,
        char *out, size_t size) {
    if (mount_fs_origin(parent) != mount_fs_origin(receiver))
        return false;
    char in_fs[MAX_PATH];
    int n = snprintf(in_fs, sizeof(in_fs), "%s%s", mount_fs_prefix(parent), point + parent->point_len);
    if (n < 0 || (size_t) n >= sizeof(in_fs))
        return false;
    const char *shown = mount_fs_prefix(receiver);
    size_t shown_len = strlen(shown);
    if (strncmp(in_fs, shown, shown_len) != 0 || (in_fs[shown_len] != '/' && in_fs[shown_len] != '\0'))
        return false;
    n = snprintf(out, size, "%s%s", mount_place(receiver), in_fs + shown_len);
    return n >= 0 && (size_t) n < size;
}

// Everything that receives what happens under `parent`: the other members
// of its peer group, the slaves of that group, the peers of any slave that
// is shared as well, their slaves, and on down. For a mount being
// propagated, each comes with what its copy is to be: `shared` and `master`
// (0 for none), given the mount's own group and master. For an unmount
// (`mount_group` 0) those are not asked for, and no group is made.
struct propagation_target {
    struct mount *receiver;
    int shared, master;
};

static struct propagation_target *mount_propagation_targets_locked(struct mount *parent,
        int mount_group, int mount_master, size_t *count_out) {
    *count_out = 0;
    if (parent == NULL || parent->shared_id == 0)
        return NULL;
    struct { int group, copy_group, copy_master; } levels[32];
    size_t n_levels = 1, count = 0, cap = 0;
    levels[0].group = parent->shared_id;
    levels[0].copy_group = mount_group;
    levels[0].copy_master = mount_master;
    struct propagation_target *targets = NULL;
    for (size_t i = 0; i < n_levels; i++) {
        struct mount *mount;
        list_for_each_entry(&mounts, mount, mounts) {
            if (mount == parent || (!mount_in_view(mount) && !mount_is_covered(mount)))
                continue;
            int shared, master;
            if (mount->shared_id == levels[i].group) {
                shared = levels[i].copy_group;
                master = levels[i].copy_master;
            } else if (mount->master_id == levels[i].group && mount->shared_id == 0) {
                shared = 0;
                master = levels[i].copy_group;
            } else if (mount->master_id == levels[i].group) {
                // A slave that is shared: it and its peers are a level of
                // their own, whose copies share a group between them.
                bool seen = false;
                for (size_t k = 0; k < n_levels && !seen; k++)
                    seen = levels[k].group == mount->shared_id;
                if (!seen && n_levels < sizeof(levels) / sizeof(levels[0])) {
                    levels[n_levels].group = mount->shared_id;
                    levels[n_levels].copy_group = mount_group != 0 ? next_peer_group++ : 0;
                    levels[n_levels].copy_master = levels[i].copy_group;
                    n_levels++;
                }
                continue;
            } else {
                continue;
            }
            if (count == cap) {
                size_t new_cap = cap == 0 ? 8 : cap * 2;
                struct propagation_target *grown = realloc(targets, new_cap * sizeof(*targets));
                if (grown == NULL)
                    break;
                targets = grown;
                cap = new_cap;
            }
            targets[count++] = (struct propagation_target) {mount, shared, master};
        }
    }
    *count_out = count;
    return targets;
}

// `mount` again at `point`: a bind of the same filesystem showing the same
// part of it. Caller holds mounts_lock.
static struct mount *mount_clone_at_locked(struct mount *mount, const char *point) {
    struct mount *origin = mount_fs_origin(mount);
    // calloc for the same reason as do_mount.
    struct mount *copy = calloc(1, sizeof(struct mount));
    if (copy == NULL)
        return NULL;
    copy->point = strdup(point);
    copy->point_len = strlen(point);
    copy->source = strdup(mount->source != NULL ? mount->source : "");
    copy->display_source = mount->display_source != NULL ? strdup(mount->display_source) : NULL;
    copy->info = strdup(mount->info != NULL ? mount->info : "");
    copy->bind_prefix = strdup(mount_fs_prefix(mount));
    if (copy->point == NULL || copy->source == NULL || copy->info == NULL || copy->bind_prefix == NULL ||
            (mount->display_source != NULL && copy->display_source == NULL)) {
        free((void *) copy->point);
        free((void *) copy->source);
        free((void *) copy->display_source);
        free((void *) copy->info);
        free((void *) copy->bind_prefix);
        free(copy);
        return NULL;
    }
    copy->flags = mount->flags;
    copy->fs = origin->fs;
    copy->root_fd = -1;
    copy->fake_dev = origin->fake_dev;
    copy->bind_origin = origin;
    origin->refcount++; // a bind owns one reference on its origin (mount_destroy)
    copy->id = mount_new_id();
    mount_list_insert(copy);
    return copy;
}

// `mount` has just been attached somewhere under `parent`: it appears at the
// same place under everything that receives from `parent`. As on Linux the
// mount itself becomes shared for it, if it was not.
static void mount_propagate_locked(struct mount *parent, struct mount *mount) {
    if (parent == NULL || parent->shared_id == 0 || !mount_in_view(mount))
        return;
    if (mount->shared_id == 0)
        mount->shared_id = next_peer_group++;
    mount->unbindable = false;
    size_t count;
    struct propagation_target *targets = mount_propagation_targets_locked(parent,
            mount->shared_id, mount->master_id, &count);
    struct mnt_namespace *from_ns = mnt_ns_of_point_locked(mount->point);
    for (size_t i = 0; i < count; i++) {
        char point[MAX_PATH];
        if (!mount_propagated_point(parent, mount->point, targets[i].receiver, point, sizeof(point)))
            continue;
        if (strcmp(point, mount->point) == 0)
            continue;
        // Under a covered receiver: the copy is covered too, by what covers
        // the receiver, at the place it will have when that goes.
        int under = mount_under_locked(targets[i].receiver);
        bool covered = under != 0;
        char staging[MAX_PATH];
        if (covered)
            mount_staging_point(staging, sizeof(staging));
        struct mount *copy = mount_clone_at_locked(mount, covered ? staging : point);
        if (copy == NULL)
            continue;
        if (covered) {
            copy->covered_point = strdup(point);
            copy->covered_by = under;
            copy->detached = true;
        }
        copy->shared_id = targets[i].shared;
        copy->master_id = targets[i].master;
        // In a tree that belongs to another user namespace it keeps the
        // restrictions it arrived with.
        struct mnt_namespace *to_ns = mnt_ns_of_point_locked(point);
        if (to_ns != NULL && from_ns != NULL && to_ns->user_ns != from_ns->user_ns)
            copy->locked_flags = mount->flags & (MS_READONLY_ | MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_);
        // It covers what was mounted below its point there.
        if (!covered)
            mount_cover_below_locked(copy, MOUNT_COVER_ALL);
    }
    free(targets);
}

// The mount at `point` has just been made by a guest or the app: propagate
// it, and with `newer_below` whatever was mounted under it with it (a
// recursive bind's copies), shallowest first.
static void mount_propagate_at_locked(const char *point, bool newer_below) {
    size_t point_len = strlen(point);
    struct mount *top = NULL, *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount_in_view(mount) && strcmp(mount->point, point) == 0) {
            top = mount;
            break;
        }
    }
    if (top == NULL)
        return;
    struct mount *parent = mount_parent_locked(top);
    if (parent == NULL || parent->shared_id == 0)
        return;
    // What is below it, before any copy is made: a copy may land below it
    // too (a bind into its own source's tree).
    size_t n = 0, cap = 0;
    struct mount **below = NULL;
    for (struct list *item = mounts.prev; newer_below && item != &mounts; item = item->prev) {
        mount = list_entry(item, struct mount, mounts);
        if (!mount_in_view(mount) || mount->id <= top->id || !mount_point_below(mount->point, point, point_len))
            continue;
        if (n == cap) {
            size_t new_cap = cap == 0 ? 8 : cap * 2;
            struct mount **grown = realloc(below, new_cap * sizeof(*below));
            if (grown == NULL)
                break;
            below = grown;
            cap = new_cap;
        }
        below[n++] = mount;
    }
    mount_propagate_locked(parent, top);
    for (size_t i = 0; i < n; i++)
        mount_propagate_locked(parent, below[i]);
    free(below);
}

// A mount that has just been moved to a new place, with what is mounted in
// it (already placed): the same, for a tree.
static void mount_propagate_tree_locked(struct mount *top, struct mount_subtree *tree) {
    struct mount *parent = mount_parent_locked(top);
    if (parent == NULL || parent->shared_id == 0)
        return;
    mount_propagate_locked(parent, top);
    // (The list was collected deepest first.)
    for (size_t i = tree->n; i-- > 0;)
        mount_propagate_locked(parent, tree->subs[i]);
}

// What an unmount of `mount` takes with it: the mount at the same place
// under each thing that receives from what it is mounted on, when that is
// the same filesystem showing the same part of it. The caller frees the
// list. Caller holds mounts_lock.
static struct mount **mount_propagated_twins_locked(struct mount *mount, size_t *count_out) {
    *count_out = 0;
    if (!mount_in_view(mount))
        return NULL;
    struct mount *parent = mount_parent_locked(mount);
    size_t n_targets, count = 0;
    struct propagation_target *targets = mount_propagation_targets_locked(parent, 0, 0, &n_targets);
    if (targets == NULL)
        return NULL;
    struct mount **twins = calloc(n_targets, sizeof(*twins));
    for (size_t i = 0; twins != NULL && i < n_targets; i++) {
        char point[MAX_PATH];
        if (!mount_propagated_point(parent, mount->point, targets[i].receiver, point, sizeof(point)))
            continue;
        bool covered = mount_under_locked(targets[i].receiver) != 0;
        struct mount *other;
        list_for_each_entry(&mounts, other, mounts) {
            // (Under a covered receiver, the copy parked with it.)
            if (covered ? !mount_is_covered(other) || strcmp(other->covered_point, point) != 0
                        : !mount_in_view(other) || strcmp(other->point, point) != 0)
                continue;
            // (The one on top there, and only if it is this mount again.)
            bool again = other != mount && mount_fs_origin(other) == mount_fs_origin(mount) &&
                strcmp(mount_fs_prefix(other), mount_fs_prefix(mount)) == 0;
            for (size_t k = 0; again && k < count; k++)
                again = twins[k] != other;
            if (again)
                twins[count++] = other;
            break;
        }
    }
    free(targets);
    *count_out = count;
    return twins;
}

static bool mount_has_submounts_locked(const struct mount *mount) {
    struct mount *below;
    list_for_each_entry(&mounts, below, mounts)
        if (below != mount && mount_in_view(below) &&
                mount_point_below(below->point, mount->point, mount->point_len) &&
                mount_points_same_tree(below->point, below->point_len, mount->point, mount->point_len))
            return true;
    return false;
}

// Take one mount out of the tree for umount -l, as the last step of
// mount_remove_lazy. Caller holds mounts_lock.
static void mount_detach_one(struct mount *mount) {
    if (mount->refcount == 0) {
        mount_destroy(mount);
        return;
    }
    mount_uncover_locked(mount);
    // Mounted nowhere: it gives and receives nothing more.
    mount_leave_group_locked(mount);
    mount->master_id = 0;
    mount->lazy_umount = true;
    // Already parked: fsmount() made it and nothing placed it.
    if (mount->detached)
        return;
    // A bind has no storage of its own, and a descriptor opened through it
    // holds its origin, which is still where it was: out of the table is
    // enough. Re-initialising the node keeps the later list_remove in
    // mount_destroy harmless. So is any mount the staging point cannot be
    // allocated for -- it is still out of every lookup, only no longer
    // reachable from inside itself either, as before there was a staging
    // point at all.
    char staging[MAX_PATH];
    mount_staging_point(staging, sizeof(staging));
    char *point = mount->bind_origin == NULL ? strdup(staging) : NULL;
    if (point == NULL) {
        list_remove(&mount->mounts);
        list_init(&mount->mounts);
        return;
    }
    // Anything else is still where descriptors, cwds and roots inside it
    // start their lookups from -- their path is its point plus the path
    // inside it -- so it moves to a staging point, which reaches it and
    // nothing else. It keeps its old point to go with: see mount_destroy.
    mount->attached_point = mount->point;
    mount->point = point;
    mount->point_len = strlen(point);
    mount->detached = true;
    list_remove(&mount->mounts);
    mount_list_insert(mount);
}

// Detach every mount below `point`, each on its own (mount_detach_one), and
// say whether there was any. Not one already detached: a staging point is
// under no other point, except under the root's "". Caller holds mounts_lock.
static bool mount_detach_below(const char *point) {
    size_t len = strlen(point);
    bool any = false;
    // Restart after each one: detaching a mount re-sorts or frees entries of
    // the list being walked, even ones other than itself (the last user of a
    // bind's origin takes the origin with it). Each pass takes one match out
    // of the running, so this ends.
    bool again = true;
    while (again) {
        again = false;
        struct mount *below;
        list_for_each_entry(&mounts, below, mounts) {
            if (below->detached || below->point_len <= len ||
                    strncmp(below->point, point, len) != 0 || below->point[len] != '/')
                continue;
            mount_detach_one(below);
            any = again = true;
            break;
        }
    }
    return any;
}

// Take apart a tree nothing placed, whose descriptor has been closed: what
// fsmount() or open_tree() made. Each mount goes as a lazy unmount takes one,
// so what is open in it goes on working. Caller holds mounts_lock.
static void mount_tree_dissolve_locked(struct mount *top) {
    if (!mount_is_unplaced_top(top))
        return;
    bool again = true;
    while (again) {
        again = false;
        struct mount *below;
        list_for_each_entry(&mounts, below, mounts) {
            if (!mount_below_locked(below, top, top->point, top->point_len))
                continue;
            mount_detach_one(below);
            again = true;
            break;
        }
    }
    mount_detach_one(top);
}

// The same for the mount with this ID, if it is still there and unplaced.
void mount_tree_dissolve(int id) {
    lock(&mounts_lock, 0);
    struct mount *top = mount_by_id_locked(id);
    if (top != NULL)
        mount_tree_dissolve_locked(top);
    unlock(&mounts_lock);
}

// umount2(MNT_DETACH) -- `umount -l`. The point of a lazy unmount is that it
// works on a BUSY mount: it comes out of the tree at once so nothing new can
// reach it, and the filesystem is released when whoever is still holding it
// lets go. Without it a busy mount can only be unmounted by finding and
// stopping every user, which is exactly the situation `umount -l` exists for
// -- and the flag was ignored, so it answered EBUSY like a plain umount.
//
// Whoever is still holding it is still IN it: a cwd there lists it, creates
// files on it, and finds `..` at its root is its root. That is why a busy
// one is parked at a staging point rather than dropped from the table; see
// mount_detach_one. Dropping it left every lookup from inside it resolving
// the same string on the mount underneath, so `ls` in a cwd there listed
// the directory it had covered and writes landed on the wrong filesystem.
//
// Everything mounted below it goes too, as Linux's umount_tree takes the
// whole subtree -- and each one DISCONNECTED from the mount it sat on
// (disconnect_mount): from the detached mount's root, a name that was a
// submount's point is the directory it covered, and a cwd in a submount finds
// `..` at the submount's own root. So each is detached on its own, the same
// way: destroyed if unused, parked if not. The subtree goes first, while the
// mount above it still has the point that names it. Caller holds mounts_lock.
int mount_remove_lazy(struct mount *mount) {
    char point[MAX_PATH];
    if (mount->point_len < sizeof(point)) {
        memcpy(point, mount->point, mount->point_len + 1);
        mount_detach_below(point);
    }
    mount_detach_one(mount);
    return 0;
}

// Set around a guest's umount2() by sys_umount2_guest, under mounts_lock: the
// kernel's own unmounts are not held to a mount's lock.
static bool guest_umount;

static int do_umount_one(struct mount *mount, bool lazy);
static bool mount_busy_beyond_locked(const struct mount *mount, unsigned held);
static int do_umount_flags(const char *point, bool lazy) {
    struct mount *mount;
    bool found = false;
    list_for_each_entry(&mounts, mount, mounts) {
        // A detached mount is mounted nowhere, so no umount names it -- Linux
        // answers EINVAL for one outside the caller's namespace. A cwd in
        // one can still spell its staging point as ".".
        if (!mount->detached && strcmp(point, mount->point) == 0) {
            found = true;
            break;
        }
    }
    if (!found)
        return _EINVAL;
    // The new root after pivot_root(".", "."), with the old root still
    // stacked over it: what an unmount of that point takes is the old root,
    // the mount on top there on Linux (see struct mount's pivot_over).
    struct mount *stacked;
    list_for_each_entry(&mounts, stacked, mounts) {
        if (stacked->pivot_over == mount->id && !stacked->detached && !stacked->lazy_umount) {
            mount = stacked;
            break;
        }
    }
    // Not by itself, to show what it covers; it goes with the tree it came
    // in when the mount above it is unmounted (Linux's MNT_LOCKED).
    if (mount->locked && guest_umount)
        return _EINVAL;
    // Nor from over what is mounted in it, which would be left at a point that
    // names nothing.
    if (guest_umount && !lazy && mount_has_submounts_locked(mount))
        return _EBUSY;
    // Under a shared mount: the same mount under each of its peers and
    // slaves goes too (Linux's propagate_umount). They go as one: each copy
    // is a bind of the original and holds it, so every one of them would
    // find the next busy. One that is in use by anything else refuses the
    // whole unmount, as a busy mount does, unless this is a lazy one; one
    // with something mounted in it is left where it is.
    size_t n_twins;
    struct mount **twins = mount_propagated_twins_locked(mount, &n_twins);
    if (n_twins == 0) {
        free(twins);
        return do_umount_one(mount, lazy);
    }
    size_t n = n_twins + 1;
    struct mount **set = calloc(n, sizeof(*set));
    if (set == NULL) {
        free(twins);
        return _ENOMEM;
    }
    // Binds before what they are binds of. Those staying are left out.
    size_t members = 0;
    for (int binds = 1; binds >= 0; binds--) {
        for (size_t i = 0; i < n; i++) {
            struct mount *member = i == 0 ? mount : twins[i - 1];
            if ((member->bind_origin != NULL) != (binds == 1))
                continue;
            if (member != mount && !lazy && mount_has_submounts_locked(member))
                continue;
            set[members++] = member;
        }
    }
    free(twins);
    int err = 0;
    for (size_t i = 0; !lazy && err == 0 && i < members; i++) {
        unsigned held = 0;
        for (size_t k = 0; k < members; k++)
            held += set[k]->bind_origin == set[i];
        if (mount_busy_beyond_locked(set[i], held))
            err = _EBUSY;
    }
    for (size_t i = 0; err == 0 && i < members; i++) {
        int one = do_umount_one(set[i], lazy);
        if (set[i] == mount)
            err = one;
    }
    free(set);
    return err;
}

// Is `mount` in use by more than `held` references and the copies other
// mount namespaces have of it (which do not keep it from being unmounted
// here: see do_umount_one)?
static bool mount_busy_beyond_locked(const struct mount *mount, unsigned held) {
    if (mount->refcount <= held)
        return false;
    unsigned foreign = mount->layered + mount->ruled;
    size_t own = mount_staging_point_len(mount->point, mount->point_len);
    struct mount *other;
    list_for_each_entry(&mounts, other, mounts) {
        if (other->bind_origin != mount)
            continue;
        size_t theirs = mount_staging_point_len(other->point, other->point_len);
        if (theirs != own || memcmp(other->point, mount->point, own) != 0)
            foreign++;
    }
    return foreign == 0 || mount->refcount - held != foreign;
}

static int do_umount_one(struct mount *mount, bool lazy) {
    if (lazy)
        return mount_remove_lazy(mount);
    // What other mount namespaces hold of it is no business of an unmount
    // here: their copies are mounts of their own (binds of this one, each
    // with a reference on it), and on Linux this one goes while those stay.
    // So if nothing BUT such copies is using it, it leaves this tree the way
    // a lazy unmount takes it out, and lives on for them. Anything else
    // holding it -- a descriptor, a working directory, a bind in this same
    // tree -- is EBUSY as before.
    if (mount->refcount != 0) {
        unsigned foreign = mount->layered + mount->ruled;
        size_t own = mount_staging_point_len(mount->point, mount->point_len);
        struct mount *other;
        list_for_each_entry(&mounts, other, mounts) {
            if (other->bind_origin != mount)
                continue;
            size_t theirs = mount_staging_point_len(other->point, other->point_len);
            if (theirs != own || memcmp(other->point, mount->point, own) != 0)
                foreign++;
        }
        if (foreign != 0 && foreign == mount->refcount)
            return mount_remove_lazy(mount);
    }
    return mount_remove(mount);
}

#define MNT_DETACH_ 2

int do_umount(const char *point) {
    return do_umount_flags(point, false);
}

// umount2(MNT_DETACH) for kernel callers: out of the mount table now, torn down
// when its last reference goes. What undoing a mount wants -- the checkpoint's
// failed-restore unwind -- because "nothing may still hold it" is exactly the
// guarantee an unwind cannot make.
int do_umount_lazy(const char *point) {
    return do_umount_flags(point, true);
}



// Mount and unmount for callers outside fs/, where do_mount/do_umount's
// "caller holds mounts_lock" contract is easy to miss. The app is exactly such
// a caller: it attaches every installed root at /AOK/roots/<name> and detaches
// one again when that root is renamed or deleted, from its own threads, while
// guest CPU threads are walking this same list on every path lookup. Doing
// that unlocked means list_add_before/list_remove -- and mount_remove's free()
// -- running against a list somebody else is mid-traversal of.
//
// These take the lock and post the mount-table change, so a caller outside
// this file never has to know about either. Same shape as mount_snapshot and
// mount_exists_at_point: call them WITHOUT mounts_lock held.
int mount_attach(const struct fs_ops *fs, const char *source, const char *point, const char *info, int flags) {
    lock(&mounts_lock, 0);
    int err = do_mount(fs, source, point, info, flags);
    if (err >= 0)
        mount_propagate_at_locked(point, false);
    unlock(&mounts_lock);
    if (err >= 0) {
        proc_mountinfo_notify_changed();
        mount_expect_arrived();
    }
    return err;
}

int mount_detach(const char *point) {
    lock(&mounts_lock, 0);
    int err = do_umount(point);
    unlock(&mounts_lock);
    if (err >= 0)
        proc_mountinfo_notify_changed();
    return err;
}

// The app, before it renames or deletes the root exposed at `point`: unmount
// it and everything mounted inside it, which is mount-root.sh's binds of
// /proc, /sys, /dev, /dev/pts, /run and /AOK/{tools,tests,fakefs} and
// whatever else the guest put there. EBUSY, touching nothing, while the root
// itself is in use -- a chroot into it, a cwd or a descriptor in it -- so a
// session still running in there keeps all of them.
//
// What is mounted inside goes lazily (umount -l). A bind is busy while
// anything is open in it, and one that is only in use from outside the root
// has nothing to do with the root's own files; it leaves the table now and
// goes with its last user. The app used to unmount a fixed list of binds one
// by one, first: a busy one stayed behind under a root that had gone, the
// two the list had fallen behind on stayed behind every time, and a session
// in the root lost the ones that did go before the root was found busy.
//
// All under one hold of mounts_lock, so nothing new can start using the root
// between the check and the unmount. EINVAL when nothing is mounted at
// `point`, after still detaching what is mounted below it.
int mount_detach_tree(const char *point) {
    lock(&mounts_lock, 0);
    struct mount *mount, *root = NULL;
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount->detached && strcmp(mount->point, point) == 0) {
            root = mount;
            break;
        }
    }
    // What other trees have of it: a mount namespace's copy of the mount
    // (every namespace made while the root was exposed has one), and the
    // copy propagation put under a peer or a slave of what it is mounted
    // on. They are the same mount to the user, who is asking for the root
    // to go; and each holds the root, so with one long-lived namespace -- a
    // sandbox someone left running, every service of a systemd root -- the
    // root was "in use" for good and could not be renamed or deleted.
    // Whoever really is in the root through one of them (a descriptor, a
    // working directory) holds that copy, and that is still EBUSY.
    size_t n_copies = 0, cap = 0;
    struct mount **copies = NULL;
    bool busy = false;
    if (root != NULL) {
        size_t n_twins;
        struct mount **twins = mount_propagated_twins_locked(root, &n_twins);
        size_t tree = mount_staging_point_len(root->point, root->point_len);
        list_for_each_entry(&mounts, mount, mounts) {
            if (mount == root || mount->lazy_umount || mount->bind_origin != root)
                continue;
            bool copy = false;
            for (size_t i = 0; i < n_twins && !copy; i++)
                copy = twins[i] == mount;
            // (A covered copy is parked at a staging point of its own, which
            // is another tree too.)
            if (!copy && mount->bind_prefix != NULL && mount->bind_prefix[0] == '\0') {
                size_t theirs = mount_staging_point_len(mount->point, mount->point_len);
                copy = theirs != tree || memcmp(mount->point, root->point, tree) != 0;
            }
            if (!copy)
                continue;
            if (mount->refcount != 0)
                busy = true;
            if (n_copies == cap) {
                size_t new_cap = cap == 0 ? 8 : cap * 2;
                struct mount **grown = realloc(copies, new_cap * sizeof(*copies));
                if (grown == NULL) {
                    busy = true;    // (not safely countable: leave it alone)
                    break;
                }
                copies = grown;
                cap = new_cap;
            }
            copies[n_copies++] = mount;
        }
        free(twins);
        if (root->refcount != n_copies)
            busy = true;
    }
    if (busy) {
        free(copies);
        unlock(&mounts_lock);
        return _EBUSY;
    }
    // The copies first, each with what is mounted in it where it is: they
    // let go of the root as they go.
    for (size_t i = 0; i < n_copies; i++)
        mount_remove_lazy(copies[i]);
    free(copies);
    bool changed = mount_detach_below(point) || n_copies != 0;
    // Still unused: a bind of something in the root would have held it (its
    // origin) and made it busy above, and the lock has kept everyone else out.
    int err = root != NULL ? mount_remove(root) : _EINVAL;
    unlock(&mounts_lock);
    if (changed || err >= 0)
        proc_mountinfo_notify_changed();
    return err;
}
