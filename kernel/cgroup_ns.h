#ifndef KERNEL_CGROUP_NS_H
#define KERNEL_CGROUP_NS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include "misc.h"

struct cgroup;
struct task;
struct user_namespace;

// A cgroup namespace (CLONE_NEWCGROUP): a view of the cgroup hierarchy rooted
// at the cgroup the task was in when it unshared (or at the cgroup named by
// clone3's CLONE_INTO_CGROUP's target's parent -- Linux uses current's cgroup
// at unshare time). NULL is the initial namespace, whose root is the machine's
// cgroup root.
struct cgroup_namespace {
    atomic_uint refs;
    unsigned long inode;            // its identity in /proc/<pid>/ns/cgroup
    struct cgroup *root;            // retained
    struct user_namespace *user_ns; // retained, the owner
};

struct cgroup_namespace *cgroup_ns_new(struct cgroup *root, struct user_namespace *owner);
struct cgroup_namespace *cgroup_ns_retain(struct cgroup_namespace *ns);
void cgroup_ns_release(struct cgroup_namespace *ns);

struct cgroup_namespace *current_cgroup_ns(void);
// The initial namespace's inode number, for /proc/<pid>/ns/cgroup.
unsigned long cgroup_ns_initial_inum(void);

// `/a/b` as seen from a namespace rooted at `/a`: `/b`. Returns false when
// the path is outside the namespace (Linux shows "/" for an invisible cgroup).
bool cgroup_ns_relative(struct cgroup_namespace *ns, const char *full, char *out, size_t size);
// Is `cg` at or below `ns`'s root?
bool cgroup_ns_contains(struct cgroup_namespace *ns, struct cgroup *cg);

#endif
