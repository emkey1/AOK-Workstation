// Cgroup namespaces (CLONE_NEWCGROUP): see kernel/cgroup_ns.h.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "debug.h"
#include "kernel/cgroup.h"
#include "kernel/cgroup_ns.h"
#include "kernel/ipc_ns.h" // ns_alloc_inum
#include "kernel/task.h"
#include "kernel/user_ns.h"

static unsigned long initial_cgroup_ns_inum;

static unsigned long cgroup_ns_initial_inum_once(void) {
    if (initial_cgroup_ns_inum == 0)
        initial_cgroup_ns_inum = ns_alloc_inum();
    return initial_cgroup_ns_inum;
}

unsigned long cgroup_ns_initial_inum(void) {
    return cgroup_ns_initial_inum_once();
}

struct cgroup_namespace *cgroup_ns_new(struct cgroup *root, struct user_namespace *owner) {
    struct cgroup_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL)
        return NULL;
    atomic_init(&ns->refs, 1);
    ns->inode = ns_alloc_inum();
    ns->root = cgroup_retain(root);
    ns->user_ns = user_ns_retain(owner);
    return ns;
}

struct cgroup_namespace *cgroup_ns_retain(struct cgroup_namespace *ns) {
    if (ns != NULL)
        atomic_fetch_add_explicit(&ns->refs, 1, memory_order_relaxed);
    return ns;
}

void cgroup_ns_release(struct cgroup_namespace *ns) {
    if (ns == NULL || atomic_fetch_sub_explicit(&ns->refs, 1, memory_order_acq_rel) != 1)
        return;
    cgroup_release(ns->root);
    user_ns_release(ns->user_ns);
    free(ns);
}

struct cgroup_namespace *current_cgroup_ns(void) {
    return current != NULL ? current->cgroup_ns : NULL;
}

bool cgroup_ns_contains(struct cgroup_namespace *ns, struct cgroup *cg) {
    if (ns == NULL)
        return true;
    const char *root_path = cgroup_path(ns->root);
    const char *cg_path = cgroup_path(cg);
    size_t len = strlen(root_path);
    if (strcmp(root_path, "/") == 0)
        return true;
    return strncmp(cg_path, root_path, len) == 0 && (cg_path[len] == '\0' || cg_path[len] == '/');
}

bool cgroup_ns_relative(struct cgroup_namespace *ns, const char *full, char *out, size_t size) {
    if (ns == NULL || full == NULL)
        return false;
    const char *root = cgroup_path(ns->root);
    size_t rlen = strlen(root);
    if (strcmp(root, "/") == 0) {
        snprintf(out, size, "%s", full);
        return true;
    }
    if (strncmp(full, root, rlen) != 0 || (full[rlen] != '\0' && full[rlen] != '/'))
        return false;
    const char *rel = full + rlen;
    if (*rel == '\0')
        snprintf(out, size, "/");
    else
        snprintf(out, size, "%s", rel);
    return true;
}
