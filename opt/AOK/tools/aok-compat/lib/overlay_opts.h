#ifndef AOK_OVERLAY_OPTS_H
#define AOK_OVERLAY_OPTS_H

// Shared mount-option parser for the AOK native overlay filesystem and the
// rootfs-installable FUSE fallback. Pure C, no kernel or libc-specific types.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AOK_OV_MAX_LOWER 16
#define AOK_OV_MAX_OPT 4096

struct aok_ov_opts {
    // Lowest priority first, highest priority last (Linux order: lowerdir is
    // listed top-down, so parser reverses it into lookup order).
    char *lower[AOK_OV_MAX_LOWER];
    unsigned nlower;
    char *upper;
    char *work;
    bool readonly;
    bool metacopy;
    bool index;
    bool userxattr;
    bool volatile_mount;
    bool nodirsync;
};

// Frees every string in `o` and zeroes it. NULL is fine.
void aok_ov_opts_free(struct aok_ov_opts *o);

// Parse mount(2) data into `o`. Returns 0 on success, -1 on syntax error,
// -2 when a required option is missing or inconsistent (EINVAL), -3 when the
// option string or a layer list is too long (EINVAL/ENAMETOOLONG).
// `o` must be zero-initialized; on error it is freed and left zeroed.
int aok_ov_opts_parse(const char *data, struct aok_ov_opts *o);

#endif
