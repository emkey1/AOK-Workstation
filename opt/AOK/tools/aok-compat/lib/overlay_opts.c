#include "overlay_opts.h"

#include <stdlib.h>
#include <string.h>

void aok_ov_opts_free(struct aok_ov_opts *o) {
    if (o == NULL)
        return;
    for (unsigned i = 0; i < o->nlower; i++) {
        free(o->lower[i]);
        o->lower[i] = NULL;
    }
    o->nlower = 0;
    free(o->upper); o->upper = NULL;
    free(o->work);  o->work = NULL;
    memset(o, 0, sizeof(*o)); // keep booleans clean too
}

static int parse_bool_on_off(const char *s, size_t len, bool *out) {
    if (len == 2 && memcmp(s, "on", 2) == 0) { *out = true; return 0; }
    if (len == 3 && memcmp(s, "off", 3) == 0) { *out = false; return 0; }
    return -1;
}

static int split_lowers(char *list, struct aok_ov_opts *o) {
    char *p = list;
    while (*p != '\0') {
        if (o->nlower >= AOK_OV_MAX_LOWER) {
            aok_ov_opts_free(o);
            return -3;
        }
        char *start = p;
        while (*p != '\0') {
            if (*p == '\\' && p[1] == ':') {
                memmove(p, p + 1, strlen(p + 1) + 1);
                p++;
                continue;
            }
            if (*p == ':')
                break;
            p++;
        }
        bool last = *p == '\0';
        if (!last)
            *p++ = '\0';
        if (*start == '\0') {
            aok_ov_opts_free(o);
            return -1;
        }
        o->lower[o->nlower] = strdup(start);
        if (o->lower[o->nlower] == NULL) {
            aok_ov_opts_free(o);
            return -3;
        }
        o->nlower++;
        if (last)
            break;
    }
    return 0;
}

int aok_ov_opts_parse(const char *data, struct aok_ov_opts *o) {
    if (data == NULL || o == NULL)
        return -1;
    if (strlen(data) > AOK_OV_MAX_OPT) {
        aok_ov_opts_free(o);
        return -3;
    }
    int rc = 0;
    const char *opt = data;
    while (*opt != '\0') {
        const char *end = strchr(opt, ',');
        size_t len = end != NULL ? (size_t) (end - opt) : strlen(opt);
        const char *eq = memchr(opt, '=', len);
        const char *val = eq != NULL ? eq + 1 : NULL;
        size_t klen = eq != NULL ? (size_t) (eq - opt) : len;

        if (klen == 8 && memcmp(opt, "lowerdir", 8) == 0) {
            if (val == NULL) { rc = -1; goto bad; }
            char *copy = strndup(val, len - 9);
            if (copy == NULL) { rc = -3; goto bad; }
            rc = split_lowers(copy, o);
            free(copy);
            if (rc < 0) goto bad;
        } else if (klen == 8 && memcmp(opt, "upperdir", 8) == 0) {
            if (val == NULL) { rc = -1; goto bad; }
            free(o->upper);
            o->upper = strndup(val, len - 9);
            if (o->upper == NULL) { rc = -3; goto bad; }
        } else if (klen == 7 && memcmp(opt, "workdir", 7) == 0) {
            if (val == NULL) { rc = -1; goto bad; }
            free(o->work);
            o->work = strndup(val, len - 8);
            if (o->work == NULL) { rc = -3; goto bad; }
        } else if (klen == 8 && memcmp(opt, "metacopy", 8) == 0) {
            if (val == NULL || parse_bool_on_off(val, len - 9, &o->metacopy) < 0) {
                rc = -1; goto bad;
            }
        } else if (klen == 5 && memcmp(opt, "index", 5) == 0) {
            if (val == NULL || parse_bool_on_off(val, len - 6, &o->index) < 0) {
                rc = -1; goto bad;
            }
        } else if (val == NULL && ((len == 2 && memcmp(opt, "ro", 2) == 0) ||
                    (len == 2 && memcmp(opt, "rw", 2) == 0) ||
                    (len == 8 && memcmp(opt, "volatile", 8) == 0) ||
                    (len == 9 && memcmp(opt, "nodirsync", 9) == 0) ||
                    (len == 9 && memcmp(opt, "userxattr", 9) == 0) ||
                    (len == 19 && memcmp(opt, "default_permissions", 19) == 0))) {
            if (len == 2 && opt[1] == 'o') o->readonly = true;
            if (len == 8) o->volatile_mount = true;
            if (len == 9) o->nodirsync = true;
            if (len == 9) o->userxattr = true;
        } else if (klen == 5 && memcmp(opt, "xattr", 5) == 0 && val != NULL) {
            // accepted spelling; no xattr translation in the fallback
        } else if (klen == 4 && memcmp(opt, "uuid", 4) == 0 && val != NULL) {
        } else {
            rc = -1; goto bad;
        }
        opt = end != NULL ? end + 1 : "";
    }

    if (o->nlower == 0) { rc = -2; goto bad; }
    if (o->upper != NULL && o->work == NULL) { rc = -2; goto bad; }
    if (o->upper != NULL) {
        if (o->upper[0] != '/' || o->work[0] != '/' ||
                strcmp(o->upper, o->work) == 0 ||
                (strncmp(o->work, o->upper, strlen(o->upper)) == 0 &&
                 o->work[strlen(o->upper)] == '/')) {
            rc = -2; goto bad;
        }
    }
    for (unsigned i = 0; i < o->nlower; i++)
        if (o->lower[i][0] != '/') { rc = -2; goto bad; }
    return 0;

bad:
    aok_ov_opts_free(o);
    return rc;
}
