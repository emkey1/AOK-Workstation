#include "../lib/overlay_opts.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    struct aok_ov_opts o = {0};
    int rc;

    rc = aok_ov_opts_parse("lowerdir=/l:/u\\:v:/w,upperdir=/up,workdir=/wk,metacopy=off", &o);
    assert(rc == 0);
    assert(o.nlower == 3);
    assert(strcmp(o.lower[0], "/l") == 0);
    assert(strcmp(o.lower[1], "/u:v") == 0);
    assert(strcmp(o.lower[2], "/w") == 0);
    assert(strcmp(o.upper, "/up") == 0 && strcmp(o.work, "/wk") == 0);
    assert(!o.metacopy);
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=/l", &o);
    assert(rc == 0 && o.upper == NULL && o.work == NULL && o.nlower == 1);
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("upperdir=/up,workdir=/wk", &o);
    assert(rc == -2); // missing lowerdir
    assert(o.nlower == 0 && o.upper == NULL);

    rc = aok_ov_opts_parse("lowerdir=/l,upperdir=/up", &o);
    assert(rc == -2); // upperdir without workdir
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=/l,upperdir=/up,workdir=/up/sub", &o);
    assert(rc == -2); // workdir inside upperdir
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=/l,lowerdir=/l2:/l3", &o);
    assert(rc == 0 && o.nlower == 3 && strcmp(o.lower[2], "/l3") == 0);
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=l,metacopy=on", &o);
    assert(rc == -2); // relative path rejected before use (normalize first)
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=/l,metacopy=on", &o);
    assert(rc == 0 && o.metacopy);
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=/l,totallybogus=1", &o);
    assert(rc == -1); // unknown option refused like Linux
    aok_ov_opts_free(&o);

    rc = aok_ov_opts_parse("lowerdir=relative", &o);
    assert(rc == -2);
    aok_ov_opts_free(&o);

    printf("overlay_opts: all checks passed\n");
    return 0;
}
