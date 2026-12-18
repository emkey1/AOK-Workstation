// wayfire_decoration_mode -- runs /AOK/tests/wayfire_decoration_mode.sh,
// which checks that start-wayland.sh gives Wayfire server-side title bars
// (preferred_decoration_mode = server) in a new wayfire.ini and in one kept
// from before. With Wayfire's default, client, SDL 2 games hung before their
// window appeared. The script prints a PASS or FAIL line per check; this
// passes its output through and fails when it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/wayfire_decoration_mode.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("wayfire_decoration_mode: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("wayfire_decoration_mode: PASS\n");
    return 0;
}
