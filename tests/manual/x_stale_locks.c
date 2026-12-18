// x_stale_locks -- runs /AOK/tests/x_stale_locks.sh, which checks that
// start-wayland.sh clears X display locks earlier sessions left in /tmp, so
// Xwayland gets :0 again rather than the first number no stale lock holds.
// The script prints a PASS or FAIL line per check; this passes its output
// through and fails when it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/x_stale_locks.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("x_stale_locks: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("x_stale_locks: PASS\n");
    return 0;
}
