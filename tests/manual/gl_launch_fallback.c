// gl_launch_fallback -- runs /AOK/tests/gl_launch_fallback.sh, which
// checks aok-gl-launch, the launcher start-wayland.sh gives the desktop's
// menus: a program gets the GPU first and, failing on it within seconds,
// software GL. Before it every menu launch got software GL. The script prints
// a PASS or FAIL line per check; this passes its output through and fails
// when it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/gl_launch_fallback.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("gl_launch_fallback: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("gl_launch_fallback: PASS\n");
    return 0;
}
