// xfce_pointer -- runs /AOK/tests/xfce_pointer.sh, which checks that
// start-wayland.sh gives the Xfce desktop the mouse pointer chosen in Xfce's Mouse
// settings, and that the window to choose it in opens. The desktop kept Adwaita. The script prints a PASS
// or FAIL line per check; this passes its output through and fails when it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/xfce_pointer.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("xfce_pointer: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("xfce_pointer: PASS\n");
    return 0;
}
