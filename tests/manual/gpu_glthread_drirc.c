// gpu_glthread_drirc -- runs /AOK/tests/gpu_glthread_drirc.sh, which checks
// the drirc rule setup-gpu.sh installs to turn Mesa's glthread off on zink.
// With glthread on, every draw from client-side vertex arrays was dropped on
// the GPU (SuperTuxKart's text). The script prints a PASS or FAIL line per
// check; this passes its output through and fails when it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/gpu_glthread_drirc.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("gpu_glthread_drirc: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("gpu_glthread_drirc: PASS\n");
    return 0;
}
