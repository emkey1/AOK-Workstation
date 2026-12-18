// gpu_run_env -- runs /AOK/tests/gpu_run_env.sh, which checks that gpu-run
// (written by setup-gpu.sh) puts a program on zink and tells it OpenGL ES
// 3.0, which zink here does but for transform feedback. The script prints a
// PASS or FAIL line per check; this passes its output through and fails when
// it does.
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

int main(void) {
    int status = system("/bin/sh /AOK/tests/gpu_run_env.sh 2>&1");
    if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("gpu_run_env: FAIL (script status %d)\n", status);
        return 1;
    }
    printf("gpu_run_env: PASS\n");
    return 0;
}
