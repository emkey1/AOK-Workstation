// What a native program opens with O_NOFOLLOW is not followed, and with O_DIRECTORY
// is a directory, whichever architecture's program started it: dd's iflag=nofollow and
// iflag=directory say so, and `gzip` refuses a symlink by the first.
//
// Each architecture has its own numbers for the two. Native programs used arm64's in
// every guest until 2027-01-01, so that elsewhere neither did anything.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define TOOL "/AOK/native/smallclue"
static int failures;

static void expect(int want, const char *command) {
    char line[500];
    snprintf(line, sizeof(line), "%s > /dev/null 2>&1", command);
    int status = system(line);
    if (!WIFEXITED(status) || (WEXITSTATUS(status) == 0) != want) {
        printf("FAIL %s: status %#x, not %s\n", command, status, want ? "0" : "a failure");
        failures++;
    }
}

int main(void) {
    if (access(TOOL, X_OK) != 0) {
        printf("native_open_flags: SKIP (no %s)\n", TOOL);
        return 77;
    }
    char dir[] = "/tmp/native_open_flags.XXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    system("echo text > file; ln -s file link; mkdir sub");
    expect(1, TOOL " dd if=file iflag=nofollow");
    expect(1, TOOL " dd if=link");
    expect(0, TOOL " dd if=link iflag=nofollow");
    expect(0, TOOL " dd if=file iflag=directory");
    expect(1, TOOL " ls sub");
    expect(0, TOOL " gzip link");
    expect(1, TOOL " gzip -c file");
    chdir("/");
    char line[100];
    snprintf(line, sizeof(line), "rm -r %s", dir);
    system(line);
    printf(failures ? "native_open_flags: %d failures\n" : "native_open_flags: PASS\n", failures);
    return failures != 0;
}
