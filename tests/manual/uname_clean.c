// uname hands over its strings and nothing else.
//
// AOK's had what was on its own stack past the end of three of them, which is
// AOK's memory, pointers included, for any program to read.
// And /proc/sys/kernel/version is uname's, where it was empty.
//
// Build: gcc -O2 -o uname_clean uname_clean.c
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static int failures;

static void field(const char *name, const char *s, size_t size) {
    size_t len = strnlen(s, size);
    if (len == size || len == 0) {
        printf("  FAIL: %s is %s\n", name, len ? "not ended" : "empty");
        failures++;
    }
    for (size_t i = len; i < size; i++)
        if (s[i] != 0) {
            printf("  FAIL: %s has %#x at %zu, past its end at %zu\n", name, (unsigned char) s[i], i, len);
            failures++;
            return;
        }
}

static void same(const char *path, const char *want) {
    char line[256] = "";
    FILE *f = fopen(path, "r");
    if (f == NULL || fgets(line, sizeof(line), f) == NULL)
        line[0] = '\0';
    if (f != NULL)
        fclose(f);
    line[strcspn(line, "\n")] = '\0';
    if (strcmp(line, want) != 0) {
        printf("  FAIL: %s is \"%s\", not \"%s\"\n", path, line, want);
        failures++;
    }
}

int main(void) {
    struct utsname u;
    for (int i = 0; i < 3; i++) {
        memset(&u, 0x5a, sizeof(u));
        if (uname(&u) != 0)
            return 1;
        field("sysname", u.sysname, sizeof(u.sysname));
        field("nodename", u.nodename, sizeof(u.nodename));
        field("release", u.release, sizeof(u.release));
        field("version", u.version, sizeof(u.version));
        field("machine", u.machine, sizeof(u.machine));
        field("domainname", u.domainname, sizeof(u.domainname));
        getppid();
    }
    same("/proc/sys/kernel/version", u.version);
    same("/proc/sys/kernel/osrelease", u.release);
    same("/proc/sys/kernel/ostype", u.sysname);
    printf("uname_clean: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
