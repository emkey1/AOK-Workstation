// login-records -- keeps the app's terminals in /run/utmp while a distribution
// boots.
//
// The app opens its terminal beside init, so its login is recorded before the
// guest's boot scripts have run, and they are what loses it: Devuan's bootmisc
// truncates /run/utmp, as it does on any machine, where nobody could have
// logged in yet. And a record that is not lost there may be a little later:
// util-linux's login files pts/1 under the ID "1", which is also the getty's on
// tty1, and one ID is one record. Either way `who` and `w` did not know of the
// terminal they were typed in.
//
// So for the first minutes of a boot this watches both files, and puts back a
// login that has gone from utmp and whose process is still there. A login that
// ended is left alone: what it leaves is a record of its end, or no process.
// wtmp is read as well because login does not create utmp, and because
// nothing truncates wtmp.
//
//     login-records [SECONDS]     how long to watch; 600 when not given
//
// The app starts it (guest_program_start in kernel/init.c). Nobody is expected
// to run it by hand. A native root does without: SmallCLUE's init keeps the
// logins that are newer than the boot.
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "utmp_rec.h"

#define MAX_LOGINS 64

struct logins {
    SmallclueUtmp rec[MAX_LOGINS];
    int count;
};

static int64_t boot_time(void) {
    long long when = 0;
    char line[256];
    FILE *f = fopen("/proc/stat", "r");
    if (f == NULL)
        return 0;
    // /proc/stat's lines for interrupts are longer than this: what is left of
    // one is read as a line of its own, and does not begin with "btime".
    while (fgets(line, sizeof(line), f) != NULL)
        if (sscanf(line, "btime %lld", &when) == 1)
            break;
    fclose(f);
    return when;
}

static bool alive(int32_t pid) {
    return pid > 0 && (kill(pid, 0) == 0 || errno == EPERM);
}

static int find(const struct logins *logins, const char *line) {
    for (int i = 0; i < logins->count; i++)
        if (strcmp(logins->rec[i].line, line) == 0)
            return i;
    return -1;
}

static bool newer(const SmallclueUtmp *a, const SmallclueUtmp *b) {
    return a->sec != b->sec ? a->sec > b->sec : a->usec > b->usec;
}

// What RECS say about who is logged in, on top of what is known.
static void learn(struct logins *logins, const SmallclueUtmp *recs, int n, int64_t boot) {
    for (int i = 0; i < n; i++) {
        const SmallclueUtmp *r = &recs[i];
        if (r->sec < boot || r->line[0] == '\0')
            continue;
        if (r->type != SMALLCLUE_UT_USER_PROCESS && r->type != SMALLCLUE_UT_DEAD_PROCESS)
            continue;
        int at = find(logins, r->line);
        if (at >= 0 && newer(&logins->rec[at], r))
            continue; // the other file knows better
        if (r->type == SMALLCLUE_UT_DEAD_PROCESS) {
            if (at >= 0)
                logins->rec[at] = logins->rec[--logins->count];
        } else if (at >= 0) {
            logins->rec[at] = *r;
        } else if (logins->count < MAX_LOGINS) {
            logins->rec[logins->count++] = *r;
        }
    }
}

static bool has_login(const SmallclueUtmp *recs, int n, const SmallclueUtmp *login) {
    for (int i = 0; i < n; i++)
        if (recs[i].type == SMALLCLUE_UT_USER_PROCESS && recs[i].pid == login->pid &&
                strcmp(recs[i].line, login->line) == 0)
            return true;
    return false;
}

static void watch_once(struct logins *logins, int64_t boot, off_t *wtmp_size) {
    // wtmp may be long, and says something new only when it has grown.
    struct stat st;
    SmallclueUtmp *recs = NULL;
    if (stat(SMALLCLUE_WTMP_PATH, &st) == 0 && st.st_size != *wtmp_size) {
        *wtmp_size = st.st_size;
        int n = smallclueUtmpReadAll(SMALLCLUE_WTMP_PATH, &recs);
        learn(logins, recs, n, boot);
        free(recs);
        recs = NULL;
    }
    int n = smallclueUtmpReadAll(SMALLCLUE_UTMP_PATH, &recs);
    // No file: the boot has not come to making it, with the owner it wants.
    if (n >= 0) {
        learn(logins, recs, n, boot);
        for (int i = logins->count - 1; i >= 0; i--) {
            SmallclueUtmp rec = logins->rec[i];
            if (!alive(rec.pid)) {
                logins->rec[i] = logins->rec[--logins->count];
                continue;
            }
            if (has_login(recs, n, &rec))
                continue;
            // Under the last four characters of the line, "ts/1", which no
            // getty's ID is.
            size_t len = strlen(rec.line);
            snprintf(rec.id, sizeof(rec.id), "%s", rec.line + (len > 4 ? len - 4 : 0));
            (void) smallclueUtmpPut(SMALLCLUE_UTMP_PATH, &rec);
        }
    }
    free(recs);
}

// For a save (kernel/native.h): started again it finds out what it knew, so
// there is no state to read back, but saying so keeps it off the list of
// programs whose work a resume lost.
char *native_login_records_ckpt_dump(void) {
    return strdup("login-records");
}

int native_login_records_main(int argc, char *const argv[], char *const envp[]) {
    (void) envp;
    long seconds = 600;
    if (argc > 1) {
        char *end;
        seconds = strtol(argv[1], &end, 10);
        if (argc > 2 || *end != '\0' || end == argv[1] || seconds < 0) {
            fprintf(stderr, "usage: login-records [SECONDS]\n");
            return 2;
        }
    }
    struct logins *logins = calloc(1, sizeof(*logins));
    if (logins == NULL)
        return 1;
    int64_t boot = boot_time();
    off_t wtmp_size = -1;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        watch_once(logins, boot, &wtmp_size);
        clock_gettime(CLOCK_MONOTONIC, &now);
        long passed = (long) (now.tv_sec - start.tv_sec);
        if (passed >= seconds)
            break;
        // Often at first: the terminal's login and the truncation are seconds
        // apart. Rarely once a boot is likely to be over.
        struct timespec pause = {.tv_nsec = 250000000};
        if (passed >= 10)
            pause = (struct timespec) {.tv_sec = passed < 60 ? 1 : 5};
        nanosleep(&pause, NULL);
    }
    free(logins);
    return 0;
}
