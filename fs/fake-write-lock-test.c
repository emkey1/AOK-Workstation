// A fakefs write must not hold its SQLite lock across the host call it makes.
//
// iOS kills an app that is suspended holding a file lock in its shared
// container (RUNNINGBOARD 0xdead10cc). fakefs_rename used to run BEGIN
// IMMEDIATE, then the host rename, then COMMIT: a rename that was slow -- a
// backgrounded app's I/O is throttled -- held the lock past the suspension
// quiesce's two seconds, and 573 was killed with a guest thread in
// fakefs_rename -> renameatx_np (2026-12-17). db_begin_write now takes only
// the in-process writer mutex; the BEGIN runs at the transaction's first
// statement, after the host call (fs/fake-db.h).
//
// Host unit test, one meta.db in a scratch directory:
//   1. after db_begin_write, a second connection can still take the write
//      lock -- so the first holds none -- and after a statement it cannot;
//   2. the suspension quiesce drains with a write parked before its first
//      statement, and that write waits for the gate to come off before it
//      takes its lock;
//   3. the snapshot quiesce does wait for that write: it is a whole
//      operation, host call included.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sqlite3.h>
#include "fs/fake-db.h"

void ish_printk(const char *msg, ...) {
    va_list args;
    va_start(args, msg);
    vfprintf(stderr, msg, args);
    va_end(args);
}
void die(const char *msg, ...) {
    va_list args;
    va_start(args, msg);
    vfprintf(stderr, msg, args);
    va_end(args);
    abort();
}
int err_map(int err) {
    return -err;
}

static int failures = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        failures++; \
    } \
} while (0)

static char db_path[4096];
static struct fakefs_db fs;

// Can a second, independent connection take the database's write lock now?
// That is exactly what a held BEGIN IMMEDIATE (or any write) refuses.
static bool other_can_write(void) {
    sqlite3 *db;
    if (sqlite3_open(db_path, &db) != SQLITE_OK)
        return false;
    sqlite3_busy_timeout(db, 0);
    bool ok = sqlite3_exec(db, "begin immediate", NULL, NULL, NULL) == SQLITE_OK;
    if (ok)
        sqlite3_exec(db, "rollback", NULL, NULL, NULL);
    sqlite3_close(db);
    return ok;
}

static void sleep_ms(int ms) {
    usleep((useconds_t) ms * 1000);
}

// A write operation in another thread: db_begin_write, then the "host call"
// (a wait for `go`), then its first statement, then commit.
static atomic_int phase;     // 1 begun, 2 statement done, 3 committed
static atomic_bool go;

static void *writer(void *arg) {
    const char *path = arg;
    db_begin_write(&fs);
    atomic_store(&phase, 1);
    while (!atomic_load(&go))
        sleep_ms(5);
    struct ish_stat stat = {.mode = S_IFREG | 0644};
    path_create(&fs, path, &stat);
    atomic_store(&phase, 2);
    db_commit(&fs);
    atomic_store(&phase, 3);
    return NULL;
}

static pthread_t start_writer(const char *path) {
    atomic_store(&phase, 0);
    atomic_store(&go, false);
    pthread_t t;
    pthread_create(&t, NULL, writer, (void *) path);
    while (atomic_load(&phase) < 1)
        sleep_ms(5);
    return t;
}

int main(void) {
    char dir[] = "/tmp/fakefs-write-lock-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(db_path, sizeof(db_path), "%s/meta.db", dir);
    int root_fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (root_fd < 0 || fake_db_create_schema(db_path) < 0) {
        fprintf(stderr, "cannot set up %s\n", dir);
        return 1;
    }
    memset(&fs, 0, sizeof(fs));
    if (fake_db_init(&fs, db_path, root_fd) < 0) {
        fprintf(stderr, "fake_db_init failed\n");
        return 1;
    }

    // 1. No file lock until the first statement.
    CHECK(other_can_write(), "control: another connection cannot write an idle database");
    db_begin_write(&fs);
    CHECK(other_can_write(), "db_begin_write took the SQLite write lock before any statement");
    struct ish_stat stat = {.mode = S_IFDIR | 0755};
    CHECK(path_create(&fs, "", &stat) != 0, "path_create of the root failed");
    CHECK(!other_can_write(), "control: a write in progress did not hold the SQLite lock");
    db_commit(&fs);
    CHECK(other_can_write(), "the SQLite lock outlived the commit");
    // A rollback before any statement must leave things as clean.
    db_begin_write(&fs);
    db_rollback(&fs);
    CHECK(other_can_write(), "a statement-less rollback left a lock");

    // 2. The suspension gate drains past a write in its host call, and the
    //    write parks before taking its lock.
    pthread_t t = start_writer("/during-suspend");
    unsigned stragglers = 99;
    bool drained = fakefs_suspend_quiesce_begin(300, &stragglers);
    CHECK(drained && stragglers == 0,
          "suspension quiesce did not drain past a write in its host call (stragglers %u)", stragglers);
    atomic_store(&go, true);
    sleep_ms(200);
    CHECK(atomic_load(&phase) == 1, "a write took its SQLite lock under the suspension gate (phase %d)",
          atomic_load(&phase));
    CHECK(other_can_write(), "the SQLite lock is held under the suspension gate");
    fakefs_suspend_quiesce_end();
    pthread_join(t, NULL);
    CHECK(atomic_load(&phase) == 3, "the parked write did not finish after the gate came off");

    // 3. The snapshot gate waits for the whole operation.
    t = start_writer("/during-snapshot");
    stragglers = 0;
    drained = fakefs_quiesce_begin(200, &stragglers);
    CHECK(!drained && stragglers == 1,
          "snapshot quiesce did not wait for a write in its host call (drained %d stragglers %u)",
          drained, stragglers);
    atomic_store(&go, true);
    pthread_join(t, NULL);
    CHECK(atomic_load(&phase) == 3, "a write already under way did not finish under the snapshot gate");
    fakefs_quiesce_end();
    stragglers = 99;
    drained = fakefs_quiesce_begin(200, &stragglers);
    CHECK(drained && stragglers == 0, "an idle snapshot quiesce did not drain (stragglers %u)", stragglers);
    fakefs_quiesce_end();

    fake_db_deinit(&fs);
    char cmd[4200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "could not remove %s\n", dir);
    if (failures == 0)
        printf("fakefs_write_lock: ok\n");
    return failures == 0 ? 0 : 1;
}
