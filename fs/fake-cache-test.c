// What fakefs remembers of its metadata database (fs/fake-cache.h) is never out
// of date.
//
// The database is written by this process, on one connection for each thread,
// and by others: the Files extension, or a second `ish` on the same root. Host
// unit test, one meta.db in a scratch directory:
//   1. an answer given twice asks the database once, so there is a cache here
//      to be wrong;
//   2. each kind of write of this process's own shows at once, and does not
//      cost the answers it has nothing to do with;
//      (the same of extended attributes, or rather of having none);
//   3. each kind of write by a connection it does not know of shows at once;
//   4. with threads reading, threads writing and another process writing, no
//      reader sees a file go back to what it was, a writer always sees what it
//      wrote, and what the other process says it has written is there.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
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
    fputc('\n', stderr);
    abort();
}
int err_map(int err) {
    return -err;
}

static atomic_int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        if (atomic_fetch_add(&failures, 1) > 20) \
            abort(); \
    } \
} while (0)

static char db_path[4096];
static struct fakefs_db fs;
static bool checked;    // every answer is compared, so each asks the database

static void create(const char *path, uint32_t mode) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    struct ish_stat stat = {.mode = mode};
    db_begin_write(db);
    path_create(db, path, &stat);
    db_commit(db);
}

// Its mode, or -1.
static long mode_of(const char *path) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    struct ish_stat stat;
    db_begin_read(db);
    bool found = path_read_stat(db, path, &stat, NULL);
    db_commit(db);
    return found ? (long) stat.mode : -1;
}

static inode_t inode_of(const char *path) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    FAKEFS_LOCK_READ(db);
    inode_t inode = path_get_inode(db, path);
    FAKEFS_UNLOCK_READ(db);
    return inode;
}

static void chmod_inode(inode_t inode, uint32_t mode) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    struct ish_stat stat = {.mode = mode};
    db_begin_write(db);
    inode_write_stat(db, inode, &stat);
    db_commit(db);
}

// How often this thread's connection has run the lookups.
static int asked(void) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    return sqlite3_stmt_status(db->stmt.path_read_stat, SQLITE_STMTSTATUS_RUN, 0) +
           sqlite3_stmt_status(db->stmt.path_get_inode, SQLITE_STMTSTATUS_RUN, 0) +
           sqlite3_stmt_status(db->stmt.inode_read_stat, SQLITE_STMTSTATUS_RUN, 0) +
           sqlite3_stmt_status(db->stmt.xattr_get, SQLITE_STMTSTATUS_RUN, 0) +
           sqlite3_stmt_status(db->stmt.xattr_list, SQLITE_STMTSTATUS_RUN, 0);
}

#define REMEMBERED(expression, value) do { \
    int before = asked(); \
    long got = (long) (expression); \
    CHECK(got == (long) (value), "%s is %ld, not %ld", #expression, got, (long) (value)); \
    if (!checked) \
        CHECK(asked() == before, "%s asked the database", #expression); \
} while (0)

static void test_remembers(void) {
    create("/a", 0100644);
    CHECK(mode_of("/a") == 0100644, "/a has mode %lo", mode_of("/a"));
    REMEMBERED(mode_of("/a"), 0100644);
    CHECK(mode_of("/none") == -1, "/none is there");
    REMEMBERED(mode_of("/none"), -1);
    REMEMBERED(inode_of("/none"), 0);
    // One path long enough for every length of tail the hash has.
    char path[64] = "/";
    for (int i = 1; i < 40; i++) {
        path[i] = 'x';
        create(path, 0100000 + (uint32_t) i);
    }
    for (int turn = 0; turn < 2; turn++)
        for (int i = 1; i < 40; i++) {
            path[i + 1] = '\0';
            path[i] = 'x';
            CHECK(mode_of(path) == 0100000 + i, "%s has mode %lo", path, mode_of(path));
        }
}

static void test_own_writes(void) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    create("/bystander", 0100600);
    CHECK(mode_of("/bystander") == 0100600, "no /bystander");
    CHECK(mode_of("/w") == -1, "/w is there");

    create("/w", 0100644);
    CHECK(mode_of("/w") == 0100644, "a new file is not seen");
    REMEMBERED(mode_of("/bystander"), 0100600);

    inode_t inode = inode_of("/w");
    chmod_inode(inode, 0100755);
    CHECK(mode_of("/w") == 0100755, "a chmod is not seen: %lo", mode_of("/w"));
    REMEMBERED(mode_of("/bystander"), 0100600);

    CHECK(inode_of("/hard") == 0, "/hard is there");
    db_begin_write(db);
    path_link(db, "/w", "/hard");
    db_commit(db);
    CHECK(inode_of("/hard") == inode, "a link is not seen");
    chmod_inode(inode, 0100700);
    CHECK(mode_of("/hard") == 0100700, "a chmod is not seen by the other name");

    CHECK(inode_of("/moved") == 0, "/moved is there");
    db_begin_write(db);
    path_rename(db, "/hard", "/moved");
    db_commit(db);
    CHECK(inode_of("/moved") == inode && inode_of("/hard") == 0, "a rename is not seen");
    REMEMBERED(mode_of("/bystander"), 0100600);

    db_begin_write(db);
    path_unlink(db, "/moved");
    // Its own write is what a transaction sees.
    CHECK(path_get_inode(db, "/moved") == 0, "an unlink is not seen by the transaction");
    db_commit(db);
    CHECK(inode_of("/moved") == 0, "an unlink is not seen");

    // Not committed is not done.
    db_begin_write(db);
    path_unlink(db, "/w");
    db_rollback(db);
    CHECK(inode_of("/w") == inode, "a rollback is not seen");

    db_begin_write(db);
    path_unlink(db, "/w");
    db_commit(db);
    struct ish_stat stat;
    CHECK(inode_read_stat(db, inode, &stat), "the stat went with the name");
    db_begin_write(db);
    inode_cleanup(db, inode);
    db_commit(db);
    CHECK(!inode_read_stat(db, inode, &stat), "the stat is still there");
    REMEMBERED(mode_of("/bystander"), 0100600);

    // A directory takes everything below it along, asked about before or not.
    create("/dir", 040755);
    create("/dir/one", 0100001);
    create("/dir/two", 0100002);
    CHECK(mode_of("/dir/one") == 0100001 && mode_of("/new/one") == -1, "one");
    db_begin_write(db);
    path_rename(db, "/dir", "/new");
    db_commit(db);
    CHECK(mode_of("/dir") == -1 && mode_of("/dir/one") == -1 && mode_of("/dir/two") == -1, "the old directory is left");
    CHECK(mode_of("/new") == 040755 && mode_of("/new/one") == 0100001 && mode_of("/new/two") == 0100002,
          "the new directory is not whole");

    // More than one transaction keeps count of.
    char path[32];
    for (int i = 0; i < 40; i++) {
        snprintf(path, sizeof(path), "/many%d", i);
        CHECK(mode_of(path) == -1, "%s is there", path);
    }
    db_begin_write(db);
    for (int i = 0; i < 40; i++) {
        snprintf(path, sizeof(path), "/many%d", i);
        path_create(db, path, &(struct ish_stat) {.mode = 0100000 + (uint32_t) i});
    }
    db_commit(db);
    for (int i = 0; i < 40; i++) {
        snprintf(path, sizeof(path), "/many%d", i);
        CHECK(mode_of(path) == 0100000 + i, "%s has mode %lo", path, mode_of(path));
    }
}

static void foreign_exec(sqlite3 *db, const char *sql) {
    char *error = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &error) != SQLITE_OK)
        die("%s: %s", sql, error);
}

static sqlite3 *foreign_open(void) {
    sqlite3 *db;
    if (sqlite3_open(db_path, &db) != SQLITE_OK)
        die("cannot open %s", db_path);
    sqlite3_busy_timeout(db, 5000);
    return db;
}

static ssize_t xattr_of(inode_t inode, const char *name) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    char value[16];
    db_begin_read(db);
    ssize_t size = name == NULL ? inode_xattr_list(db, inode, NULL, 0) :
                                  inode_xattr_get(db, inode, name, value, sizeof(value));
    db_commit(db);
    return size;
}

#define ACL "system.posix_acl_access"
#define USER "user.x"
static void test_xattrs(void) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    create("/x", 0100640);
    create("/plain", 0100640);
    inode_t inode = inode_of("/x"), plain = inode_of("/plain");
    CHECK(xattr_of(inode, NULL) == 0 && xattr_of(plain, NULL) == 0, "a new file has attributes");
    REMEMBERED(xattr_of(inode, NULL), 0);
    REMEMBERED(xattr_of(inode, ACL), xattr_of(plain, ACL));

    db_begin_write(db);
    CHECK(inode_xattr_put(db, inode, USER, "abc", 3) == 0, "put");
    CHECK(inode_xattr_get(db, inode, USER, NULL, 0) == 3, "a transaction does not see its attribute");
    db_commit(db);
    CHECK(xattr_of(inode, USER) == 3, "a new attribute is not seen");
    CHECK(xattr_of(inode, NULL) == sizeof(USER), "a new attribute is not listed");
    CHECK(xattr_of(inode, ACL) < 0, "it has an ACL");
    REMEMBERED(xattr_of(inode, ACL), xattr_of(plain, ACL));
    REMEMBERED(xattr_of(plain, NULL), 0);
    CHECK(mode_of("/x") == 0100640, "/x has mode %lo", mode_of("/x"));

    // What is known of the attributes is not taken from one stat to the next.
    chmod_inode(inode, 0100600);
    CHECK(mode_of("/x") == 0100600 && xattr_of(inode, USER) == 3, "a chmod lost the attributes");

    db_begin_write(db);
    inode_xattr_remove(db, inode, USER);
    db_commit(db);
    CHECK(xattr_of(inode, USER) < 0 && xattr_of(inode, NULL) == 0, "a removed attribute is still there");

    // Another's.
    sqlite3 *other = foreign_open();
    char sql[256];
    snprintf(sql, sizeof(sql), "insert into xattrs values (%llu, cast('" ACL "' as blob), x'0102')", (unsigned long long) inode);
    foreign_exec(other, sql);
    CHECK(xattr_of(inode, ACL) == 2, "another's ACL is not seen");
    foreign_exec(other, "delete from xattrs");
    CHECK(xattr_of(inode, ACL) < 0, "another's ACL is still there");
    sqlite3_close(other);
}

static void test_foreign_writes(void) {
    sqlite3 *other = foreign_open();
    create("/f", 0100644);
    inode_t inode = inode_of("/f");
    for (int i = 0; i < 50; i++) {
        char sql[256];
        CHECK(inode_of("/g") == 0, "/g is there");
        snprintf(sql, sizeof(sql), "insert into paths values (cast('/g' as blob), %llu)", (unsigned long long) inode);
        foreign_exec(other, sql);
        CHECK(inode_of("/g") == inode, "another's create is not seen");
        foreign_exec(other, "delete from paths where path = cast('/g' as blob)");
        CHECK(inode_of("/g") == 0, "another's unlink is not seen");
        snprintf(sql, sizeof(sql), "update stats set stat = x'%02x810000000000000000000000000000' where inode = %llu",
                 i, (unsigned long long) inode);
        CHECK(mode_of("/f") != 0x8100 + i, "/f has the mode already");
        foreign_exec(other, sql);
        CHECK(mode_of("/f") == 0x8100 + i, "another's chmod is not seen");
        // The two in one gap between lookups: only one of them is known of.
        snprintf(sql, sizeof(sql), "update stats set stat = x'%02x820000000000000000000000000000' where inode = %llu",
                 i, (unsigned long long) inode);
        foreign_exec(other, sql);
        create(i & 1 ? "/h" : "/i", 0100644);
        CHECK(mode_of("/f") == 0x8200 + i, "another's chmod is lost behind one's own write");
        REMEMBERED(mode_of("/f"), 0x8200 + i);
    }
    sqlite3_close(other);
}

// ------------------------------------------------------------------ at once
//
// A file's mode is a number that only grows. Each has one writer.
#define OWN_FILES 2
#define FILES (OWN_FILES + 1)      // the last is the other process's
#define SECONDS 2.0

static inode_t counters[FILES];
static atomic_bool stop;
static _Atomic uint32_t written[FILES];     // committed, by the word of the writer
static atomic_ulong reads, writes;

static const char *counter_path(int i) {
    static const char *const paths[FILES] = {"/count/0", "/count/1", "/count/2"};
    return paths[i];
}

static void *counting_reader(void *arg) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    uint32_t last[FILES] = {0};
    unsigned long n = 0;
    for (; !atomic_load(&stop); n++) {
        int i = (int) ((n + (uintptr_t) arg) % FILES);
        uint32_t least = atomic_load(&written[i]);
        uint32_t mode;
        if (n % 5 == 0) {
            struct ish_stat stat = {};
            FAKEFS_LOCK_READ(db);
            CHECK(inode_read_stat(db, counters[i], &stat), "counter %d has no stat", i);
            FAKEFS_UNLOCK_READ(db);
            mode = stat.mode;
        } else {
            mode = (uint32_t) mode_of(counter_path(i));
        }
        CHECK(mode >= last[i], "counter %d went from %u back to %u", i, last[i], mode);
        CHECK(mode >= least, "counter %d was written as %u and reads as %u", i, least, mode);
        last[i] = mode;
        // Names come and go beside it, and each is one of its two states.
        if (n % 7 == 0) {
            inode_t inode = inode_of("/count/name");
            CHECK(inode == 0 || inode == counters[0], "a name of inode %llu", (unsigned long long) inode);
        }
    }
    atomic_fetch_add(&reads, n);
    return NULL;
}

static void *counting_writer(void *arg) {
    struct fakefs_db *db = fakefs_db_thread(&fs);
    int i = (int) (uintptr_t) arg;
    uint32_t count = 0;
    while (!atomic_load(&stop)) {
        chmod_inode(counters[i], ++count);
        atomic_store(&written[i], count);
        CHECK(mode_of(counter_path(i)) == (long) count, "counter %d: a writer does not see its write", i);
        if (i == 0) {
            db_begin_write(db);
            if (count & 1)
                path_link(db, counter_path(0), "/count/name");
            else
                path_unlink(db, "/count/name");
            db_commit(db);
            CHECK(inode_of("/count/name") == (count & 1 ? counters[0] : 0), "a writer does not see its link");
        }
        if (count % 16 == 0)
            usleep(2000);
    }
    atomic_fetch_add(&writes, count);
    return NULL;
}

// The other process: counts, and says so on its standard output.
static int other_process(const char *path, const char *inode) {
    snprintf(db_path, sizeof(db_path), "%s", path);
    sqlite3 *db = foreign_open();
    sqlite3_stmt *update;
    sqlite3_prepare_v2(db, "update stats set stat = ? where inode = ?", -1, &update, NULL);
    for (uint32_t count = 1;; count++) {
        struct ish_stat stat = {.mode = count};
        sqlite3_bind_blob(update, 1, &stat, sizeof(stat), SQLITE_TRANSIENT);
        sqlite3_bind_int64(update, 2, atoll(inode));
        if (sqlite3_step(update) != SQLITE_DONE)
            die("the other process: %s", sqlite3_errmsg(db));
        sqlite3_reset(update);
        if (write(STDOUT_FILENO, &count, sizeof(count)) != sizeof(count))
            return 0;
        usleep(count % 8 == 0 ? 3000 : 50);
    }
}

static void *listener(void *arg) {
    uint32_t count;
    while (read((int) (uintptr_t) arg, &count, sizeof(count)) == sizeof(count))
        atomic_store(&written[FILES - 1], count);
    return NULL;
}

static void test_at_once(const char *self) {
    create("/count", 040755);
    for (int i = 0; i < FILES; i++) {
        create(counter_path(i), 0);
        counters[i] = inode_of(counter_path(i));
    }
    char inode[32];
    snprintf(inode, sizeof(inode), "%llu", (unsigned long long) counters[FILES - 1]);
    int pipes[2];
    if (pipe(pipes) < 0)
        die("pipe");
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pipes[1], STDOUT_FILENO);
        close(pipes[0]);
        close(pipes[1]);
        execl(self, self, "count", db_path, inode, (char *) NULL);
        _exit(127);
    }
    close(pipes[1]);

    pthread_t threads[4 + OWN_FILES], listening;
    pthread_create(&listening, NULL, listener, (void *) (uintptr_t) pipes[0]);
    for (int i = 0; i < 4 + OWN_FILES; i++)
        pthread_create(&threads[i], NULL, i < 4 ? counting_reader : counting_writer,
                       (void *) (uintptr_t) (i < 4 ? i : i - 4));
    usleep((useconds_t) (SECONDS * 1e6));
    atomic_store(&stop, true);
    for (int i = 0; i < 4 + OWN_FILES; i++)
        pthread_join(threads[i], NULL);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    pthread_join(listening, NULL);
    close(pipes[0]);
    printf("%lu reads, %lu writes, %u by the other process\n",
           atomic_load(&reads), atomic_load(&writes), atomic_load(&written[FILES - 1]));
    CHECK(atomic_load(&written[FILES - 1]) > 10, "the other process wrote next to nothing");
    CHECK(atomic_load(&writes) > 10, "the writers wrote next to nothing");
}

int main(int argc, char **argv) {
    if (argc == 4)
        return other_process(argv[2], argv[3]);
    const char *knob = getenv("ISH_FAKEFS_CACHE");
    checked = knob != NULL && strcmp(knob, "check") == 0;
    char dir[] = "/tmp/fakefs-cache-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(db_path, sizeof(db_path), "%s/meta.db", dir);
    int root_fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (root_fd < 0 || fake_db_create_schema(db_path) < 0 || fake_db_init(&fs, db_path, root_fd) < 0) {
        fprintf(stderr, "cannot set up %s\n", dir);
        return 1;
    }
    CHECK(fs.cache != NULL, "there is no cache");
    test_remembers();
    test_own_writes();
    test_xattrs();
    test_foreign_writes();
    test_at_once(argv[0]);
    fake_db_deinit(&fs);

    close(root_fd);
    char path[4200];
    const char *const suffixes[] = {"", "-wal", "-shm"};
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s%s", db_path, suffixes[i]);
        unlink(path);
    }
    rmdir(dir);
    if (failures == 0)
        printf("fakefs_cache: ok\n");
    return failures == 0 ? 0 : 1;
}
