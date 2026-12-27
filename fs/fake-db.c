#include <string.h>
#include <sys/stat.h>
#include <pthread.h>
#include <time.h>
#include "kernel/errno.h"
#include "debug.h"
#include "misc.h"
#include "fs/fake-cache.h"
#include "fs/fake-db.h"
#include "fs/sqlutil.h"

static void db_check_error(struct fakefs_db *fs) {
    int errcode = sqlite3_errcode(fs->db);
    switch (errcode) {
        case SQLITE_OK:
        case SQLITE_ROW:
        case SQLITE_DONE:
            break;

        default:
            printk("ERROR: sqlite error: %s.  Probable filesystem corruption.  Backup and reinstall.", sqlite3_errmsg(fs->db));
                         //die("sqlite error: %s", sqlite3_errmsg(fs->db));
    }
}

static sqlite3_stmt *db_prepare(struct fakefs_db *fs, const char *stmt) {
    sqlite3_stmt *statement;
    sqlite3_prepare_v2(fs->db, stmt, strlen(stmt) + 1, &statement, NULL);
    db_check_error(fs);
    return statement;
}

bool db_exec(struct fakefs_db *fs, sqlite3_stmt *stmt) {
    db_txn_begin_sql();
    int err = sqlite3_step(stmt);
    db_check_error(fs);
    return err == SQLITE_ROW;
}
void db_reset(struct fakefs_db *fs, sqlite3_stmt *stmt) {
    sqlite3_reset(stmt);
    db_check_error(fs);
}
void db_exec_reset(struct fakefs_db *fs, sqlite3_stmt *stmt) {
    db_exec(fs, stmt);
    db_reset(fs, stmt);
}

// The quiesce gates; see the contract in fake-db.h. Deliberately raw pthread
// primitives rather than the emulator's lock_t/cond_t: the quiescing side runs
// on the host UI thread, where `current` is NULL and the task-aware
// interruptible waits do not apply.
//
// Two counts, because the two callers want two different things:
//
//   ops_in_flight    write operations, from db_begin_write to their commit or
//                    rollback -- the host operation they make included. A
//                    snapshot waits for these, so the files and the database
//                    describe one instant.
//   locks_in_flight  SQL transactions open on a connection, which is to say a
//                    SQLite file lock held, from the first statement each
//                    runs (its BEGIN is deferred to there, db_txn_begin_sql).
//                    iOS kills an app suspended holding one, RUNNINGBOARD
//                    0xdead10cc, so the suspension waits for these alone.
//
// A write's host operation comes before its first statement in every fakefs
// operation, so a host call that is slow -- a backgrounded app's I/O is
// throttled -- holds the in-process writer mutex but no file lock. It used to
// hold both: BEGIN IMMEDIATE ran in db_begin_write, the suspension quiesce gave
// up on the straggler after two seconds, and 573 was killed with a guest
// thread in fakefs_rename -> renameatx_np (2026-12-17, iPhone17,1).
static pthread_mutex_t quiesce_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t quiesce_cond = PTHREAD_COND_INITIALIZER;
static bool quiesce_full;       // fakefs_quiesce_begin: a snapshot
static bool quiesce_locks;      // fakefs_suspend_quiesce_begin: a suspension
static unsigned ops_in_flight = 0;
static unsigned locks_in_flight = 0;

// A new transaction of either kind parks while either gate is engaged. Called
// before taking fs->lock, so a task parked here owns nothing.
static void quiesce_wait_entry_locked(void) {
    while (quiesce_full || quiesce_locks)
        pthread_cond_wait(&quiesce_cond, &quiesce_mutex);
}

static void read_txn_enter(void) {
    pthread_mutex_lock(&quiesce_mutex);
    quiesce_wait_entry_locked();
    locks_in_flight++;
    pthread_mutex_unlock(&quiesce_mutex);
}

static void write_op_enter(void) {
    pthread_mutex_lock(&quiesce_mutex);
    quiesce_wait_entry_locked();
    ops_in_flight++;
    pthread_mutex_unlock(&quiesce_mutex);
}

// A write about to take its file lock. Under a suspension it waits here
// instead -- holding fs->lock, the in-process writer mutex, which no file lock
// is and which nothing that quiesces takes. Under a snapshot it goes on: the
// snapshot is waiting for it to finish.
static void write_lock_enter(void) {
    pthread_mutex_lock(&quiesce_mutex);
    while (quiesce_locks)
        pthread_cond_wait(&quiesce_cond, &quiesce_mutex);
    locks_in_flight++;
    pthread_mutex_unlock(&quiesce_mutex);
}

static void quiesce_leave(bool op, bool lock) {
    if (!op && !lock)
        return;
    pthread_mutex_lock(&quiesce_mutex);
    if (op && ops_in_flight > 0)
        ops_in_flight--;
    if (lock && locks_in_flight > 0)
        locks_in_flight--;
    pthread_cond_broadcast(&quiesce_cond);
    pthread_mutex_unlock(&quiesce_mutex);
}

static bool quiesce_drain(bool *gate, bool count_ops, unsigned timeout_ms, unsigned *still_in_flight) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long) (timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&quiesce_mutex);
    *gate = true;
    int err = 0;
    while ((locks_in_flight > 0 || (count_ops && ops_in_flight > 0)) && err == 0)
        err = pthread_cond_timedwait(&quiesce_cond, &quiesce_mutex, &deadline);
    unsigned remaining = count_ops && ops_in_flight > locks_in_flight ? ops_in_flight : locks_in_flight;
    pthread_mutex_unlock(&quiesce_mutex);

    if (still_in_flight != NULL)
        *still_in_flight = remaining;
    // A straggler is possible and must not hang the caller: a transaction can
    // stay open across a blocking host operation (opening a FIFO with no peer,
    // say), and the caller is running out its own deadline.
    return remaining == 0;
}

bool fakefs_quiesce_begin(unsigned timeout_ms, unsigned *still_in_flight) {
    return quiesce_drain(&quiesce_full, true, timeout_ms, still_in_flight);
}

bool fakefs_suspend_quiesce_begin(unsigned timeout_ms, unsigned *still_in_flight) {
    return quiesce_drain(&quiesce_locks, false, timeout_ms, still_in_flight);
}

void fakefs_quiesce_end(void) {
    pthread_mutex_lock(&quiesce_mutex);
    quiesce_full = false;
    pthread_cond_broadcast(&quiesce_cond);
    pthread_mutex_unlock(&quiesce_mutex);
}

void fakefs_suspend_quiesce_end(void) {
    pthread_mutex_lock(&quiesce_mutex);
    quiesce_locks = false;
    pthread_cond_broadcast(&quiesce_cond);
    pthread_mutex_unlock(&quiesce_mutex);
}

// The lockstats clock starts AFTER the entry gate: the quiesce gate is a
// different (and much rarer) wait, and folding it in would inflate the lock
// numbers every time the app suspends.
// A thread holds at most one fakefs transaction at a time, so how that
// transaction was acquired can ride on the thread rather than on the
// connection (which the fallback path shares between threads).
static _Thread_local bool txn_exclusive;
// Between db_begin_write and its commit or rollback.
static _Thread_local bool txn_writing;
// A transaction whose BEGIN has not run yet: the connection it will run on.
// NULL once it has (txn_sql_open), and outside a transaction.
static _Thread_local struct fakefs_db *txn_sql_pending;
// This thread's transaction holds a SQLite lock: its BEGIN has run.
static _Thread_local bool txn_sql_open;
// For the cache: the database a read transaction reads, if that is known, and
// what a write has changed.
static _Thread_local struct fakefs_stamp txn_read_stamp;
static _Thread_local bool txn_read_stamped;
static _Thread_local struct fakefs_cache_write txn_changes;

static struct fakefs_cache *db_cache(struct fakefs_db *fs) {
    return fakefs_db_shared(fs)->cache;
}

static void db_begin_locked(struct fakefs_db *fs, struct lock_site *site, bool exclusive) {
    // A read on the primary connection passes the gate here, before it takes
    // the mutex that the writes a snapshot waits for want. On a pooled one it
    // holds nothing, and passes it at its first statement, if it runs any.
    if (exclusive)
        write_op_enter();
    else if (fs->shared == NULL)
        read_txn_enter();
    txn_exclusive = exclusive;
    // A read transaction on a pooled connection touches nothing shared: its own
    // handle, its own statements, its own WAL snapshot. Only writers need the
    // mutex, and only against each other.
    if (!exclusive && fs->shared != NULL) {
        if (fakefs_lockstats_on)
            lockstats_held(site, fs, lockstats_now());
        return;
    }
    if (!fakefs_lockstats_on) {
        sqlite3_mutex_enter(fs->lock);
        return;
    }
    uint64_t t0 = lockstats_now();
    sqlite3_mutex_enter(fs->lock);
    lockstats_held(site, fs, t0);
}

// Release + account, keeping every atomic outside the critical section.
static void db_end_locked(struct fakefs_db *fs, bool exclusive) {
    if (!exclusive && fs->shared != NULL) {
        if (fakefs_lockstats_on)
            lockstats_account(fs, lockstats_now());
        return;
    }
    if (!fakefs_lockstats_on) {
        sqlite3_mutex_leave(fs->lock);
        return;
    }
    uint64_t t2 = lockstats_now();
    sqlite3_mutex_leave(fs->lock);
    lockstats_account(fs, t2);
}

// A statement of the transaction's own (begin, commit, rollback), stepped
// without db_txn_begin_sql -- which is what runs the begin.
static void db_exec_txn_stmt(struct fakefs_db *fs, sqlite3_stmt *stmt) {
    sqlite3_step(stmt);
    db_check_error(fs);
    sqlite3_reset(stmt);
    db_check_error(fs);
}

void db_txn_begin_sql(void) {
    struct fakefs_db *fs = txn_sql_pending;
    if (fs == NULL)
        return;
    txn_sql_pending = NULL;
    if (txn_exclusive) {
        write_lock_enter();
        db_exec_txn_stmt(fs, fs->stmt.begin_immediate);
        fakefs_cache_write_begin(&txn_changes, db_cache(fs), fs->db);
    } else {
        if (fs->shared != NULL)
            read_txn_enter();
        txn_read_stamped = db_cache(fs) != NULL && fakefs_cache_stamp(db_cache(fs), &txn_read_stamp);
        db_exec_txn_stmt(fs, fs->stmt.begin_deferred);
    }
    txn_sql_open = true;
}

void db_begin_read_at(struct fakefs_db *fs, struct lock_site *site) {
    db_begin_locked(fs, site, false);
    txn_sql_pending = fs;
    txn_sql_open = false;
    if (fs->shared == NULL)
        db_txn_begin_sql();
}

// The writer mutex now; the file lock at the first statement. See the gates
// above for why.
void db_begin_write_at(struct fakefs_db *fs, struct lock_site *site) {
    db_begin_locked(fs, site, true);
    txn_sql_pending = fs;
    txn_sql_open = false;
    txn_writing = true;
    txn_changes.cache = NULL;
}

static void db_end(struct fakefs_db *fs, sqlite3_stmt *end_stmt) {
    bool exclusive = txn_exclusive;
    bool had_lock = txn_sql_open;
    if (had_lock && exclusive && end_stmt == fs->stmt.commit) {
        fakefs_cache_commit_begin(&txn_changes);
        int err = sqlite3_step(end_stmt);
        db_check_error(fs);
        fakefs_cache_commit_end(&txn_changes, err == SQLITE_DONE);
        sqlite3_reset(end_stmt);
        db_check_error(fs);
    } else if (had_lock) {
        db_exec_txn_stmt(fs, end_stmt);
    }
    txn_sql_pending = NULL;
    txn_sql_open = false;
    txn_writing = false;
    txn_changes.cache = NULL;
    db_end_locked(fs, exclusive);
    // Either is a lock from its BEGIN, if that ran; a write is an operation
    // throughout.
    quiesce_leave(exclusive, had_lock);
}

void db_commit(struct fakefs_db *fs) {
    db_end(fs, fs->stmt.commit);
}
void db_rollback(struct fakefs_db *fs) {
    db_end(fs, fs->stmt.rollback);
}

void db_release_sql(struct fakefs_db *fs) {
    if (!txn_exclusive || !txn_sql_open)
        return;
    db_exec_txn_stmt(fs, fs->stmt.rollback);
    txn_sql_open = false;
    txn_sql_pending = fs;
    quiesce_leave(false, true);
}

static void bind_path(sqlite3_stmt *stmt, int i, const char *path) {
    sqlite3_bind_blob(stmt, i, path, strlen(path), SQLITE_TRANSIENT);
}

// One question the cache may answer, or be given the answer to.
struct cache_question {
    struct fakefs_cache *cache;     // NULL: ask the database only
    struct fakefs_stamp stamp;      // the database that is about to be read
    bool stamped;
    bool check;
};

// A write transaction asks the database: it alone sees what it has written.
static struct cache_question cache_question(struct fakefs_db *fs) {
    struct cache_question question = {.cache = txn_writing ? NULL : db_cache(fs)};
    if (question.cache != NULL)
        question.check = fakefs_cache_checked(question.cache);
    // Before the lookup: if the header still is this after the database was
    // asked as well, both were asked about one database.
    if (question.check)
        question.stamped = fakefs_cache_stamp(question.cache, &question.stamp);
    return question;
}

// Before asking the database. A read transaction that has begun reads the
// database as it was then.
static void cache_missed(struct cache_question *question) {
    if (question->cache == NULL)
        return;
    db_txn_begin_sql();
    question->stamped = txn_sql_open ? txn_read_stamped : fakefs_cache_stamp(question->cache, &question->stamp);
    if (txn_sql_open)
        question->stamp = txn_read_stamp;
}

// ISH_FAKEFS_CACHE=check: whether the answer had from the cache and the one had
// from the database after it are about one database, and so have to be the same.
static bool cache_comparable(struct cache_question *question) {
    struct fakefs_stamp now;
    return question->stamped && (!txn_sql_open || (txn_read_stamped && fakefs_stamp_same(&txn_read_stamp, &question->stamp))) &&
        fakefs_cache_stamp(question->cache, &now) && fakefs_stamp_same(&now, &question->stamp);
}

static inode_t path_get_inode_sql(struct fakefs_db *fs, const char *path) {
    // select inode from paths where path = ?
    bind_path(fs->stmt.path_get_inode, 1, path);
    inode_t inode = 0;
    if (db_exec(fs, fs->stmt.path_get_inode))
        inode = sqlite3_column_int64(fs->stmt.path_get_inode, 0);
    db_reset(fs, fs->stmt.path_get_inode);
    return inode;
}

inode_t path_get_inode(struct fakefs_db *fs, const char *path) {
    struct cache_question question = cache_question(fs);
    if (question.cache == NULL)
        return path_get_inode_sql(fs, path);
    struct fakefs_path_key key = fakefs_cache_key(question.cache, path);
    inode_t inode = 0;
    if (fakefs_cache_path(question.cache, &key, &inode, NULL) != FAKEFS_CACHE_MISS) {
        if (question.check) {
            inode_t really = path_get_inode_sql(fs, path);
            if (really != inode && cache_comparable(&question))
                die("fakefs cache: %s is inode %llu, not %llu", path,
                    (unsigned long long) really, (unsigned long long) inode);
        }
        return inode;
    }
    cache_missed(&question);
    inode = path_get_inode_sql(fs, path);
    if (question.stamped && sqlite3_errcode(fs->db) == SQLITE_OK)
        fakefs_cache_put_path(question.cache, &question.stamp, &key, inode);
    return inode;
}

// Whether there is a stat, in `stat`; and in `inode`, whether there is a path.
static bool path_read_stat_sql(struct fakefs_db *fs, const char *path, struct ish_stat *stat, inode_t *inode) {
    // select paths.inode, stat from paths left join stats on ... where path = ?
    bind_path(fs->stmt.path_read_stat, 1, path);
    bool exists = false;
    *inode = 0;
    if (db_exec(fs, fs->stmt.path_read_stat)) {
        *inode = sqlite3_column_int64(fs->stmt.path_read_stat, 0);
        const void *blob = sqlite3_column_blob(fs->stmt.path_read_stat, 1);
        exists = blob != NULL;
        if (exists)
            memcpy(stat, blob, sizeof(*stat));
    }
    db_reset(fs, fs->stmt.path_read_stat);
    return exists;
}

bool path_read_stat(struct fakefs_db *fs, const char *path, struct ish_stat *stat, inode_t *inode) {
    struct ish_stat found_stat;
    inode_t found_inode = 0;
    bool exists;
    struct cache_question question = cache_question(fs);
    if (question.cache == NULL) {
        exists = path_read_stat_sql(fs, path, &found_stat, &found_inode);
    } else {
        struct fakefs_path_key key = fakefs_cache_key(question.cache, path);
        enum fakefs_cache_answer answer = fakefs_cache_path(question.cache, &key, &found_inode, &found_stat);
        exists = answer == FAKEFS_CACHE_FOUND;
        if (answer == FAKEFS_CACHE_MISS) {
            cache_missed(&question);
            exists = path_read_stat_sql(fs, path, &found_stat, &found_inode);
            if (question.stamped && sqlite3_errcode(fs->db) == SQLITE_OK) {
                fakefs_cache_put_path(question.cache, &question.stamp, &key, found_inode);
                if (exists)
                    fakefs_cache_put_inode(question.cache, &question.stamp, found_inode, &found_stat);
            }
        } else if (question.check) {
            struct ish_stat real_stat;
            inode_t real_inode;
            bool really = path_read_stat_sql(fs, path, &real_stat, &real_inode);
            if ((really != exists || (exists && (real_inode != found_inode ||
                        memcmp(&real_stat, &found_stat, sizeof(real_stat)) != 0))) && cache_comparable(&question))
                die("fakefs cache: %s is inode %llu mode %o, not %llu mode %o", path,
                    (unsigned long long) real_inode, really ? real_stat.mode : 0,
                    (unsigned long long) found_inode, exists ? found_stat.mode : 0);
        }
    }
    if (exists && inode)
        *inode = found_inode;
    if (exists && stat)
        *stat = found_stat;
    return exists;
}
static inode_t fakefs_next_inode_init(struct fakefs_db *fs);

// Returns 0 if no inode could be claimed, in which case nothing was written and
// the caller must fail the operation rather than commit a half-made file.
//
// The stats insert is a plain `insert`, so it fails with SQLITE_CONSTRAINT when
// the inode is already taken -- and db_check_error only printk()s, so that used
// to pass unnoticed: the `insert or replace into paths` below it ran anyway and
// bound the new path to a *pre-existing* inode belonging to some other file.
// The new path then reads that file's stat blob. When the blob says S_IFDIR and
// the new host entry is an ordinary file, the result cannot be removed by
// anything: rmdir(2) gets the host's ENOTDIR, unlink(2) the metadata's EISDIR.
// Seen in the field as a gcc temporary, /tmp/ccKNBeAg.o, wearing the mode of
// the directory /rbind, which aborted every in-guest build that reused the name.
//
// next_inode is a per-fakefs_db counter kept in memory, so a second allocator
// on the same meta.db -- another ish process on the same root, or that root
// mounted twice -- hands out the very numbers this one is working through.
// Take the constraint failure as the signal it is: re-seed from the database
// and try again.
//
// A number is also never handed out twice, even after its file is gone. It
// used to be: the counter was seeded from max(stats.inode) + 1, so deleting the
// newest file freed its number for the next file or directory -- at the next
// boot, or within seconds in the Files extension, which remounts after a few
// idle seconds. The Files app names items by these numbers and keeps the names
// for days, so a delete, save, or move of a gone file landed on whatever had
// the number now (/run, recreated at every boot, was a likely heir). So every
// allocation also starts at, and advances, meta.next_inode -- in the same
// transaction as the stats row, and across every allocator on the root.
static inode_t next_inode_mark(struct fakefs_db *fs) {
    // select next_inode from meta
    inode_t mark = 0;
    db_txn_begin_sql();
    if (sqlite3_step(fs->stmt.next_inode_get) == SQLITE_ROW)
        mark = (inode_t) sqlite3_column_int64(fs->stmt.next_inode_get, 0);
    sqlite3_reset(fs->stmt.next_inode_get);
    // Past 32 bits the mount compacts (fakefs_inode_namespace_needs_compaction)
    return mark > UINT32_MAX ? 0 : mark;
}

inode_t inode_create(struct fakefs_db *fs, struct ish_stat *stat) {
    inode_t inode = 0;
    bool created = false;
    // Each retry re-seeds past every inode in the table, so it can only lose
    // again to a writer that committed in between; a couple of rounds is
    // already generous.
    for (int attempt = 0; attempt < 8; attempt++) {
        inode_t mark = next_inode_mark(fs);
        if (fakefs_db_shared(fs)->next_inode < mark)
            fakefs_db_shared(fs)->next_inode = mark;
        inode = fakefs_db_shared(fs)->next_inode++;
        // insert into stats (inode, stat) values (?, ?)
        sqlite3_bind_int64(fs->stmt.path_create_stat, 1, inode);
        sqlite3_bind_blob(fs->stmt.path_create_stat, 2, stat, sizeof(*stat), SQLITE_TRANSIENT);
        db_txn_begin_sql();
        int err = sqlite3_step(fs->stmt.path_create_stat);
        sqlite3_reset(fs->stmt.path_create_stat);
        if (err == SQLITE_DONE) {
            created = true;
            break;
        }
        // Extended result codes are off by default, but mask anyway so a build
        // that turns them on still recognizes SQLITE_CONSTRAINT_PRIMARYKEY.
        if ((err & 0xff) != SQLITE_CONSTRAINT) {
            db_check_error(fs);
            return 0;
        }
        fakefs_db_shared(fs)->next_inode = fakefs_next_inode_init(fs);
    }
    if (!created) {
        printk("ERROR: fakefs inode_create: could not claim a free inode\n");
        return 0;
    }
    // update meta set next_inode = max(coalesce(next_inode, 0), ?)
    sqlite3_bind_int64(fs->stmt.next_inode_put, 1, inode + 1);
    db_exec_reset(fs, fs->stmt.next_inode_put);
    fakefs_cache_changed_inode(&txn_changes, inode);
    // A new file has no attributes. Any row still keyed to this number
    // belonged to a file that is gone -- orphans are swept at mount, but a
    // number can come round again before then -- and must not be inherited.
    sqlite3_bind_int64(fs->stmt.xattr_drop_inode, 1, inode);
    db_exec_reset(fs, fs->stmt.xattr_drop_inode);
    return inode;
}

inode_t path_create(struct fakefs_db *fs, const char *path, struct ish_stat *stat) {
    inode_t inode = inode_create(fs, stat);
    if (inode != 0)
        path_add(fs, path, inode);
    return inode;
}

void path_add(struct fakefs_db *fs, const char *path, inode_t inode) {
    // insert or replace into paths values (?, ?)
    bind_path(fs->stmt.path_create_path, 1, path);
    sqlite3_bind_int64(fs->stmt.path_create_path, 2, inode);
    db_exec_reset(fs, fs->stmt.path_create_path);
    fakefs_cache_changed_path(&txn_changes, path);
}

static unsigned xattr_kind(const void *name, size_t len) {
    static const struct {
        const char *name;
        unsigned kind;
    } kinds[] = {
        {"security.capability", FAKEFS_XATTR_CAPABILITY},
        {"system.posix_acl_access", FAKEFS_XATTR_ACL_ACCESS},
        {"system.posix_acl_default", FAKEFS_XATTR_ACL_DEFAULT},
        {FAKEFS_XATTR_FLAGS, FAKEFS_XATTR_FILE_FLAGS},
    };
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++)
        if (len == strlen(kinds[i].name) && memcmp(name, kinds[i].name, len) == 0)
            return kinds[i].kind;
    return FAKEFS_XATTR_OTHER;
}

static unsigned inode_xattr_kinds_sql(struct fakefs_db *fs, inode_t inode) {
    // select name from xattrs where inode = ? order by name
    sqlite3_stmt *stmt = fs->stmt.xattr_list;
    sqlite3_bind_int64(stmt, 1, inode);
    unsigned kinds = 0;
    while (db_exec(fs, stmt))
        kinds |= xattr_kind(sqlite3_column_blob(stmt, 0), (size_t) sqlite3_column_bytes(stmt, 0));
    db_reset(fs, stmt);
    return kinds;
}

// Whether an inode is known to have no attribute of these kinds, which is what
// nearly every question about one comes to: the ACL of each directory on a path
// that is not the caller's, all of them for each line of `ls -l`.
static bool inode_lacks_xattrs(struct fakefs_db *fs, inode_t inode, unsigned kinds) {
    struct cache_question question = cache_question(fs);
    if (question.cache == NULL)
        return false;
    unsigned has;
    if (!fakefs_cache_xattrs(question.cache, inode, &has)) {
        // They are kept with the stat.
        struct ish_stat stat;
        if (!inode_read_stat(fs, inode, &stat))
            return false;
        cache_missed(&question);
        has = inode_xattr_kinds_sql(fs, inode);
        if (sqlite3_errcode(fs->db) != SQLITE_OK)
            return false;
        if (question.stamped)
            fakefs_cache_put_xattrs(question.cache, &question.stamp, inode, has);
    } else if (question.check) {
        unsigned really = inode_xattr_kinds_sql(fs, inode);
        if (really != has && cache_comparable(&question))
            die("fakefs cache: inode %llu has attributes %#x, not %#x", (unsigned long long) inode, really, has);
    }
    return (has & kinds) == 0;
}

ssize_t inode_xattr_get(struct fakefs_db *fs, inode_t inode, const char *name, void *value, size_t size) {
    if (inode_lacks_xattrs(fs, inode, xattr_kind(name, strlen(name))))
        return _ENODATA;
    // select value from xattrs where inode = ? and name = ?
    sqlite3_stmt *stmt = fs->stmt.xattr_get;
    sqlite3_bind_int64(stmt, 1, inode);
    sqlite3_bind_blob(stmt, 2, name, strlen(name), SQLITE_TRANSIENT);
    ssize_t res;
    if (!db_exec(fs, stmt)) {
        res = _ENODATA;
    } else {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        if (size == 0) {
            res = len;
        } else if ((size_t) len > size) {
            res = _ERANGE;
        } else {
            // A zero-length blob comes back as NULL.
            if (len > 0)
                memcpy(value, blob, (size_t) len);
            res = len;
        }
    }
    db_reset(fs, stmt);
    return res;
}

int inode_xattr_put(struct fakefs_db *fs, inode_t inode, const char *name, const void *value, size_t size) {
    // insert or replace into xattrs (inode, name, value) values (?, ?, ?)
    sqlite3_stmt *stmt = fs->stmt.xattr_put;
    sqlite3_bind_int64(stmt, 1, inode);
    sqlite3_bind_blob(stmt, 2, name, strlen(name), SQLITE_TRANSIENT);
    // An empty value is still a value: bind a zero-length blob, not the SQL
    // NULL that a NULL pointer would bind (and the column refuses).
    if (size == 0)
        sqlite3_bind_zeroblob(stmt, 3, 0);
    else
        sqlite3_bind_blob(stmt, 3, value, (int) size, SQLITE_TRANSIENT);
    db_txn_begin_sql();
    int err = sqlite3_step(stmt);
    sqlite3_reset(stmt);
    if (err != SQLITE_DONE) {
        db_check_error(fs);
        return _EIO;
    }
    fakefs_cache_changed_inode(&txn_changes, inode);
    if (strcmp(name, "security.capability") == 0)
        atomic_store(&fakefs_db_shared(fs)->xattr_caps_seen, true);
    else if (strncmp(name, "system.posix_acl_", 17) == 0)
        atomic_store(&fakefs_db_shared(fs)->xattr_acls_seen, true);
    else if (strcmp(name, FAKEFS_XATTR_FLAGS) == 0)
        atomic_store(&fakefs_db_shared(fs)->xattr_flags_seen, true);
    return 0;
}

ssize_t inode_xattr_list(struct fakefs_db *fs, inode_t inode, char *list, size_t size) {
    if (inode_lacks_xattrs(fs, inode, ~0u))
        return 0;
    // select name from xattrs where inode = ? order by name
    sqlite3_stmt *stmt = fs->stmt.xattr_list;
    sqlite3_bind_int64(stmt, 1, inode);
    size_t total = 0;
    ssize_t res = 0;
    while (db_exec(fs, stmt)) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        if (len <= 0)
            continue;
        if (size != 0) {
            if (total + (size_t) len + 1 > size) {
                res = _ERANGE;
                break;
            }
            memcpy(list + total, blob, (size_t) len);
            list[total + (size_t) len] = '\0';
        }
        total += (size_t) len + 1;
    }
    db_reset(fs, stmt);
    return res < 0 ? res : (ssize_t) total;
}

int inode_xattr_remove(struct fakefs_db *fs, inode_t inode, const char *name) {
    // delete from xattrs where inode = ? and name = ?
    sqlite3_stmt *stmt = fs->stmt.xattr_remove;
    sqlite3_bind_int64(stmt, 1, inode);
    sqlite3_bind_blob(stmt, 2, name, strlen(name), SQLITE_TRANSIENT);
    db_exec_reset(fs, stmt);
    fakefs_cache_changed_inode(&txn_changes, inode);
    return sqlite3_changes(fs->db) > 0 ? 0 : _ENODATA;
}

bool inode_exists(struct fakefs_db *fs, inode_t inode) {
    struct ish_stat stat;
    FAKEFS_LOCK_READ(fs);
    bool exists = inode_read_stat(fs, inode, &stat);
    FAKEFS_UNLOCK_READ(fs);
    return exists;
}

static bool inode_read_stat_sql(struct fakefs_db *fs, inode_t inode, struct ish_stat *stat) {
    // select stat from stats where inode = ?
    sqlite3_bind_int64(fs->stmt.inode_read_stat, 1, inode);
    bool exists = db_exec(fs, fs->stmt.inode_read_stat);
    if (exists)
        *stat = *(struct ish_stat *) sqlite3_column_blob(fs->stmt.inode_read_stat, 0);
    db_reset(fs, fs->stmt.inode_read_stat);
    return exists;
}

bool inode_read_stat(struct fakefs_db *fs, inode_t inode, struct ish_stat *stat) {
    struct cache_question question = cache_question(fs);
    if (question.cache == NULL)
        return inode_read_stat_sql(fs, inode, stat);
    if (fakefs_cache_inode(question.cache, inode, stat)) {
        if (question.check) {
            struct ish_stat real_stat = {};
            bool really = inode_read_stat_sql(fs, inode, &real_stat);
            if ((!really || memcmp(&real_stat, stat, sizeof(real_stat)) != 0) && cache_comparable(&question))
                die("fakefs cache: inode %llu has mode %o, not %o", (unsigned long long) inode,
                    real_stat.mode, stat->mode);
        }
        return true;
    }
    cache_missed(&question);
    bool exists = inode_read_stat_sql(fs, inode, stat);
    if (exists && question.stamped)
        fakefs_cache_put_inode(question.cache, &question.stamp, inode, stat);
    return exists;
}
void inode_write_stat(struct fakefs_db *fs, inode_t inode, struct ish_stat *stat) {
    // update stats set stat = ? where inode = ?
    sqlite3_bind_blob(fs->stmt.inode_write_stat, 1, stat, sizeof(*stat), SQLITE_TRANSIENT);
    sqlite3_bind_int64(fs->stmt.inode_write_stat, 2, inode);
    db_exec_reset(fs, fs->stmt.inode_write_stat);
    fakefs_cache_changed_inode(&txn_changes, inode);
}

void inode_cleanup(struct fakefs_db *fs, inode_t inode) {
    sqlite3_bind_int64(fs->stmt.try_cleanup_inode, 1, inode);
    db_exec_reset(fs, fs->stmt.try_cleanup_inode);
    fakefs_cache_changed_inode(&txn_changes, inode);
    // The attributes go with the stat: this is the last reference to a file
    // with no name left, so nothing can reach them again.
    sqlite3_bind_int64(fs->stmt.try_cleanup_xattrs, 1, inode);
    db_exec_reset(fs, fs->stmt.try_cleanup_xattrs);
}

void path_link(struct fakefs_db *fs, const char *src, const char *dst) {
    inode_t inode = path_get_inode(fs, src);
    if (inode == 0)
        die("fakefs link(%s, %s): nonexistent src path", src, dst);
    // insert or replace into paths (path, inode) values (?, ?)
    bind_path(fs->stmt.path_link, 1, dst);
    sqlite3_bind_int64(fs->stmt.path_link, 2, inode);
    db_exec_reset(fs, fs->stmt.path_link);
    fakefs_cache_changed_path(&txn_changes, dst);
}
inode_t path_unlink(struct fakefs_db *fs, const char *path) {
    inode_t inode = path_get_inode(fs, path);
    if (inode == 0) {
//        die("path_unlink(%s): nonexistent path", path);
        printk("ERROR: path_unlink(%s), nonexistent path\n", path);
        return(0);
    }
    // delete from paths where path = ?
    bind_path(fs->stmt.path_unlink, 1, path);
    db_exec_reset(fs, fs->stmt.path_unlink);
    fakefs_cache_changed_path(&txn_changes, path);
    return inode;
}
void path_rename(struct fakefs_db *fs, const char *src, const char *dst) {
    // update or replace paths set path = change_prefix(path, ? [len(src)], ? [dst])
    //  where (path >= ? [src plus /] and path < [src plus 0]) or path = ? [src]
    // arguments:
    // 1. length of src
    // 2. dst
    // 3. src plus /
    // 4. src plus 0
    // 5. src
    size_t src_len = strlen(src);
    sqlite3_bind_int64(fs->stmt.path_rename, 1, src_len);
    bind_path(fs->stmt.path_rename, 2, dst);
    char src_extra[src_len + 1];
    memcpy(src_extra, src, src_len);
    src_extra[src_len] = '/';
    sqlite3_bind_blob(fs->stmt.path_rename, 3, src_extra, src_len + 1, SQLITE_TRANSIENT);
    src_extra[src_len] = '0';
    sqlite3_bind_blob(fs->stmt.path_rename, 4, src_extra, src_len + 1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(fs->stmt.path_rename, 5, src_extra, src_len, SQLITE_TRANSIENT);
    db_exec_reset(fs, fs->stmt.path_rename);
    // One row is `src` itself, or it is the only thing left of a directory with
    // no row of its own. More are a directory's, and which is not known here.
    if (sqlite3_changes(fs->db) > 1 || path_get_inode_sql(fs, dst) == 0) {
        fakefs_cache_changed_all(&txn_changes);
    } else {
        fakefs_cache_changed_path(&txn_changes, src);
        fakefs_cache_changed_path(&txn_changes, dst);
    }
}

#if DEBUG_sql
static int trace_callback(unsigned UNUSED(why), void *UNUSED(fuck), void *stmt, void *_sql) {
    char *sql = _sql;
    printk("WARNING: %d sql trace: %s %s\n", current ? current->pid : -1, sqlite3_expanded_sql(stmt), sql[0] == '-' ? sql : "");
    return 0;
}
#endif

static void sqlite_func_change_prefix(sqlite3_context *context, int argc, sqlite3_value **args) {
    assert(argc == 3);
    const void *in_blob = sqlite3_value_blob(args[0]);
    size_t in_size = sqlite3_value_bytes(args[0]);
    size_t start = sqlite3_value_int64(args[1]);
    const void *replacement = sqlite3_value_blob(args[2]);
    size_t replacement_size = sqlite3_value_bytes(args[2]);
    size_t out_size = in_size - start + replacement_size;
    char *out_blob = sqlite3_malloc(out_size);
    memcpy(out_blob, replacement, replacement_size);
    memcpy(out_blob + replacement_size, in_blob + start, in_size - start);
    sqlite3_result_blob(context, out_blob, out_size, sqlite3_free);
}

static bool fakefs_inode_namespace_needs_compaction(struct fakefs_db *fs) {
    // meta.next_inode only ever grows, so it reaches the limit first.
    sqlite3_stmt *statement = db_prepare(fs, "select max(coalesce((select max(inode) from stats), 0), "
                                             "coalesce((select next_inode from meta), 0) - 1)");
    bool needs_compaction = false;
    if (sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_type(statement, 0) != SQLITE_NULL) {
        uint64_t max_inode = (uint64_t) sqlite3_column_int64(statement, 0);
        needs_compaction = max_inode > UINT32_MAX;
    }
    sqlite3_finalize(statement);
    return needs_compaction;
}

static inode_t fakefs_next_inode_init(struct fakefs_db *fs) {
    sqlite3_stmt *statement = db_prepare(fs, "select max(coalesce((select max(inode) from stats), 0), "
                                             "coalesce((select next_inode from meta), 0) - 1)");
    inode_t next_inode = 1;
    if (sqlite3_step(statement) == SQLITE_ROW)
        next_inode = (inode_t) sqlite3_column_int64(statement, 0) + 1;
    sqlite3_finalize(statement);
    if (next_inode == 0 || next_inode > UINT32_MAX)
        next_inode = 1;
    return next_inode;
}

extern int fakefs_rebuild(struct fakefs_db *fs, int root_fd);
extern int fakefs_migrate(struct fakefs_db *fs, int root_fd);

// Same base schema tools/fakefs.c's fakefs_import/fakefs_init_empty lay down
// for a fresh root (minus the synthetic root inode, which callers seed
// themselves via path_create once fake_db_init has prepared the statements) --
// needed because fake_db_init's migration path (fakefs_migrate) assumes these
// tables already exist rather than creating them from nothing.
int fake_db_create_schema(const char *db_path) {
    sqlite3 *db;
    int err = sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (err != SQLITE_OK)
        HANDLE_ERR_RET(db);
    EXEC_RET("pragma journal_mode=wal");
    EXEC_RET("begin");
    EXEC_RET("create table meta (id integer unique default 0, db_inode integer);"
             "insert into meta (db_inode) values (0);"
             "create table stats (inode integer primary key, stat blob);"
             "create table paths (path blob primary key, inode integer references stats(inode));"
             "create index inode_to_path on paths (inode, path);"
             FAKEFS_XATTRS_SCHEMA
             // v6 repairs what the v4/v5 rename passes stranded, v7 the inode
             // aliasing that concurrent allocators left, and v8 the two host
             // entries those rename passes could leave for one guest name; a
             // root created here never had unescaped names and has no history
             // to alias, so there is nothing for any of them to find. v9 is
             // the xattrs table, made just above.
             "pragma user_version=9;");
    EXEC_RET("commit");
    sqlite3_close(db);
    return 0;
}

// Every connection to a mount's meta.db carries the same statement cache.
static void db_prepare_statements(struct fakefs_db *fs) {
    fs->stmt.begin_deferred = db_prepare(fs, "begin deferred");
    fs->stmt.begin_immediate = db_prepare(fs, "begin immediate");
    fs->stmt.commit = db_prepare(fs, "commit");
    fs->stmt.rollback = db_prepare(fs, "rollback");
    fs->stmt.path_get_inode = db_prepare(fs, "select inode from paths where path = ?");
    fs->stmt.path_read_stat = db_prepare(fs, "select paths.inode, stat from paths left join stats on stats.inode = paths.inode where path = ?");
    fs->stmt.path_create_stat = db_prepare(fs, "insert into stats (inode, stat) values (?, ?)");
    fs->stmt.path_create_path = db_prepare(fs, "insert or replace into paths values (?, ?)");
    fs->stmt.inode_read_stat = db_prepare(fs, "select stat from stats where inode = ?");
    fs->stmt.inode_write_stat = db_prepare(fs, "update stats set stat = ? where inode = ?");
    fs->stmt.path_link = db_prepare(fs, "insert or replace into paths (path, inode) values (?, ?)");
    fs->stmt.path_unlink = db_prepare(fs, "delete from paths where path = ?");
    fs->stmt.path_rename = db_prepare(fs, "update or replace paths set path = change_prefix(path, ?, ?) "
            "where (path >= ? and path < ?) or path = ?");
    fs->stmt.path_from_inode = db_prepare(fs, "select path from paths where inode = ?");
    fs->stmt.try_cleanup_inode = db_prepare(fs, "delete from stats where inode = ? and not exists (select 1 from paths where inode = stats.inode)");
    fs->stmt.xattr_get = db_prepare(fs, "select value from xattrs where inode = ? and name = ?");
    fs->stmt.xattr_put = db_prepare(fs, "insert or replace into xattrs (inode, name, value) values (?, ?, ?)");
    fs->stmt.xattr_list = db_prepare(fs, "select name from xattrs where inode = ? order by name");
    fs->stmt.xattr_remove = db_prepare(fs, "delete from xattrs where inode = ? and name = ?");
    fs->stmt.xattr_drop_inode = db_prepare(fs, "delete from xattrs where inode = ?");
    fs->stmt.try_cleanup_xattrs = db_prepare(fs, "delete from xattrs where inode = ?1 and not exists (select 1 from paths where inode = ?1)");
    fs->stmt.next_inode_get = db_prepare(fs, "select next_inode from meta");
    fs->stmt.next_inode_put = db_prepare(fs, "update meta set next_inode = max(coalesce(next_inode, 0), ?)");
}

// Session pragmas. journal_mode is a property of the database file, not of the
// connection, so it is set once at mount; these are per-connection and have to
// be repeated on every extra handle.
//
// mmap_size is there because of Apple's libsqlite3, not sqlite. Its
// sqlite3VdbeReset calls sqlite3_db_release_memory on EVERY statement reset,
// which marks the whole page cache purgeable (mach_vm_purgable_control), and
// under memory pressure the kernel takes it. Every lookup then re-reads its
// b-tree path from the file with pread, so a stat costs one read per tree
// level and the price grows with the database: on a 219k-path root, under
// pressure level WARN, an indexed path lookup measured 91 us on the host
// against 40 us on a 24k-path root, and a guest whole-root scan ran at ~500 us
// an entry. Mapped pages are the OS's own file cache and survive that; the same
// lookup measured 25 us. Pages still in the WAL go through the page cache as
// before, and sqlite keeps the mapping coherent across connections and
// processes itself (the File Provider extension opens this file too). iOS's
// libsqlite3 clamps the size to 20 MiB (the pragma answers 20971520 in the
// simulator runtime), which maps all of a ~25k-path root's database and the
// first 20 MiB of a bigger one; macOS takes the full 256 MiB.
static void db_set_session_pragmas(struct fakefs_db *fs) {
    static const char *const pragmas[] = {
        "pragma synchronous=NORMAL",
        "pragma journal_size_limit=1048576",
        "pragma foreign_keys=true",
        "pragma mmap_size=268435456",
    };
    for (size_t i = 0; i < sizeof(pragmas) / sizeof(pragmas[0]); i++) {
        sqlite3_stmt *statement = db_prepare(fs, pragmas[i]);
        db_check_error(fs);
        sqlite3_step(statement);
        db_check_error(fs);
        sqlite3_finalize(statement);
    }
}

// A second (third, ...) handle on an already-migrated database: no schema work,
// no next_inode seeding, just an equivalent connection with its own statements.
int fake_db_open_conn(struct fakefs_db *conn, const char *db_path) {
    int err = sqlite3_open_v2(db_path, &conn->db, SQLITE_OPEN_READWRITE, NULL);
    if (err != SQLITE_OK) {
        printk("ERROR: sqlite3 opening extra fakefs connection: %s\n", sqlite3_errmsg(conn->db));
        sqlite3_close(conn->db);
        conn->db = NULL;
        return _EINVAL;
    }
    sqlite3_busy_timeout(conn->db, 1000);
    sqlite3_create_function(conn->db, "change_prefix", 3, SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL, sqlite_func_change_prefix, NULL, NULL);
    db_set_session_pragmas(conn);
    db_prepare_statements(conn);
    return 0;
}

void fake_db_close_conn(struct fakefs_db *conn) {
    fake_db_finalize_statements(conn);
    if (conn->db != NULL)
        sqlite3_close(conn->db);
    conn->db = NULL;
}

// See fake-db.h. A connection of its own, because taking the lock depends on
// being the first thing it does: in exclusive locking mode the first access
// asks for the database file's exclusive lock, and in WAL mode every open
// connection, in any process, holds that file's shared lock for as long as it
// is open. SQLite counts the connections of this process too.
bool fake_db_forget_orphans(const char *db_path) {
    sqlite3 *db;
    bool alone = false;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK) {
        // The close leaves the log for the mount that follows, which reads it
        // either way: a checkpoint here would be an fsync more at every boot.
        sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL);
        sqlite3_busy_timeout(db, 0);
        // Fails, and is then left to the next mount, if anyone else has it, or
        // if the schema is too old to have these tables (the mount migrates it).
        alone = sqlite3_exec(db,
                "pragma locking_mode=exclusive;"
                "begin immediate;"
                "delete from stats where not exists (select 1 from paths where inode = stats.inode);"
                "delete from xattrs where not exists (select 1 from paths where inode = xattrs.inode);"
                "commit", NULL, NULL, NULL) == SQLITE_OK;
    }
    sqlite3_close(db);
    return alone;
}

int fake_db_init(struct fakefs_db *fs, const char *db_path, int root_fd) {
    // Reads ISH_FAKEFS_LOCKSTATS once, before this mount can serve any
    // transaction -- and from here rather than main.c so the app build gets
    // the same knob as the CLI.
    static pthread_once_t lockstats_once = PTHREAD_ONCE_INIT;
    pthread_once(&lockstats_once, lockstats_init);
    fs->cache = NULL;
    int err = sqlite3_open_v2(db_path, &fs->db, SQLITE_OPEN_READWRITE, NULL);
    if (err != SQLITE_OK) {
        printk("ERROR: sqlite3 opening database: %s\n", sqlite3_errmsg(fs->db));
        sqlite3_close(fs->db);
        return _EINVAL;
    }
    sqlite3_busy_timeout(fs->db, 1000);
    sqlite3_create_function(fs->db, "change_prefix", 3, SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL, sqlite_func_change_prefix, NULL, NULL);
    db_check_error(fs);

    // let's do WAL mode
    sqlite3_stmt *statement = db_prepare(fs, "pragma journal_mode=wal");
    db_check_error(fs);
    sqlite3_step(statement);
    db_check_error(fs);
    sqlite3_finalize(statement);

    db_set_session_pragmas(fs);

#if DEBUG_sql
    sqlite3_trace_v2(mount->db, SQLITE_TRACE_STMT, trace_callback, NULL);
#endif

    err = fakefs_migrate(fs, root_fd);
    if (err < 0)
        return err;

    // after the filesystem is compressed, transmitted, and uncompressed, the
    // inode numbers will be different. to detect this, the inode of the
    // database file is stored inside the database and compared with the actual
    // database file inode, and if they're different we rebuild the database.
    struct stat statbuf;
    if (stat(db_path, &statbuf) < 0) ERRNO_DIE("stat database");
    ino_t db_inode = statbuf.st_ino;
    statement = db_prepare(fs, "select db_inode from meta");
    if (sqlite3_step(statement) == SQLITE_ROW) {
        if ((uint64_t) sqlite3_column_int64(statement, 0) != db_inode) {
            sqlite3_finalize(statement);
            statement = NULL;
            int err = fakefs_rebuild(fs, root_fd);
            if (err < 0) {
                return err;
            }
        }
    }
    if (statement != NULL)
        sqlite3_finalize(statement);

    if (fakefs_inode_namespace_needs_compaction(fs)) {
        int err = fakefs_rebuild(fs, root_fd);
        if (err < 0)
            return err;
    }

    // save current inode
    statement = db_prepare(fs, "update meta set db_inode = ?");
    sqlite3_bind_int64(statement, 1, (int64_t) db_inode);
    db_check_error(fs);
    sqlite3_step(statement);
    db_check_error(fs);
    sqlite3_finalize(statement);

    statement = db_prepare(fs, "select 1 from xattrs where name = cast('security.capability' as blob) limit 1");
    db_check_error(fs);
    atomic_store(&fs->xattr_caps_seen, sqlite3_step(statement) == SQLITE_ROW);
    sqlite3_finalize(statement);

    statement = db_prepare(fs, "select 1 from xattrs where name in (cast('system.posix_acl_access' as blob), "
                               "cast('system.posix_acl_default' as blob)) limit 1");
    db_check_error(fs);
    atomic_store(&fs->xattr_acls_seen, sqlite3_step(statement) == SQLITE_ROW);
    sqlite3_finalize(statement);

    statement = db_prepare(fs, "select 1 from xattrs where name = cast('" FAKEFS_XATTR_FLAGS "' as blob) limit 1");
    db_check_error(fs);
    atomic_store(&fs->xattr_flags_seen, sqlite3_step(statement) == SQLITE_ROW);
    sqlite3_finalize(statement);

    fs->next_inode = fakefs_next_inode_init(fs);
    fs->lock = sqlite3_mutex_alloc(SQLITE_MUTEX_FAST);
    db_prepare_statements(fs);
    // Their row numbers are about how many there are.
    statement = db_prepare(fs, "select max(rowid) from paths");
    uint64_t paths = sqlite3_step(statement) == SQLITE_ROW ? (uint64_t) sqlite3_column_int64(statement, 0) : 0;
    sqlite3_finalize(statement);
    fs->cache = fakefs_cache_new(fs->db, paths);
    fakefs_pool_init(fs, db_path);
    return 0;
}

void fake_db_finalize_statements(struct fakefs_db *fs) {
    if (fs->db == NULL)
        return;
    sqlite3_finalize(fs->stmt.begin_deferred);
    sqlite3_finalize(fs->stmt.begin_immediate);
    sqlite3_finalize(fs->stmt.commit);
    sqlite3_finalize(fs->stmt.rollback);
    sqlite3_finalize(fs->stmt.path_get_inode);
    sqlite3_finalize(fs->stmt.path_read_stat);
    sqlite3_finalize(fs->stmt.path_create_stat);
    sqlite3_finalize(fs->stmt.path_create_path);
    sqlite3_finalize(fs->stmt.inode_read_stat);
    sqlite3_finalize(fs->stmt.inode_write_stat);
    sqlite3_finalize(fs->stmt.path_link);
    sqlite3_finalize(fs->stmt.path_unlink);
    sqlite3_finalize(fs->stmt.path_rename);
    sqlite3_finalize(fs->stmt.path_from_inode);
    sqlite3_finalize(fs->stmt.try_cleanup_inode);
    sqlite3_finalize(fs->stmt.xattr_get);
    sqlite3_finalize(fs->stmt.xattr_put);
    sqlite3_finalize(fs->stmt.xattr_list);
    sqlite3_finalize(fs->stmt.xattr_remove);
    sqlite3_finalize(fs->stmt.xattr_drop_inode);
    sqlite3_finalize(fs->stmt.try_cleanup_xattrs);
    sqlite3_finalize(fs->stmt.next_inode_get);
    sqlite3_finalize(fs->stmt.next_inode_put);
    memset(&fs->stmt, 0, sizeof(fs->stmt));
}

int fake_db_deinit(struct fakefs_db *fs) {
    // Close the pooled connections first: they are handles on the same
    // database, and the primary's close is the one that checkpoints the WAL.
    fakefs_pool_deinit(fs);
    fakefs_cache_free(fs->cache);
    fs->cache = NULL;
    if (fs->db) {
        fake_db_finalize_statements(fs);
        return sqlite3_close(fs->db);
    }
    return SQLITE_OK;
}
