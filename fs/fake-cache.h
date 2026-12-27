#ifndef FS_FAKE_CACHE_H
#define FS_FAKE_CACHE_H

#include <stdbool.h>
#include <stdint.h>
#include <sqlite3.h>

// What the metadata database last said, in memory: a path's inode, or that it
// has none; an inode's stat; and which kinds of extended attribute it has, which
// for nearly every file is none. An answer from here costs a hash and a few
// loads where a statement costs a read transaction, two file locks included.
//
// The database is written by other processes too (the Files extension, or a
// second `ish` on the same root), so an answer is good only while the database
// is the one it was read from. SQLite keeps what tells that: the WAL-index
// header, the first 48 bytes of the -shm file (sqlite.org/walformat.html),
// which every commit by anyone changes, and by which each SQLite connection
// decides whether its own page cache is stale. The cache carries the header its
// answers belong to and compares it at every lookup, through the mapping SQLite
// already has. No lock is taken for that, a file lock least of all (one held
// while iOS suspends the app is a kill).
//
//   - A commit of this process's own names what it changed
//     (fakefs_cache_changed_*), and only that is dropped.
//   - A header moved by anyone else drops everything.
//
// ISH_FAKEFS_CACHE=0 turns it off. ISH_FAKEFS_CACHE=check asks the database as
// well at every hit, and dies if they differ while the header stood still.
struct fakefs_cache;

// The WAL-index header.
struct fakefs_stamp {
    uint64_t word[6];
};

struct fakefs_path_key {
    uint64_t hash[2];
};

// NULL if it is turned off, or the database is not in WAL mode, or there is no
// memory: everything is then asked of the database. `db` must stay open for as
// long as the cache is used, and must have read the database already. `paths` is
// about how many there are, for its size.
struct fakefs_cache *fakefs_cache_new(sqlite3 *db, uint64_t paths);
void fakefs_cache_free(struct fakefs_cache *cache);
bool fakefs_cache_checked(const struct fakefs_cache *cache);

// False while a commit is being written.
bool fakefs_cache_stamp(const struct fakefs_cache *cache, struct fakefs_stamp *stamp);
static inline bool fakefs_stamp_same(const struct fakefs_stamp *a, const struct fakefs_stamp *b) {
    return __builtin_memcmp(a, b, sizeof(*a)) == 0;
}

struct ish_stat;
struct fakefs_path_key fakefs_cache_key(const struct fakefs_cache *cache, const char *path);
enum fakefs_cache_answer {
    FAKEFS_CACHE_MISS,
    FAKEFS_CACHE_NONE,      // there is no such path
    FAKEFS_CACHE_FOUND,
};
// `stat` may be NULL, for the inode alone.
enum fakefs_cache_answer fakefs_cache_path(struct fakefs_cache *cache, const struct fakefs_path_key *key,
                                           uint64_t *inode, struct ish_stat *stat);
bool fakefs_cache_inode(struct fakefs_cache *cache, uint64_t inode, struct ish_stat *stat);
// The kinds of attribute an inode has, FAKEFS_XATTR_* or'd.
enum {
    FAKEFS_XATTR_CAPABILITY = 1,
    FAKEFS_XATTR_ACL_ACCESS = 2,
    FAKEFS_XATTR_ACL_DEFAULT = 4,
    FAKEFS_XATTR_FILE_FLAGS = 8,
    FAKEFS_XATTR_OTHER = 16,
};
bool fakefs_cache_xattrs(struct fakefs_cache *cache, uint64_t inode, unsigned *kinds);

// Remembers an answer the database gave. `before` is the stamp taken before the
// read transaction that gave it had begun: only if the header is still that is
// it known which database was read. Inode 0 is "there is no such path".
void fakefs_cache_put_path(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                           const struct fakefs_path_key *key, uint64_t inode);
void fakefs_cache_put_inode(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                            uint64_t inode, const struct ish_stat *stat);
// Kept with the stat, and so only if that is there.
void fakefs_cache_put_xattrs(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                             uint64_t inode, unsigned kinds);

// One write transaction, on the stack or the thread. `begin` once it has the
// database's write lock, `changed` for all it changes, then its COMMIT between
// the last two. A rollback needs nothing.
struct fakefs_cache_write {
    struct fakefs_cache *cache;
    sqlite3 *db;
    struct fakefs_stamp before;
    int changes_before;
    unsigned count;
    bool everything;
    struct fakefs_changed {
        bool path;
        struct fakefs_path_key key;     // an inode is hash[0]
    } changed[12];
};
void fakefs_cache_write_begin(struct fakefs_cache_write *write, struct fakefs_cache *cache, sqlite3 *db);
void fakefs_cache_changed_path(struct fakefs_cache_write *write, const char *path);
// Its stat or its attributes.
void fakefs_cache_changed_inode(struct fakefs_cache_write *write, uint64_t inode);
void fakefs_cache_changed_all(struct fakefs_cache_write *write);
void fakefs_cache_commit_begin(struct fakefs_cache_write *write);
void fakefs_cache_commit_end(struct fakefs_cache_write *write, bool committed);

#endif
