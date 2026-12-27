// Per-thread sqlite connections for the fakefs metadata database.
//
// Every metadata operation on a mount used to serialize on one sqlite mutex.
// Measurement (ISH_FAKEFS_LOCKSTATS) showed a single thread already holding it
// ~78% of wall clock on a metadata-heavy workload, which makes concurrent guest
// tasks slower than sequential ones. The mutex is not protecting the database:
// the db is WAL with synchronous=NORMAL, and WAL readers do not block each
// other. It is protecting the ONE sqlite3 handle and the ONE set of cached
// sqlite3_stmt that every thread shares.
//
// So: give each thread its own handle and its own statements, and let readers
// run concurrently. Writers keep the original mutex -- WAL permits only one
// writer, and fake.c deliberately holds write transactions across the real host
// syscall, which that mutex is what makes atomic.
//
// Connections are recycled rather than closed when a thread exits: guest task
// churn is high, and an sqlite open per short-lived thread would cost more than
// the contention it saves. The pool is capped; a thread that cannot get one
// falls back to the primary connection and the original locking, so the cap is
// a performance bound, never a correctness one.

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"
#include "fs/fake-db.h"

struct fakefs_pool {
    char *db_path;
    pthread_mutex_t lock;
    struct fakefs_db *idle;  // recycled, ready to hand out
    struct fakefs_db *all;   // every connection ever opened, for teardown
    unsigned opened;
    unsigned lent;           // how many of them a thread has
    unsigned cap;
    bool dead;               // unmounted; connections are closed, do not touch
};

// A thread's connections, one for each mount it has used, linked by
// thread_next. One key for all mounts: a host process has only 512, and mounts
// come and go.
static pthread_key_t conn_key;
static bool conn_key_made;
static pthread_once_t conn_key_once = PTHREAD_ONCE_INIT;

// One connection per host thread that touches the fs, bounded. Connections are
// recycled on thread exit, so the high-water mark is the number of threads
// concurrently touching fakefs, not the number the guest ever had. A guest
// process costs about three of them (shell, the command, its pipe peer): at a
// cap of 16, eight parallel finds already spilled to the serialized fallback
// and gave back 3.1 s of the 4.0 s the pool had won. Past the cap the primary
// connection still serves everyone, so this is a performance bound only.
#define DEFAULT_CAP 32

static void pool_free(struct fakefs_pool *pool) {
    pthread_mutex_destroy(&pool->lock);
    free(pool->db_path);
    free(pool);
}

// pthread_key destructor: the thread is gone, so its connections go back on
// their free lists for the next one rather than being closed. Guest task churn
// is high enough that closing here would cost more than the contention this
// saves. Of a mount that is gone, the last thread to have used it frees what
// fakefs_pool_deinit had to leave.
static void conns_released(void *arg) {
    struct fakefs_db *next;
    for (struct fakefs_db *conn = arg; conn != NULL; conn = next) {
        next = conn->thread_next;
        conn->thread_next = NULL;
        struct fakefs_pool *pool = conn->owner_pool;
        pthread_mutex_lock(&pool->lock);
        unsigned lent = --pool->lent;
        bool dead = pool->dead;
        if (!dead) {
            conn->idle_next = pool->idle;
            pool->idle = conn;
        }
        pthread_mutex_unlock(&pool->lock);
        if (dead) {
            free(conn);
            if (lent == 0)
                pool_free(pool);
        }
    }
}

static void conn_key_make(void) {
    conn_key_made = pthread_key_create(&conn_key, conns_released) == 0;
}

int fakefs_pool_init(struct fakefs_db *fs, const char *db_path) {
    fs->shared = NULL;
    fs->pool = NULL;
    fs->pool_next = NULL;
    fs->idle_next = NULL;
    fs->owner_pool = NULL;

    const char *knob = getenv("ISH_FAKEFS_PARALLEL_READS");
    if (knob != NULL && strcmp(knob, "0") == 0)
        return 0;
    pthread_once(&conn_key_once, conn_key_make);
    if (!conn_key_made)
        return 0;

    struct fakefs_pool *pool = calloc(1, sizeof(*pool));
    if (pool == NULL)
        return 0;  // no pool is a valid state; carry on serialized
    pool->db_path = strdup(db_path);
    if (pool->db_path == NULL) {
        free(pool);
        return 0;
    }
    pthread_mutex_init(&pool->lock, NULL);
    pool->cap = DEFAULT_CAP;
    const char *cap = getenv("ISH_FAKEFS_CONN_CAP");
    if (cap != NULL) {
        int n = atoi(cap);
        if (n > 0)
            pool->cap = (unsigned) n;
    }
    fs->pool = pool;
    return 0;
}

struct fakefs_db *fakefs_db_thread(struct fakefs_db *fs) {
    struct fakefs_pool *pool = fs->pool;
    if (pool == NULL)
        return fs;  // pooling off, or fs is already a pooled connection
    struct fakefs_db *mine = pthread_getspecific(conn_key);
    struct fakefs_db *conn;
    for (conn = mine; conn != NULL; conn = conn->thread_next)
        if (conn->owner_pool == pool)
            return conn;

    pthread_mutex_lock(&pool->lock);
    conn = pool->idle;
    if (conn != NULL) {
        pool->idle = conn->idle_next;
    } else if (pool->opened < pool->cap) {
        conn = calloc(1, sizeof(*conn));
        if (conn != NULL) {
            if (fake_db_open_conn(conn, pool->db_path) < 0) {
                free(conn);
                conn = NULL;
            } else {
                conn->shared = fs;
                conn->owner_pool = pool;
                conn->lock = fs->lock;  // writers still serialize on it
                conn->pool = NULL;      // a connection never re-enters the pool
                pool->opened++;
                conn->pool_next = pool->all;
                pool->all = conn;
            }
        }
    }
    if (conn != NULL)
        pool->lent++;
    pthread_mutex_unlock(&pool->lock);

    if (conn == NULL)
        return fs;  // at the cap: serialized, exactly as before
    conn->thread_next = mine;
    if (pthread_setspecific(conn_key, conn) != 0) {
        conn->thread_next = NULL;
        pthread_mutex_lock(&pool->lock);
        pool->lent--;
        conn->idle_next = pool->idle;
        pool->idle = conn;
        pthread_mutex_unlock(&pool->lock);
        return fs;
    }
    return conn;
}

void fakefs_pool_deinit(struct fakefs_db *fs) {
    struct fakefs_pool *pool = fs->pool;
    if (pool == NULL)
        return;
    fs->pool = NULL;
    pthread_mutex_lock(&pool->lock);
    pool->dead = true;
    // Close every connection, idle or a thread's. A thread keeps the struct of
    // the one it has, and this pool with it, until it exits (conns_released):
    // the pool's address is what it tells its connections apart by.
    for (struct fakefs_db *conn = pool->all; conn != NULL; conn = conn->pool_next)
        fake_db_close_conn(conn);
    struct fakefs_db *next;
    for (struct fakefs_db *conn = pool->idle; conn != NULL; conn = next) {
        next = conn->idle_next;
        free(conn);
    }
    pool->idle = pool->all = NULL;
    unsigned lent = pool->lent;
    pthread_mutex_unlock(&pool->lock);
    if (lent == 0)
        pool_free(pool);
}
