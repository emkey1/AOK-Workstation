// sysv_ipc_perms.c -- the mode of a SysV semaphore set, message queue or
// shared memory segment is asked by the *ctl calls as well as by semop,
// msgsnd and shmat. Linux: reading a value or the status needs read
// permission and setting values needs write (EACCES), while IPC_SET and
// IPC_RMID belong to the owner or creator (EPERM). The mode binds the owner
// too, so the first half needs no second user and was measured on Linux 6.12
// as an ordinary user; the second half (another user's objects) runs when
// started as root and expects what semctl(2), msgctl(2) and shmctl(2) say.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

union semun_ {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
};

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#define WANT_ERR(what, call, want) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-34s %ld errno %d\n", what, r_, e_); \
    if (r_ != -1 || e_ != (want)) \
        bad("%s: returned %ld errno %d, want -1 errno %d", what, r_, e_, (int) (want)); \
} while (0)

#define WANT_OK(what, call) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-34s %ld errno %d\n", what, r_, e_); \
    if (r_ < 0) \
        bad("%s: errno %d, want success", what, e_); \
} while (0)

// The owner, held to its own mode bits. Run without privilege.
static void owner_mode_bits(void) {
    unsigned short vals[2] = {1, 2};
    struct semid_ds sds;
    struct sembuf up = {.sem_num = 0, .sem_op = 1, .sem_flg = IPC_NOWAIT};

    int wo = semget(IPC_PRIVATE, 2, IPC_CREAT | 0200);
    if (wo < 0) {
        bad("semget: %s", strerror(errno));
        return;
    }
    WANT_OK("write-only set: SETVAL", semctl(wo, 0, SETVAL, (union semun_) {.val = 3}));
    WANT_OK("write-only set: SETALL", semctl(wo, 0, SETALL, (union semun_) {.array = vals}));
    WANT_OK("write-only set: semop", semop(wo, &up, 1));
    WANT_ERR("write-only set: GETVAL", semctl(wo, 0, GETVAL), EACCES);
    WANT_ERR("write-only set: GETPID", semctl(wo, 0, GETPID), EACCES);
    WANT_ERR("write-only set: GETNCNT", semctl(wo, 0, GETNCNT), EACCES);
    WANT_ERR("write-only set: GETZCNT", semctl(wo, 0, GETZCNT), EACCES);
    WANT_ERR("write-only set: GETALL", semctl(wo, 0, GETALL, (union semun_) {.array = vals}), EACCES);
    WANT_ERR("write-only set: IPC_STAT", semctl(wo, 0, IPC_STAT, (union semun_) {.buf = &sds}), EACCES);
    // the owner may still change the mode, and then read
    memset(&sds, 0, sizeof(sds));
    sds.sem_perm.uid = geteuid();
    sds.sem_perm.gid = getegid();
    sds.sem_perm.mode = 0600;
    WANT_OK("write-only set: IPC_SET", semctl(wo, 0, IPC_SET, (union semun_) {.buf = &sds}));
    WANT_OK("after IPC_SET 0600: GETVAL", semctl(wo, 0, GETVAL));
    WANT_OK("IPC_RMID", semctl(wo, 0, IPC_RMID));

    int ro = semget(IPC_PRIVATE, 2, IPC_CREAT | 0400);
    if (ro < 0) {
        bad("semget: %s", strerror(errno));
        return;
    }
    WANT_OK("read-only set: GETVAL", semctl(ro, 0, GETVAL));
    WANT_OK("read-only set: GETALL", semctl(ro, 0, GETALL, (union semun_) {.array = vals}));
    WANT_OK("read-only set: IPC_STAT", semctl(ro, 0, IPC_STAT, (union semun_) {.buf = &sds}));
    WANT_ERR("read-only set: SETVAL", semctl(ro, 0, SETVAL, (union semun_) {.val = 3}), EACCES);
    WANT_ERR("read-only set: SETALL", semctl(ro, 0, SETALL, (union semun_) {.array = vals}), EACCES);
    WANT_ERR("read-only set: semop", semop(ro, &up, 1), EACCES);
    if (semctl(ro, 0, GETVAL) != 0)
        bad("read-only set: value changed");
    WANT_OK("IPC_RMID", semctl(ro, 0, IPC_RMID));

    struct msqid_ds mds;
    int mq = msgget(IPC_PRIVATE, IPC_CREAT | 0200);
    WANT_ERR("write-only queue: IPC_STAT", msgctl(mq, IPC_STAT, &mds), EACCES);
    WANT_OK("IPC_RMID", msgctl(mq, IPC_RMID, NULL));
    mq = msgget(IPC_PRIVATE, IPC_CREAT | 0400);
    WANT_OK("read-only queue: IPC_STAT", msgctl(mq, IPC_STAT, &mds));
    WANT_OK("IPC_RMID", msgctl(mq, IPC_RMID, NULL));

    struct shmid_ds hds;
    int shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0200);
    WANT_ERR("write-only segment: IPC_STAT", shmctl(shm, IPC_STAT, &hds), EACCES);
    WANT_OK("IPC_RMID", shmctl(shm, IPC_RMID, NULL));
    shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0400);
    WANT_OK("read-only segment: IPC_STAT", shmctl(shm, IPC_STAT, &hds));
    WANT_OK("IPC_RMID", shmctl(shm, IPC_RMID, NULL));
}

// Another user, at objects that are 0600 and not theirs.
static void stranger(int sem, int mq, int shm) {
    unsigned short vals[2] = {9, 9};
    struct semid_ds sds;
    struct msqid_ds mds;
    struct shmid_ds hds;
    WANT_ERR("stranger: GETVAL", semctl(sem, 0, GETVAL), EACCES);
    WANT_ERR("stranger: GETALL", semctl(sem, 0, GETALL, (union semun_) {.array = vals}), EACCES);
    WANT_ERR("stranger: SETVAL", semctl(sem, 0, SETVAL, (union semun_) {.val = 9}), EACCES);
    WANT_ERR("stranger: SETALL", semctl(sem, 0, SETALL, (union semun_) {.array = vals}), EACCES);
    WANT_ERR("stranger: semctl IPC_STAT", semctl(sem, 0, IPC_STAT, (union semun_) {.buf = &sds}), EACCES);
    memset(&sds, 0, sizeof(sds));
    sds.sem_perm.uid = geteuid();
    sds.sem_perm.gid = getegid();
    sds.sem_perm.mode = 0666;
    WANT_ERR("stranger: semctl IPC_SET", semctl(sem, 0, IPC_SET, (union semun_) {.buf = &sds}), EPERM);
    WANT_ERR("stranger: semctl IPC_RMID", semctl(sem, 0, IPC_RMID), EPERM);
    WANT_ERR("stranger: msgctl IPC_STAT", msgctl(mq, IPC_STAT, &mds), EACCES);
    WANT_ERR("stranger: msgctl IPC_RMID", msgctl(mq, IPC_RMID, NULL), EPERM);
    WANT_ERR("stranger: shmctl IPC_STAT", shmctl(shm, IPC_STAT, &hds), EACCES);
    WANT_ERR("stranger: shmctl IPC_RMID", shmctl(shm, IPC_RMID, NULL), EPERM);
}

// Run fn as an unprivileged user in a child; its failures become ours.
static void as_user(uid_t uid, void (*fn)(int, int, int), int a, int b, int c) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (setgroups(0, NULL) < 0 || setgid(uid) < 0 || setuid(uid) < 0) {
            printf("FAIL dropping to uid %d: %s\n", (int) uid, strerror(errno));
            _exit(100);
        }
        fn(a, b, c);
        fflush(stdout);
        _exit(failures_total > 99 ? 99 : (int) failures_total);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st))
        bad("the uid %d child died, status %#x", (int) uid, st);
    else
        failures_total += (unsigned) WEXITSTATUS(st);
}

static void owner_shim(int a, int b, int c) {
    (void) a; (void) b; (void) c;
    owner_mode_bits();
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        owner_mode_bits();
        return finish_suite("sysv_ipc_perms");
    }
    as_user(1000, owner_shim, 0, 0, 0);

    int sem = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    int mq = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    int shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (sem < 0 || mq < 0 || shm < 0) {
        bad("creating root's objects: %s", strerror(errno));
    } else {
        unsigned short vals[2] = {5, 6};
        semctl(sem, 0, SETALL, (union semun_) {.array = vals});
        as_user(1001, stranger, sem, mq, shm);
        // untouched, and still root's
        struct semid_ds sds;
        memset(&sds, 0, sizeof(sds));
        if (semctl(sem, 0, GETVAL) != 5 || semctl(sem, 1, GETVAL) != 6)
            bad("root's semaphores changed: %d %d", semctl(sem, 0, GETVAL), semctl(sem, 1, GETVAL));
        if (semctl(sem, 0, IPC_STAT, (union semun_) {.buf = &sds}) < 0 || sds.sem_perm.uid != 0 ||
                (sds.sem_perm.mode & 0777) != 0600)
            bad("root's set: uid %d mode %o", (int) sds.sem_perm.uid, (unsigned) (sds.sem_perm.mode & 0777));
    }
    if (sem >= 0)
        semctl(sem, 0, IPC_RMID);
    if (mq >= 0)
        msgctl(mq, IPC_RMID, NULL);
    if (shm >= 0)
        shmctl(shm, IPC_RMID, NULL);
    return finish_suite("sysv_ipc_perms");
}
