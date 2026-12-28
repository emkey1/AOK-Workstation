// semget, msgget and shmget of an object that is there check what the flags ask for,
// and GETPID says who last changed a semaphore, by whatever call.
//
// AOK gave the id to anyone whatever they asked for, and left SETVAL and SETALL out
// of GETPID.
//
// Build: gcc -O2 -o sysv_get_permission sysv_get_permission.c
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static key_t key;
static int sem(int flags) { return semget(key, 2, flags); }
static int sem_any(int flags) { return semget(key, 0, flags); }
static int sem_more(int flags) { return semget(key, 3, flags); }
static int msg(int flags) { return msgget(key, flags); }
static int shm(int flags) { return shmget(key, 4096, flags); }
static int shm_more(int flags) { return shmget(key, 8193, flags); }

static void expect(const char *who, const char *what, int (*get)(int), int flags, int want) {
    errno = 0;
    int got = get(flags) >= 0 ? 0 : errno;
    if (got != want) {
        printf("  FAIL: %s: %s with 0%o: %s, not %s\n", who, what, flags, strerror(got), strerror(want));
        failures++;
    }
}

static void as(const char *who, uid_t uid, gid_t gid, int may) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures = 0;
        if (setgid(gid) != 0 || setuid(uid) != 0)
            _exit(0);
        struct { const char *name; int (*get)(int); } all[] = {{"semget", sem}, {"semget of none", sem_any}, {"msgget", msg}, {"shmget", shm}};
        for (int i = 0; i < 4; i++) {
            expect(who, all[i].name, all[i].get, 0, 0);
            // One bit asks for the same wherever it stands.
            for (int bit = 1; bit <= 4; bit <<= 1)
                for (int shift = 0; shift <= 6; shift += 3)
                    expect(who, all[i].name, all[i].get, bit << shift, may & bit ? 0 : EACCES);
            expect(who, all[i].name, all[i].get, IPC_CREAT | 0600, (may & 6) == 6 ? 0 : EACCES);
            expect(who, all[i].name, all[i].get, IPC_CREAT | IPC_EXCL | 0600, EEXIST);
        }
        expect(who, "semget of more", sem_more, 0600, EINVAL);
        expect(who, "shmget of more", shm_more, 0600, EINVAL);
        fflush(stdout);
        _exit(failures != 0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status != 0)
        failures++;
}

union semun { int val; unsigned short *array; };

static void last_pid(int id, const char *what, pid_t want) {
    int got = semctl(id, 1, GETPID);
    if (got != want) {
        printf("  FAIL: GETPID after %s: %d, not %d\n", what, got, (int) want);
        failures++;
    }
}

int main(void) {
    alarm(60);
    key = 0x5a000000 | (getpid() & 0xffffff);
    int s = sem(IPC_CREAT | IPC_EXCL | 0640), m = msg(IPC_CREAT | IPC_EXCL | 0640), h = shm(IPC_CREAT | IPC_EXCL | 0640);
    if (s < 0 || m < 0 || h < 0) {
        perror("sysv_get_permission: making them");
        return 1;
    }
    struct semid_ds sd;
    struct msqid_ds md;
    struct shmid_ds hd;
    semctl(s, 0, IPC_STAT, &sd);
    msgctl(m, IPC_STAT, &md);
    shmctl(h, IPC_STAT, &hd);
    if (geteuid() == 0) {
        sd.sem_perm.gid = md.msg_perm.gid = hd.shm_perm.gid = 4321;
        semctl(s, 0, IPC_SET, &sd);
        msgctl(m, IPC_SET, &md);
        shmctl(h, IPC_SET, &hd);
        as("root", 0, 0, 7);
        as("its group", 1234, 4321, 4);
        as("a stranger", 1234, 1234, 0);
    } else {
        expect("the owner", "semget", sem, 0600, 0);
        expect("the owner", "semget", sem, 0700, EACCES);
        expect("the owner", "msgget", msg, 0100, EACCES);
        expect("the owner", "shmget", shm, 0100, EACCES);
    }

    last_pid(s, "nothing", 0);
    pid_t child = fork();
    if (child == 0)
        _exit(semctl(s, 1, SETVAL, (union semun) {.val = 3}) != 0);
    waitpid(child, NULL, 0);
    // (That process is gone, and has no number any more.)
    semctl(s, 1, SETVAL, (union semun) {.val = 1});
    last_pid(s, "SETVAL", getpid());
    child = fork();
    if (child == 0) {
        unsigned short vals[2] = {1, 2};
        if (semctl(s, 0, SETALL, (union semun) {.array = vals}) != 0)
            _exit(1);
        last_pid(s, "SETALL", getpid());
        fflush(stdout);
        _exit(failures != 0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status != 0)
        failures++;

    semctl(s, 0, IPC_RMID);
    msgctl(m, IPC_RMID, NULL);
    shmctl(h, IPC_RMID, NULL);
    printf("sysv_get_permission: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
