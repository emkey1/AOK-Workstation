// The System V IPC limits can be set, each IPC namespace its own: what a database's
// installer and `docker run --sysctl` do. shmmax, shmall, shmmni, sem, msgmax, msgmnb,
// msgmni and shm_rmid_forced, what each then refuses, and what IPC_INFO says.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static int set(const char *name, const char *value) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/sys/kernel/%s", name);
    int f = open(path, O_WRONLY);
    if (f < 0)
        return -errno;
    int err = write(f, value, strlen(value)) < 0 ? -errno : 0;
    close(f);
    return err;
}
static const char *get(const char *name) {
    static char text[128];
    char path[96];
    snprintf(path, sizeof(path), "/proc/sys/kernel/%s", name);
    int f = open(path, O_RDONLY);
    ssize_t n = f < 0 ? -1 : read(f, text, sizeof(text) - 1);
    close(f);
    text[n > 0 ? n - 1 : 0] = '\0';
    return text;
}
static int is_set(const char *name, const char *value) {
    int err = set(name, value);
    return err == 0 && strcmp(get(name), value) == 0;
}
static int shm(size_t size) {
    return shmget(IPC_PRIVATE, size, IPC_CREAT | 0600);
}
static int there(int id) {
    struct shmid_ds ds;
    return shmctl(id, IPC_STAT, &ds) == 0;
}
// A segment that a process which has ended made.
static int orphan(void) {
    int p[2], id = -1;
    if (pipe(p) < 0)
        return -1;
    pid_t child = fork();
    if (child == 0) {
        id = shm(4096);
        _exit(write(p[1], &id, sizeof(id)) != sizeof(id));
    }
    if (read(p[0], &id, sizeof(id)) != sizeof(id))
        id = -1;
    close(p[0]), close(p[1]);
    waitpid(child, NULL, 0);
    return id;
}

int main(void) {
    char before[128];
    snprintf(before, sizeof(before), "%s", get("shmmni"));
    if (unshare(CLONE_NEWIPC) < 0) {
        printf("sysvipc_sysctls: SKIP no IPC namespace (%s)\n", strerror(errno));
        return 77;
    }
    CHECK(strcmp(get("sem"), "32000\t1024000000\t500\t32000") == 0, "a new namespace has the defaults (%s)", get("sem"));
    int err = set("shmmni", "4096");
    if (err == -EACCES || err == -EPERM) {
        printf("sysvipc_sysctls: SKIP not root of the machine (%s)\n", strerror(-err));
        return 77;
    }

    CHECK(is_set("shmmax", "65536"), "shmmax is set (%s)", get("shmmax"));
    int a = shm(65536);
    CHECK(a >= 0, "a segment as large is made");
    CHECK(shm(65537) < 0 && errno == EINVAL, "a larger one is not (%s)", strerror(errno));
    struct shminfo info = {0};
    CHECK(shmctl(0, IPC_INFO, (struct shmid_ds *) &info) >= 0 && info.shmmax == 65536, "IPC_INFO says so (%lu)", (unsigned long) info.shmmax);
    long page = sysconf(_SC_PAGESIZE);
    char pages[32];
    snprintf(pages, sizeof(pages), "%ld", 65536 / page + 1);
    CHECK(is_set("shmall", pages), "shmall is set (%s)", get("shmall"));
    int b = shm((size_t) page);
    CHECK(b >= 0, "one more page is made");
    CHECK(shm(1) < 0 && errno == ENOSPC, "and no more (%s)", strerror(errno));
    CHECK(set("shmall", "18446744073692774399") == 0 || sizeof(long) == 4, "shmall as large as it was");
    CHECK(sizeof(long) == 8 || set("shmall", "4278190079") == 0, "(or as a long holds)");
    CHECK(is_set("shmmni", "2"), "shmmni is set");
    CHECK(shm(1) < 0 && errno == ENOSPC, "no third segment (%s)", strerror(errno));
    shmctl(a, IPC_RMID, NULL), shmctl(b, IPC_RMID, NULL);
    set("shmmni", "4096");

    CHECK(is_set("sem", "300\t900\t600\t4"), "sem is set (%s)", get("sem"));
    CHECK(semget(IPC_PRIVATE, 301, IPC_CREAT | 0600) < 0 && errno == EINVAL, "no set of 301 (%s)", strerror(errno));
    int s = semget(IPC_PRIVATE, 300, IPC_CREAT | 0600), t = semget(IPC_PRIVATE, 300, IPC_CREAT | 0600);
    int u = semget(IPC_PRIVATE, 300, IPC_CREAT | 0600);
    CHECK(s >= 0 && t >= 0 && u >= 0, "three of 300");
    CHECK(semget(IPC_PRIVATE, 1, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "and with 900, no more (%s)", strerror(errno));
    static struct sembuf ops[601];
    for (int i = 0; i < 601; i++)
        ops[i] = (struct sembuf) {.sem_num = (unsigned short) (i % 300), .sem_op = 1};
    CHECK(semop(s, ops, 600) == 0 && semctl(s, 299, GETVAL) == 2, "600 operations in a call");
    CHECK(semop(s, ops, 601) < 0 && errno == E2BIG, "not 601 (%s)", strerror(errno));
    semctl(s, 0, IPC_RMID), semctl(t, 0, IPC_RMID), semctl(u, 0, IPC_RMID);
    CHECK(is_set("sem", "32000\t1024000000\t500\t32000"), "as it was");
    CHECK(set("sem", "250 32000") == 0 && strcmp(get("sem"), "250\t32000\t500\t32000") == 0, "the first two alone (%s)", get("sem"));
    CHECK(set("sem", "32000 1024000000 500 32769") == -ERANGE, "no more than 32768 sets");
    set("sem", "32000 1024000000 500 32000");
    s = semget(IPC_PRIVATE, 20000, IPC_CREAT | 0600);
    static unsigned short all[20000];
    for (int i = 0; i < 20000; i++)
        all[i] = (unsigned short) (i & 0x7fff);
    CHECK(s >= 0 && semctl(s, 0, SETALL, all) == 0, "a set of 20000, all set (%s)", strerror(errno));
    memset(all, 0, sizeof(all));
    CHECK(semctl(s, 0, GETALL, all) == 0 && all[19999] == 19999, "and read (%d)", all[19999]);
    semctl(s, 0, IPC_RMID);

    static struct { long type; char text[100000]; } message = {.type = 1};
    CHECK(is_set("msgmnb", "200000") && is_set("msgmax", "100000"), "msgmnb and msgmax are set");
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    struct msqid_ds ds = {0};
    CHECK(msgctl(q, IPC_STAT, &ds) == 0 && ds.msg_qbytes == 200000, "a queue holds that (%lu)", (unsigned long) ds.msg_qbytes);
    message.text[99999] = 'z';
    CHECK(msgsnd(q, &message, 100000, IPC_NOWAIT) == 0, "a message of 100000 is sent (%s)", strerror(errno));
    message.text[99999] = 0;
    CHECK(msgrcv(q, &message, 100000, 0, IPC_NOWAIT) == 100000 && message.text[99999] == 'z', "and arrives");
    set("msgmax", "10");
    CHECK(msgsnd(q, &message, 11, IPC_NOWAIT) < 0 && errno == EINVAL, "with msgmax 10, none of 11 (%s)", strerror(errno));
    CHECK(is_set("msgmni", "1"), "msgmni is set");
    CHECK(msgget(IPC_PRIVATE, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "no second queue (%s)", strerror(errno));
    CHECK(set("msgmni", "32769") == -EINVAL && set("msgmax", "-1") == -EINVAL, "out of range");
    msgctl(q, IPC_RMID, NULL);

    set("shmmax", "1000000");
    a = shm(4096), b = orphan();
    CHECK(there(a) && there(b), "a segment stays when its maker has ended");
    CHECK(set("shm_rmid_forced", "2") == -EINVAL && is_set("shm_rmid_forced", "1"), "shm_rmid_forced is set");
    CHECK(!there(b), "that one goes");
    CHECK(there(a), "one whose maker runs does not");
    b = orphan();
    CHECK(!there(b), "and the next goes as its maker ends");
    void *at = shmat(a, NULL, 0);
    CHECK(at != (void *) -1 && there(a), "attached");
    shmdt(at);
    CHECK(!there(a), "gone when nothing has it attached");

    pid_t child = fork();
    if (child == 0)
        _exit(unshare(CLONE_NEWIPC) < 0 || strcmp(get("shmmni"), "4096") != 0 || strcmp(get("msgmni"), "32000") != 0 ||
                strcmp(get("shm_rmid_forced"), "0") != 0);
    int status = -1;
    waitpid(child, &status, 0);
    CHECK(status == 0, "another namespace has its own");
    printf("sysvipc_sysctls: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
