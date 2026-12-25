// A mount of a root drops the records of files with no name left, and only
// when no one else has the root mounted.
//
// Such a file is either what a session that ended left behind or one a running
// guest has deleted and still holds open. The mount used to drop them all, so
// opening a root in the Files app, whose extension mounts it, took the owner
// and mode from under the guest's open files.
//
// Host unit test, on a meta.db in a scratch directory: the guest is this
// process, and the other user of the root is this process again or this program
// run a second time.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "fs/fake-db.h"

// What libfakefs expects its host to provide (the kernel does, in the app).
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
#define CHECK(cond, what) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what); \
        failures++; \
    } \
} while (0)

static char db_path[4096];
static int root_fd = -1;

// As a guest's kernel mounts a root (fakefs_mount), and as the extension does.
static bool mount_guest(struct fakefs_db *fs) {
    memset(fs, 0, sizeof(*fs));
    bool alone = fake_db_forget_orphans(db_path);
    if (fake_db_init(fs, db_path, root_fd) < 0)
        exit(1);
    return alone;
}
static void mount_files(struct fakefs_db *fs) {
    memset(fs, 0, sizeof(*fs));
    if (fake_db_init(fs, db_path, root_fd) < 0)
        exit(1);
}

static bool known(struct fakefs_db *fs, inode_t inode) {
    struct ish_stat stat;
    char value[8];
    db_begin_read(fs);
    bool there = inode_read_stat(fs, inode, &stat) && stat.mode == (S_IFREG | 0640) && stat.uid == 1000 &&
            inode_xattr_get(fs, inode, "user.note", value, sizeof(value)) == 4;
    db_commit(fs);
    return there;
}

static bool second_guest(void) {
    struct fakefs_db fs;
    return !mount_guest(&fs) && fake_db_deinit(&fs) == SQLITE_OK;
}
static bool files_app(void) {
    struct fakefs_db fs;
    mount_files(&fs);
    return fake_db_deinit(&fs) == SQLITE_OK;
}

int main(int argc, char **argv) {
    if (argc == 4) {
        snprintf(db_path, sizeof(db_path), "%s", argv[2]);
        root_fd = open(argv[3], O_RDONLY | O_DIRECTORY);
        return (strcmp(argv[1], "guest") == 0 ? second_guest() : files_app()) ? 0 : 1;
    }
    char dir[] = "/tmp/fakefs-orphans-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(db_path, sizeof(db_path), "%s/meta.db", dir);
    root_fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (root_fd < 0 || fake_db_create_schema(db_path) < 0) {
        fprintf(stderr, "cannot set up %s\n", dir);
        return 1;
    }

    // The file a guest has deleted and holds.
    struct fakefs_db fs, other;
    mount_guest(&fs);
    db_begin_write(&fs);
    struct ish_stat dir_stat = {.mode = S_IFDIR | 0755}, stat = {.mode = S_IFREG | 0640, .uid = 1000};
    path_create(&fs, "", &dir_stat);
    inode_t inode = path_create(&fs, "/held", &stat);
    inode_xattr_put(&fs, inode, "user.note", "kept", 4);
    path_unlink(&fs, "/held");
    db_commit(&fs);
    CHECK(known(&fs, inode), "deleted, and still known");

    char cmd[9000];
    snprintf(cmd, sizeof(cmd), "'%s' files '%s' '%s'", argv[0], db_path, dir);
    CHECK(system(cmd) == 0, "the Files app mounts it");
    CHECK(known(&fs, inode), "known after the Files app's mount");
    snprintf(cmd, sizeof(cmd), "'%s' guest '%s' '%s'", argv[0], db_path, dir);
    CHECK(system(cmd) == 0, "another guest mounts it, and is told it is not alone");
    CHECK(known(&fs, inode), "known after another guest's mount");
    CHECK(!mount_guest(&other), "a second mount in this process is not alone");
    CHECK(known(&fs, inode), "known after a second mount in this process");
    fake_db_deinit(&other);
    CHECK(known(&fs, inode), "known after that one is gone");
    // The first is still what it was: it writes, and others read it.
    db_begin_write(&fs);
    inode_t next = path_create(&fs, "/next", &stat);
    db_commit(&fs);
    mount_files(&other);
    db_begin_read(&other);
    CHECK(path_get_inode(&other, "/next") == next, "a later mount sees a later file");
    db_commit(&other);
    fake_db_deinit(&other);
    fake_db_deinit(&fs);

    // The guest is gone. The next one has no use for it.
    mount_files(&fs);
    CHECK(known(&fs, inode), "the Files app leaves it to a guest");
    fake_db_deinit(&fs);
    CHECK(mount_guest(&fs), "a mount with no other is alone");
    CHECK(!known(&fs, inode), "and forgets it");
    db_begin_read(&fs);
    CHECK(path_get_inode(&fs, "/next") == next, "and nothing else");
    CHECK(inode_xattr_get(&fs, inode, "user.note", NULL, 0) < 0, "nor its attribute");
    db_commit(&fs);
    fake_db_deinit(&fs);

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "could not remove %s\n", dir);
    if (failures == 0)
        printf("fakefs_orphans: ok\n");
    return failures != 0;
}
