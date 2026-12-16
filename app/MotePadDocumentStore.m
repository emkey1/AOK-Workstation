//
//  MotePadDocumentStore.m
//  AOK-Workstation
//

#import "MotePadDocumentStore.h"
#import "AppDelegate.h"
#import "AppGroup.h"
#import "GuestFileBridge.h"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/task.h"
#include "fs/fd.h"
#include "fs/stat.h"
#include "fs/path.h"
#include "util/sync.h"
#include "debug.h"

#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#endif
#ifndef DT_DIR
#define DT_DIR 4
#endif
#ifndef DT_REG
#define DT_REG 8
#endif
#ifndef DT_LNK
#define DT_LNK 10
#endif


@implementation MotePadDirectoryEntry
@end

@implementation MotePadDocumentStore

+ (instancetype)sharedStore {
    static MotePadDocumentStore *shared;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ shared = [[MotePadDocumentStore alloc] init]; });
    return shared;
}

+ (dispatch_queue_t)ioQueue {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("app.ish.motepad.io", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

#pragma mark Asynchronous API

- (void)listDirectoryAtGuestPath:(NSString *)guestPath
                      completion:(void (^)(NSArray<MotePadDirectoryEntry *> * _Nullable))completion {
    NSString *path = [guestPath copy];
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        NSArray<MotePadDirectoryEntry *> *entries = [self listDirectoryAtGuestPath:path];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(entries); });
    });
}

- (void)readTextFileAtGuestPath:(NSString *)guestPath
                     completion:(void (^)(NSString * _Nullable, NSError * _Nullable))completion {
    NSString *path = [guestPath copy];
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        NSError *error = nil;
        NSString *text = [self readTextFileAtGuestPath:path error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(text, error); });
    });
}

- (void)writeText:(NSString *)text
      toGuestPath:(NSString *)guestPath
       completion:(void (^)(BOOL, NSError * _Nullable))completion {
    // The file bridge's write, on its lanes: per-path ordering with the file
    // manager's own writes, and its checks (a symlink out of /AOK/persist is
    // refused, never followed with host calls).
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    [ISHGuestFileBridge.sharedBridge writeData:data
                                   toGuestPath:[self normalizedGuestPath:guestPath]
                                    completion:completion];
}

- (void)defaultDirectoryGuestPathWithCompletion:(void (^)(NSString *))completion {
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        NSString *directory = [self defaultDirectoryGuestPath];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(directory); });
    });
}

- (void)modificationDateAtGuestPath:(NSString *)guestPath
                         completion:(void (^)(NSDate * _Nullable))completion {
    NSString *path = [guestPath copy];
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        NSDate *date = [self modificationDateAtGuestPath:path];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(date); });
    });
}

#pragma mark Host paths (realfs /AOK/persist fast path)

// /AOK/persist is a real host directory, so anything under it can be reached
// with NSFileManager from any thread (ISHPersistHostURLForGuestPath) -- no
// guest VFS, no borrowed task context needed.

#pragma mark Borrowed task context

// Run a guest-VFS operation as the guest's init (ISHRunAsGuestInit): fs/path.c
// resolves paths through the thread-local `current` task, which is unset on
// GCD and UI threads. Returns NO if init isn't usable yet.
- (BOOL)withGuestTaskContext:(void (^)(void))block {
    return ISHRunAsGuestInit(block);
}

#pragma mark Directory listing

- (nullable NSArray<MotePadDirectoryEntry *> *)listDirectoryAtGuestPath:(NSString *)guestPath {
    guestPath = [self normalizedGuestPath:guestPath];

    NSURL *hostDir = ISHPersistHostURLForGuestPath(guestPath);
    BOOL hostIsDir = NO;
    if (hostDir != nil && [NSFileManager.defaultManager fileExistsAtPath:hostDir.path isDirectory:&hostIsDir] && hostIsDir)
        return [self listHostDirectory:hostDir guestBasePath:guestPath];

    __block NSArray<MotePadDirectoryEntry *> *result = nil;
    [self withGuestTaskContext:^{
        result = [self listGuestDirectoryViaVFS:guestPath];
    }];
    return result;
}

- (NSArray<MotePadDirectoryEntry *> *)listHostDirectory:(NSURL *)hostDir guestBasePath:(NSString *)guestBasePath {
    NSArray<NSURL *> *contents =
        [NSFileManager.defaultManager contentsOfDirectoryAtURL:hostDir
                                    includingPropertiesForKeys:@[NSURLIsDirectoryKey, NSURLIsRegularFileKey]
                                                       options:NSDirectoryEnumerationSkipsHiddenFiles
                                                         error:NULL];
    NSMutableArray<MotePadDirectoryEntry *> *entries = [NSMutableArray array];
    for (NSURL *fileURL in contents) {
        MotePadDirectoryEntry *entry = [MotePadDirectoryEntry new];
        entry.name = fileURL.lastPathComponent;
        entry.guestPath = [guestBasePath stringByAppendingPathComponent:entry.name];
        // Classify by the *target's* type, following symlinks (stat, not lstat), so a
        // symlinked directory is enterable and a symlinked file is openable. Everything
        // that isn't a directory or a regular file — FIFOs, sockets, devices, broken
        // symlinks (stat fails) — is Other, which the browser renders unselectable.
        // A guest `mkfifo /AOK/persist/p` must never be classified as an openable file:
        // opening it would block forever.
        struct stat st;
        MotePadEntryType type = MotePadEntryTypeOther;
        if (stat(fileURL.fileSystemRepresentation, &st) == 0) {
            if (S_ISDIR(st.st_mode))
                type = MotePadEntryTypeDirectory;
            else if (S_ISREG(st.st_mode))
                type = MotePadEntryTypeFile;
        }
        entry.type = type;
        [entries addObject:entry];
    }
    return [self sortedEntries:entries];
}

// Caller must already hold a borrowed task context.
- (NSArray<MotePadDirectoryEntry *> *)listGuestDirectoryViaVFS:(NSString *)guestPath {
    struct fd *fd = generic_open(guestPath.fileSystemRepresentation, O_RDONLY_, 0);
    if (IS_ERR(fd))
        return nil;
    if (!S_ISDIR(fd->type) || fd->ops->readdir == NULL) { fd_close(fd); return nil; }

    NSMutableArray<MotePadDirectoryEntry *> *entries = [NSMutableArray array];
    if (fd->ops->readdir_begin) fd->ops->readdir_begin(fd);
    while (true) {
        struct dir_entry raw;
        memset(&raw, 0, sizeof(raw));
        raw.type = DT_UNKNOWN;
        int err = fd->ops->readdir(fd, &raw);
        if (err <= 0) break;  // 0 = end, <0 = error
        NSString *name = [NSString stringWithUTF8String:raw.name];
        if (name == nil || [name isEqualToString:@"."] || [name isEqualToString:@".."])
            continue;
        NSString *childPath = [guestPath stringByAppendingPathComponent:name];

        // Symlinks are classified by their *target* (generic_statat with flags 0
        // follows links), so on merged-usr roots /bin -> usr/bin is enterable and a
        // symlinked file is openable. A broken symlink stats out and stays Other.
        // DT_UNKNOWN gets the same treatment, and only S_ISREG maps to File — a FIFO
        // or socket must never be presented as openable text (opening one can block).
        int type = raw.type;
        if (type == DT_UNKNOWN || type == DT_LNK) {
            struct statbuf st;
            memset(&st, 0, sizeof(st));
            if (generic_statat(AT_PWD, childPath.fileSystemRepresentation, &st, 0) >= 0)
                type = S_ISDIR(st.mode) ? DT_DIR
                     : S_ISREG(st.mode) ? DT_REG
                     : DT_UNKNOWN;
            else
                type = DT_UNKNOWN;
        }

        MotePadDirectoryEntry *entry = [MotePadDirectoryEntry new];
        entry.name = name;
        entry.guestPath = childPath;
        entry.type = (type == DT_DIR) ? MotePadEntryTypeDirectory
                   : (type == DT_REG) ? MotePadEntryTypeFile
                   : MotePadEntryTypeOther;
        [entries addObject:entry];
    }
    if (fd->ops->readdir_end) fd->ops->readdir_end(fd);
    fd_close(fd);
    return [self sortedEntries:entries];
}

- (NSArray<MotePadDirectoryEntry *> *)sortedEntries:(NSArray<MotePadDirectoryEntry *> *)entries {
    return [entries sortedArrayUsingComparator:^NSComparisonResult(MotePadDirectoryEntry *a, MotePadDirectoryEntry *b) {
        BOOL aDir = a.type == MotePadEntryTypeDirectory;
        BOOL bDir = b.type == MotePadEntryTypeDirectory;
        if (aDir != bDir)
            return aDir ? NSOrderedAscending : NSOrderedDescending;  // directories first
        return [a.name caseInsensitiveCompare:b.name];
    }];
}

#pragma mark Reading

- (nullable NSString *)readTextFileAtGuestPath:(NSString *)guestPath error:(NSError **)error {
    guestPath = [self normalizedGuestPath:guestPath];

    NSURL *hostURL = ISHPersistHostURLForGuestPath(guestPath);
    if (hostURL != nil && [NSFileManager.defaultManager fileExistsAtPath:hostURL.path]) {
        NSData *data = [self readHostRegularFileAtURL:hostURL error:error];
        if (data == nil) return nil;
        return [self stringFromData:data];
    }

    __block NSData *data = nil;
    __block NSError *localError = nil;
    BOOL hadContext = [self withGuestTaskContext:^{
        data = [self readGuestFileViaVFS:guestPath error:&localError];
    }];
    if (!hadContext) {
        if (error) *error = [self errorWithCode:0 message:NSLocalizedString(@"Guest filesystem not ready", @"File error shown in MotePad")];
        return nil;
    }
    if (data == nil) {
        if (error) *error = localError;
        return nil;
    }
    return [self stringFromData:data];
}

// Reads a whole host file, refusing anything that isn't a regular file. Opens with
// O_NONBLOCK so that even a TOCTOU race (a FIFO appearing between the browser's
// classification and this open) cannot block: a FIFO open succeeds immediately with
// O_NONBLOCK, and the fstat afterwards rejects it.
- (NSData *)readHostRegularFileAtURL:(NSURL *)hostURL error:(NSError **)error {
    int fd = open(hostURL.fileSystemRepresentation, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                            userInfo:@{NSLocalizedDescriptionKey: NSLocalizedString(@"Cannot open file", @"File error shown in MotePad")}];
        return nil;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        if (error) *error = [self errorWithCode:0 message:NSLocalizedString(@"That path is not a regular file", @"File error shown in MotePad")];
        return nil;
    }
    NSMutableData *data = [NSMutableData data];
    char buffer[65536];
    ssize_t n;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0)
        [data appendBytes:buffer length:(NSUInteger)n];
    int readErrno = errno;
    close(fd);
    if (n < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:readErrno
                                            userInfo:@{NSLocalizedDescriptionKey: NSLocalizedString(@"Failed reading file", @"File error shown in MotePad")}];
        return nil;
    }
    return data;
}

// Caller must already hold a borrowed task context.
- (NSData *)readGuestFileViaVFS:(NSString *)guestPath error:(NSError **)error {
    // O_NONBLOCK_ so a FIFO that slips past the browser's classification cannot
    // block the I/O queue inside the emulator's open path; the type check below
    // then rejects it (and every other non-regular file) cleanly.
    struct fd *fd = generic_open(guestPath.fileSystemRepresentation, O_RDONLY_ | O_NONBLOCK_, 0);
    if (IS_ERR(fd)) {
        if (error) *error = [self errorWithCode:(int)PTR_ERR(fd) message:NSLocalizedString(@"Cannot open file", @"File error shown in MotePad")];
        return nil;
    }
    if (S_ISDIR(fd->type)) {
        fd_close(fd);
        if (error) *error = [self errorWithCode:0 message:NSLocalizedString(@"That path is a directory", @"File error shown in MotePad")];
        return nil;
    }
    if (!S_ISREG(fd->type)) {
        fd_close(fd);
        if (error) *error = [self errorWithCode:0 message:NSLocalizedString(@"That path is not a regular file", @"File error shown in MotePad")];
        return nil;
    }
    NSMutableData *data = [NSMutableData data];
    char buffer[65536];
    ssize_t n;
    while ((n = generic_read(fd, buffer, sizeof(buffer))) > 0)
        [data appendBytes:buffer length:(NSUInteger)n];
    fd_close(fd);
    if (n < 0) {
        if (error) *error = [self errorWithCode:(int)n message:NSLocalizedString(@"Failed reading file", @"File error shown in MotePad")];
        return nil;
    }
    return data;
}

- (NSString *)stringFromData:(NSData *)data {
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (text == nil)  // non-UTF-8: degrade gracefully rather than refuse to open
        text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
    return text ?: @"";
}

#pragma mark Existence / defaults

- (BOOL)fileExistsAtGuestPath:(NSString *)guestPath isDirectory:(BOOL *)isDirectory {
    guestPath = [self normalizedGuestPath:guestPath];

    NSURL *hostURL = ISHPersistHostURLForGuestPath(guestPath);
    if (hostURL != nil) {
        BOOL dir = NO;
        BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:hostURL.path isDirectory:&dir];
        if (isDirectory) *isDirectory = dir;
        return exists;
    }

    __block BOOL exists = NO;
    __block BOOL dir = NO;
    [self withGuestTaskContext:^{
        struct statbuf st;
        memset(&st, 0, sizeof(st));
        if (generic_statat(AT_PWD, guestPath.fileSystemRepresentation, &st, 0) >= 0) {
            exists = YES;
            dir = S_ISDIR(st.mode);
        }
    }];
    if (isDirectory) *isDirectory = dir;
    return exists;
}

- (NSString *)defaultDirectoryGuestPath {
    BOOL isDir = NO;
    if ([self fileExistsAtGuestPath:@"/AOK/persist" isDirectory:&isDir] && isDir)
        return @"/AOK/persist";
    return @"/";
}

// Blocking worker for -modificationDateAtGuestPath:completion:.
- (NSDate *)modificationDateAtGuestPath:(NSString *)guestPath {
    guestPath = [self normalizedGuestPath:guestPath];

    NSURL *hostURL = ISHPersistHostURLForGuestPath(guestPath);
    if (hostURL != nil) {
        NSDictionary *attributes = [NSFileManager.defaultManager attributesOfItemAtPath:hostURL.path error:NULL];
        return attributes.fileModificationDate;
    }

    __block NSDate *date = nil;
    [self withGuestTaskContext:^{
        struct statbuf st;
        memset(&st, 0, sizeof(st));
        if (generic_statat(AT_PWD, guestPath.fileSystemRepresentation, &st, 0) >= 0)
            date = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)st.mtime];
    }];
    return date;
}

#pragma mark Helpers

- (NSString *)normalizedGuestPath:(NSString *)guestPath {
    NSString *path = guestPath ?: @"/";
    if (![path hasPrefix:@"/"])
        path = [@"/" stringByAppendingString:path];
    // Collapse a trailing slash (except the root itself) so path arithmetic is stable.
    while (path.length > 1 && [path hasSuffix:@"/"])
        path = [path substringToIndex:path.length - 1];
    return path;
}

- (NSError *)errorWithCode:(int)code message:(NSString *)message {
    return [NSError errorWithDomain:@"MotePadDocumentStore" code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

@end
