//
//  GuestFileBridgeSelfTest.m
//  AOK-Workstation
//
//  The two-lane scheduler's self-test, run when ISH_BRIDGE_LANE_SELFTEST is set.
//

#import "GuestFileBridge.h"
#import "AppDelegate.h"
#import "AppGroup.h"
#include <fcntl.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <unistd.h>
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/task.h"
#include "fs/fd.h"
#include "fs/stat.h"
#include "fs/path.h"
#include "fs/tty.h"
#include "util/sync.h"
#include "debug.h"
#ifndef DT_UNKNOWN
#define DT_UNKNOWN 0
#endif

#pragma mark - Lane self-test (ISH_BRIDGE_LANE_SELFTEST)

// Verification harness for the two-lane scheduler, off unless the environment
// variable is set. It exists because the two claims this design makes cannot be
// checked by looking at a spinner:
//
//   1. a listing completes promptly WHILE a bulk transfer is running, and
//   2. per-path ordering survives having two lanes -- an intermittent property,
//      so it has to be run many times rather than once.
//
// Everything goes through the public API against the live guest fs, so what it
// tests is the shipped scheduler and not a model of it.

// The ownership section below marks files and reads them back through the
// same borrowed-task VFS access the bridge itself uses. The method lives in
// the class above; this only makes it visible to the harness functions.
@interface ISHGuestFileBridge (SelfTestGuestContext)
- (BOOL)withGuestTaskContext:(void (^)(void))block;
@end

// One async bridge call, made synchronous. Runs on the harness's own queue --
// never main, never a lane -- and waits for the completion the bridge dispatches
// to main, the same way Roots.m's importer does.
static BOOL ISHSelfTestWait(void (^start)(dispatch_semaphore_t done)) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    start(done);
    return dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(180 * NSEC_PER_SEC))) == 0;
}

static NSArray<NSString *> *ISHSelfTestListNames(NSString *dir) {
    __block NSArray<NSString *> *names = nil;
    ISHSelfTestWait(^(dispatch_semaphore_t done) {
        [ISHGuestFileBridge.sharedBridge listDirectoryAtGuestPath:dir completion:^(NSArray<ISHGuestFileItem *> *items, NSError *error) {
            names = [items valueForKey:@"name"];
            dispatch_semaphore_signal(done);
        }];
    });
    return names ?: @[];
}

static BOOL ISHSelfTestMkdir(NSString *path) {
    __block BOOL ok = NO;
    ISHSelfTestWait(^(dispatch_semaphore_t done) {
        [ISHGuestFileBridge.sharedBridge createDirectoryAtGuestPath:path completion:^(BOOL succeeded, NSError *error) {
            ok = succeeded;
            dispatch_semaphore_signal(done);
        }];
    });
    return ok;
}

static BOOL ISHSelfTestRemove(NSString *path, BOOL recursive) {
    __block BOOL ok = NO;
    ISHSelfTestWait(^(dispatch_semaphore_t done) {
        [ISHGuestFileBridge.sharedBridge removeItemAtGuestPath:path recursive:recursive completion:^(BOOL succeeded, NSError *error) {
            ok = succeeded;
            dispatch_semaphore_signal(done);
        }];
    });
    return ok;
}

static BOOL ISHSelfTestWrite(NSUInteger length, NSString *path) {
    __block BOOL ok = NO;
    ISHSelfTestWait(^(dispatch_semaphore_t done) {
        [ISHGuestFileBridge.sharedBridge writeData:[NSMutableData dataWithLength:length] toGuestPath:path
                                        completion:^(BOOL succeeded, NSError *error) {
            ok = succeeded;
            dispatch_semaphore_signal(done);
        }];
    });
    return ok;
}

static BOOL ISHSelfTestCopy(NSString *src, NSString *dst) {
    __block BOOL ok = NO;
    ISHSelfTestWait(^(dispatch_semaphore_t done) {
        [ISHGuestFileBridge.sharedBridge copyItemAtGuestPath:src toGuestPath:dst completion:^(BOOL succeeded, NSError *error) {
            ok = succeeded;
            dispatch_semaphore_signal(done);
        }];
    });
    return ok;
}

static double ISHSelfTestNowMs(void) {
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&timebase); });
    return (double)mach_absolute_time() * timebase.numer / timebase.denom / 1e6;
}

// Keeps the bulk lane busy for as long as `running` stays set, so the ordering
// sections below run against genuinely contended lanes rather than an idle one.
@interface ISHSelfTestChurn : NSObject
@property (atomic) BOOL running;
@property (atomic) NSUInteger copies;
@property (atomic) double totalCopyMs;
@property (nonatomic) dispatch_semaphore_t stopped;
@end

@implementation ISHSelfTestChurn
- (void)startCopying:(NSString *)source to:(NSString *)destination {
    self.running = YES;
    self.stopped = dispatch_semaphore_create(0);
    dispatch_async(dispatch_queue_create("app.ish.guestfilebridge.selftest.churn", DISPATCH_QUEUE_SERIAL), ^{
        while (self.running) {
            double started = ISHSelfTestNowMs();
            if (!ISHSelfTestCopy(source, destination)) break;
            self.totalCopyMs = self.totalCopyMs + (ISHSelfTestNowMs() - started);
            self.copies = self.copies + 1;
        }
        dispatch_semaphore_signal(self.stopped);
    });
}
- (void)stop {
    self.running = NO;
    dispatch_semaphore_wait(self.stopped, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_SEC)));
}
- (double)meanCopyMs { return self.copies ? self.totalCopyMs / self.copies : 0; }
@end

// Times `samples` listings of `dir`, reporting the mean and the worst.
static void ISHSelfTestTimeListings(NSString *dir, NSUInteger samples, double *meanMs, double *worstMs) {
    double total = 0, worst = 0;
    for (NSUInteger i = 0; i < samples; i++) {
        double started = ISHSelfTestNowMs();
        ISHSelfTestListNames(dir);
        double elapsed = ISHSelfTestNowMs() - started;
        total += elapsed;
        if (elapsed > worst) worst = elapsed;
    }
    *meanMs = samples ? total / samples : 0;
    *worstMs = worst;
}

static void ISHGuestFileBridgeRunSelfTest(void) {
    ISHGuestFileBridge *bridge = ISHGuestFileBridge.sharedBridge;
    NSString *root = @"/tmp/ish-bridge-selftest";
    NSString *big = [root stringByAppendingPathComponent:@"big.bin"];      // slow enough to observe
    NSString *mid = [root stringByAppendingPathComponent:@"mid.bin"];      // slow enough to race
    NSString *small = [root stringByAppendingPathComponent:@"small.bin"];  // cheap to repeat

    const char *sizeText = getenv("ISH_BRIDGE_LANE_SELFTEST");
    NSUInteger megabytes = (sizeText != NULL && atoi(sizeText) > 1) ? (NSUInteger)atoi(sizeText) : 32;

    NSLog(@"[bridge-selftest] start in %@, payload %lu MiB", root, (unsigned long)megabytes);
    ISHSelfTestRemove(root, YES);  // a previous run's leftovers
    if (!ISHSelfTestMkdir(root)) {
        NSLog(@"[bridge-selftest] FAIL: cannot create %@", root);
        return;
    }
    if (!ISHSelfTestWrite(megabytes << 20, big) || !ISHSelfTestWrite(4 << 20, mid) || !ISHSelfTestWrite(64 << 10, small)) {
        NSLog(@"[bridge-selftest] FAIL: cannot write the payloads");
        ISHSelfTestRemove(root, YES);
        return;
    }

    NSUInteger failures = 0;

    // ---- 1. Head-of-line blocking.
    //
    // Measured as the latency of listing an UNRELATED directory with the bulk
    // lane saturated, against the same measurement with it idle -- and the pass
    // bar is stated against the cost of the bulk work itself, because that is
    // what a listing used to have to wait for.
    //
    // The first version of this counted listings completing during ONE copy,
    // which proved nothing here: a 32 MiB fakefs copy takes about 12ms on a
    // simulator against a warm page cache, so there was no window to observe.
    // Saturating the lane makes the measurement independent of how fast any one
    // copy happens to be.
    //
    // Run it again with ISH_BRIDGE_SINGLE_LANE=1 for the control: that collapses
    // the lanes into the one queue this design replaced, and the loaded numbers
    // should rise to the cost of a copy.
    {
        double idleMean = 0, idleWorst = 0, loadedMean = 0, loadedWorst = 0;
        ISHSelfTestTimeListings(@"/etc", 40, &idleMean, &idleWorst);

        ISHSelfTestChurn *churn = [ISHSelfTestChurn new];
        [churn startCopying:big to:[root stringByAppendingPathComponent:@"big-copy.bin"]];
        ISHSelfTestTimeListings(@"/etc", 40, &loadedMean, &loadedWorst);
        [churn stop];
        ISHSelfTestRemove([root stringByAppendingPathComponent:@"big-copy.bin"], NO);

        NSLog(@"[bridge-selftest] 1. head-of-line: listing /etc -- idle mean %.1fms worst %.1fms; "
               "with the bulk lane saturated (%lu copies of %lu MiB, mean %.0fms each) mean %.1fms worst %.1fms",
              idleMean, idleWorst, (unsigned long)churn.copies, (unsigned long)megabytes,
              churn.meanCopyMs, loadedMean, loadedWorst);

        // A listing serialized behind bulk work waits up to a whole copy; one
        // that is not waits about as long as it does when idle. Comparing
        // against the MEASURED copy cost keeps this honest on any hardware --
        // but only while a copy actually costs more than a listing does. At
        // ISH_BRIDGE_LANE_SELFTEST=8 a copy is about 4ms and an idle listing's
        // worst is 3.6ms, so the bar cannot tell the two apart and firing it
        // would be reporting noise as a regression.
        if (churn.copies == 0) {
            NSLog(@"[bridge-selftest] 1. FAIL: the churn never completed a copy");
            failures++;
        } else if (churn.meanCopyMs < idleWorst * 4) {
            NSLog(@"[bridge-selftest] 1. INCONCLUSIVE: a copy costs %.0fms and an idle listing already costs up to %.1fms, "
                   "so this cannot discriminate -- re-run with a bigger ISH_BRIDGE_LANE_SELFTEST payload",
                  churn.meanCopyMs, idleWorst);
        } else if (loadedWorst >= churn.meanCopyMs) {
            NSLog(@"[bridge-selftest] 1. FAIL: the worst listing under load (%.1fms) cost as much as a copy (%.0fms) -- still serialized behind it",
                  loadedWorst, churn.meanCopyMs);
            failures++;
        }
    }

    // ---- 2. Write-then-reload the way every caller actually does it: the
    // reload issued from inside the mutation's completion. Repeated, with a bulk
    // copy churning underneath so the lanes are genuinely contended.
    {
        NSUInteger iterations = 40, mismatches = 0;
        NSString *churnDst = [root stringByAppendingPathComponent:@"churn.bin"];
        ISHSelfTestChurn *churn = [ISHSelfTestChurn new];
        [churn startCopying:big to:churnDst];

        for (NSUInteger i = 0; i < iterations; i++) {
            NSString *name = [NSString stringWithFormat:@"folder-%lu", (unsigned long)i];
            NSString *path = [root stringByAppendingPathComponent:name];
            NSString *dupName = [NSString stringWithFormat:@"dup-%lu.bin", (unsigned long)i];

            if (!ISHSelfTestMkdir(path)) { mismatches++; continue; }
            if (![ISHSelfTestListNames(root) containsObject:name]) {
                NSLog(@"[bridge-selftest] 2. iteration %lu: new folder %@ missing from the reload", (unsigned long)i, name);
                mismatches++;
            }
            if (ISHSelfTestCopy(small, [root stringByAppendingPathComponent:dupName])
                && ![ISHSelfTestListNames(root) containsObject:dupName]) {
                NSLog(@"[bridge-selftest] 2. iteration %lu: duplicate %@ missing from the reload", (unsigned long)i, dupName);
                mismatches++;
            }
            ISHSelfTestRemove([root stringByAppendingPathComponent:dupName], NO);
            ISHSelfTestRemove(path, YES);
            NSArray<NSString *> *after = ISHSelfTestListNames(root);
            if ([after containsObject:name] || [after containsObject:dupName]) {
                NSLog(@"[bridge-selftest] 2. iteration %lu: deleted entries still present in the reload", (unsigned long)i);
                mismatches++;
            }
        }
        [churn stop];
        ISHSelfTestRemove(churnDst, NO);

        NSLog(@"[bridge-selftest] 2. write-then-reload under load: %lu iterations, %lu mismatches",
              (unsigned long)iterations, (unsigned long)mismatches);
        if (mismatches > 0) failures++;
    }

    // ---- 3. The shape a naive split actually breaks, and the reason the path
    // table exists: a mutation and a listing enqueued BACK TO BACK, without
    // waiting for the mutation's completion. No caller does this today; the
    // point is that one could, and be right.
    {
        NSUInteger iterations = 40, sameLaneMisses = 0, crossLaneMisses = 0;
        for (NSUInteger i = 0; i < iterations; i++) {
            // 3a. Interactive mutation then listing: same lane, so this is the
            // serial queue's own ordering. The control.
            NSString *name = [NSString stringWithFormat:@"race-%lu", (unsigned long)i];
            __block NSArray<NSString *> *seen = nil;
            ISHSelfTestWait(^(dispatch_semaphore_t done) {
                [bridge createDirectoryAtGuestPath:[root stringByAppendingPathComponent:name] completion:^(BOOL ok, NSError *e) {}];
                [bridge listDirectoryAtGuestPath:root completion:^(NSArray<ISHGuestFileItem *> *items, NSError *e) {
                    seen = [items valueForKey:@"name"];
                    dispatch_semaphore_signal(done);
                }];
            });
            if (![seen containsObject:name]) sameLaneMisses++;

            // 3b. BULK mutation then a listing of its parent. The listing is
            // interactive by class, overlaps a claimed bulk path, and so must be
            // re-routed onto the bulk lane behind the copy. This is the case a
            // naive split loses.
            NSString *copyName = [NSString stringWithFormat:@"race-copy-%lu.bin", (unsigned long)i];
            __block NSArray<NSString *> *seenAfterCopy = nil;
            ISHSelfTestWait(^(dispatch_semaphore_t done) {
                [bridge copyItemAtGuestPath:mid toGuestPath:[root stringByAppendingPathComponent:copyName]
                                  completion:^(BOOL ok, NSError *e) {}];
                [bridge listDirectoryAtGuestPath:root completion:^(NSArray<ISHGuestFileItem *> *items, NSError *e) {
                    seenAfterCopy = [items valueForKey:@"name"];
                    dispatch_semaphore_signal(done);
                }];
            });
            if (![seenAfterCopy containsObject:copyName]) {
                NSLog(@"[bridge-selftest] 3b. iteration %lu: listing overtook the bulk copy of %@", (unsigned long)i, copyName);
                crossLaneMisses++;
            }

            ISHSelfTestRemove([root stringByAppendingPathComponent:name], YES);
            ISHSelfTestRemove([root stringByAppendingPathComponent:copyName], NO);
        }
        NSLog(@"[bridge-selftest] 3. unchained mutate-then-list: %lu iterations, %lu same-lane misses, %lu cross-lane misses",
              (unsigned long)iterations, (unsigned long)sameLaneMisses, (unsigned long)crossLaneMisses);
        if (sameLaneMisses > 0 || crossLaneMisses > 0) failures++;
    }

    // ---- 4. The other direction: an interactive write, then a bulk copy of it
    // enqueued without waiting. The copy must see the written bytes, which is
    // what the bulk lane's interactive-drain barrier is for.
    {
        NSUInteger iterations = 30, staleReads = 0;
        NSString *src = [root stringByAppendingPathComponent:@"barrier-src.bin"];
        for (NSUInteger i = 0; i < iterations; i++) {
            // A distinct length per iteration, so a copy of the PREVIOUS content
            // is detectable rather than silently identical.
            NSUInteger length = 4096 + i * 137;
            NSString *dst = [NSString stringWithFormat:@"%@/barrier-dst-%lu.bin", root, (unsigned long)i];
            ISHSelfTestWait(^(dispatch_semaphore_t done) {
                [bridge writeData:[NSMutableData dataWithLength:length] toGuestPath:src completion:^(BOOL ok, NSError *e) {}];
                [bridge copyItemAtGuestPath:src toGuestPath:dst completion:^(BOOL ok, NSError *e) {
                    dispatch_semaphore_signal(done);
                }];
            });

            __block unsigned long long copiedSize = 0;
            ISHSelfTestWait(^(dispatch_semaphore_t done) {
                [bridge statAtGuestPath:dst completion:^(ISHGuestFileItem *item, NSError *e) {
                    copiedSize = item.size;
                    dispatch_semaphore_signal(done);
                }];
            });
            if (copiedSize != length) {
                NSLog(@"[bridge-selftest] 4. iteration %lu: the copy saw %llu bytes, the write put %lu",
                      (unsigned long)i, copiedSize, (unsigned long)length);
                staleReads++;
            }
            ISHSelfTestRemove(dst, NO);
        }
        ISHSelfTestRemove(src, NO);
        NSLog(@"[bridge-selftest] 4. unchained write-then-copy: %lu iterations, %lu stale reads",
              (unsigned long)iterations, (unsigned long)staleReads);
        if (staleReads > 0) failures++;
    }

    // ---- 5. Cancelling a listing must stop the WORK, not merely discard the
    // answer. Cancelled MID-WALK, not at the head, so it is the readdir and
    // per-entry-stat loops being tested and not just the early-out at the top.
    //
    // Against a directory this test builds itself, because the rootfs offers no
    // guarantee that /usr/bin is big enough for the full walk to cost anything.
    {
        NSString *crowd = [root stringByAppendingPathComponent:@"crowd"];
        ISHSelfTestMkdir(crowd);
        for (NSUInteger i = 0; i < 900; i++)
            ISHSelfTestWrite(64, [crowd stringByAppendingPathComponent:[NSString stringWithFormat:@"entry-%03lu", (unsigned long)i]]);

        NSArray<NSString *> *probe = ISHSelfTestListNames(crowd);
        double fullStarted = ISHSelfTestNowMs();
        ISHSelfTestListNames(crowd);
        double fullMs = ISHSelfTestNowMs() - fullStarted;

        double cancelStarted = ISHSelfTestNowMs();
        __block double cancelledMs = 0;
        ISHSelfTestWait(^(dispatch_semaphore_t done) {
            ISHGuestFileOperationToken token = [bridge listDirectoryAtGuestPath:crowd
                                                                     completion:^(NSArray<ISHGuestFileItem *> *items, NSError *e) {
                cancelledMs = ISHSelfTestNowMs() - cancelStarted;
                dispatch_semaphore_signal(done);
            }];
            // Let it get properly underway first: cancelling immediately would
            // be caught by the check at the top of the block and prove nothing
            // about the loops.
            [NSThread sleepForTimeInterval:fullMs / 4000.0];
            [bridge cancelOperation:token];
        });
        ISHSelfTestRemove(crowd, YES);

        NSLog(@"[bridge-selftest] 5. cancellation: %lu entries; full listing %.1fms, cancelled mid-walk %.1fms",
              (unsigned long)probe.count, fullMs, cancelledMs);
        // Only meaningful once the full walk costs something; on a trivial
        // directory both numbers are noise.
        if (probe.count > 500 && fullMs > 50 && cancelledMs > fullMs * 0.75) {
            NSLog(@"[bridge-selftest] 5. FAIL: the cancelled listing ran about as long as the full one");
            failures++;
        }
    }

    // ---- 6. Ownership across the atomic replace. Both temp+rename writers
    // (writeData and copy) replace the target's inode with one created by the
    // borrowed pid-1 task, so without the owner carry a GUI save over a
    // user-owned file would flip it to root and the user's own shell could no
    // longer write it. On a fakefs path deliberately: the selftest root above
    // may sit on tmpfs, depending on what the guest's init mounts over /tmp.
    {
        NSString *ownRoot = @"/root/ish-bridge-selftest-owner";
        NSString *saved = [ownRoot stringByAppendingPathComponent:@"saved.txt"];
        NSString *copied = [ownRoot stringByAppendingPathComponent:@"copied.txt"];
        NSString *copySrc = [ownRoot stringByAppendingPathComponent:@"copy-src.bin"];
        ISHSelfTestRemove(ownRoot, YES);
        BOOL setupOk = ISHSelfTestMkdir(ownRoot)
            && ISHSelfTestWrite(1 << 10, saved)
            && ISHSelfTestWrite(1 << 10, copied)
            && ISHSelfTestWrite(2 << 10, copySrc);
        __block BOOL markedOk = NO;
        if (setupOk) {
            // Hand both targets to uid 1000 with a setuid mode, the way a
            // user's own shell session could have left them. 4755 also guards
            // the mode's separate path through the writers -- it rides
            // generic_open's mode parameter, which must stay umask-free.
            [bridge withGuestTaskContext:^{
                markedOk = YES;
                for (NSString *path in @[saved, copied]) {
                    const char *p = path.fileSystemRepresentation;
                    if (generic_setattrat(AT_PWD, p, make_attr(uid, 1000), false) < 0 ||
                        generic_setattrat(AT_PWD, p, make_attr(gid, 1000), false) < 0 ||
                        generic_setattrat(AT_PWD, p, make_attr(mode, 04755), false) < 0)
                        markedOk = NO;
                }
            }];
        }
        if (!setupOk || !markedOk) {
            NSLog(@"[bridge-selftest] 6. FAIL: cannot set up the owned files (setup %d, mark %d)", setupOk, markedOk);
            failures++;
        } else if (!ISHSelfTestWrite(2 << 10, saved) || !ISHSelfTestCopy(copySrc, copied)) {
            NSLog(@"[bridge-selftest] 6. FAIL: the save or the copy over the owned files failed");
            failures++;
        } else {
            __block struct statbuf savedSt, copiedSt;
            memset(&savedSt, 0, sizeof(savedSt));
            memset(&copiedSt, 0, sizeof(copiedSt));
            [bridge withGuestTaskContext:^{
                generic_statat(AT_PWD, saved.fileSystemRepresentation, &savedSt, 0);
                generic_statat(AT_PWD, copied.fileSystemRepresentation, &copiedSt, 0);
            }];
            NSUInteger wrong = 0;
            if (savedSt.uid != 1000 || savedSt.gid != 1000 || (savedSt.mode & 07777) != 04755) {
                NSLog(@"[bridge-selftest] 6. save-over-existing came back %u:%u mode %o (want 1000:1000 mode 4755)",
                      savedSt.uid, savedSt.gid, savedSt.mode & 07777);
                wrong++;
            }
            if (copiedSt.uid != 1000 || copiedSt.gid != 1000 || (copiedSt.mode & 07777) != 04755) {
                NSLog(@"[bridge-selftest] 6. copy-over-existing came back %u:%u mode %o (want 1000:1000 mode 4755)",
                      copiedSt.uid, copiedSt.gid, copiedSt.mode & 07777);
                wrong++;
            }
            NSLog(@"[bridge-selftest] 6. ownership across the atomic replace: %lu of 2 targets wrong", (unsigned long)wrong);
            if (wrong > 0) failures++;
        }
        ISHSelfTestRemove(ownRoot, YES);
    }

    // ---- 7. Fresh creations belong to the default-user account when "Open
    // Everything as Default User" asks for that. Runs only when the
    // preference is on AND the rootfs has a uid-1000 account, the same
    // condition every other surface of the preference keys on -- so a SKIP
    // here is the feature being off, not a failure. Same fakefs path
    // reasoning as section 6.
    {
        NSInteger wantUid = 0, wantGid = 0;
        if (![AppDelegate headlessCommandAccountOwner:&wantUid gid:&wantGid]) {
            NSLog(@"[bridge-selftest] 7. SKIPPED: default-user preference off, or no uid-1000 account");
        } else {
            NSString *createRoot = @"/root/ish-bridge-selftest-created";
            NSString *newFile = [createRoot stringByAppendingPathComponent:@"fresh.txt"];
            NSString *newCopy = [createRoot stringByAppendingPathComponent:@"fresh-copy.txt"];
            ISHSelfTestRemove(createRoot, YES);
            if (!ISHSelfTestMkdir(createRoot) || !ISHSelfTestWrite(1 << 10, newFile)
                || !ISHSelfTestCopy(newFile, newCopy)) {
                NSLog(@"[bridge-selftest] 7. FAIL: could not create the fresh items");
                failures++;
            } else {
                __block struct statbuf dirSt, fileSt, copySt;
                memset(&dirSt, 0, sizeof(dirSt));
                memset(&fileSt, 0, sizeof(fileSt));
                memset(&copySt, 0, sizeof(copySt));
                [bridge withGuestTaskContext:^{
                    generic_statat(AT_PWD, createRoot.fileSystemRepresentation, &dirSt, 0);
                    generic_statat(AT_PWD, newFile.fileSystemRepresentation, &fileSt, 0);
                    generic_statat(AT_PWD, newCopy.fileSystemRepresentation, &copySt, 0);
                }];
                NSUInteger wrong = 0;
                struct { const char *what; struct statbuf *st; } items[] =
                    {{"mkdir", &dirSt}, {"write", &fileSt}, {"copy", &copySt}};
                for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
                    if (items[i].st->uid != (dword_t)wantUid || items[i].st->gid != (dword_t)wantGid) {
                        NSLog(@"[bridge-selftest] 7. %s created %u:%u (want %ld:%ld)", items[i].what,
                              items[i].st->uid, items[i].st->gid, (long)wantUid, (long)wantGid);
                        wrong++;
                    }
                }
                NSLog(@"[bridge-selftest] 7. default-user creations: %lu of 3 wrong", (unsigned long)wrong);
                if (wrong > 0) failures++;
            }
            ISHSelfTestRemove(createRoot, YES);
        }
    }

    ISHSelfTestRemove(root, YES);
    NSLog(@"[bridge-selftest] %@ (%lu failing section%@)",
          failures == 0 ? @"PASS" : @"FAIL", (unsigned long)failures, failures == 1 ? @"" : @"s");
}

void ISHGuestFileBridgeRunSelfTestIfRequested(void) {
    if (getenv("ISH_BRIDGE_LANE_SELFTEST") == NULL)
        return;
    // Its own queue: it blocks on semaphores the bridge signals from MAIN, so
    // running it on main -- or on either lane -- would deadlock immediately.
    dispatch_async(dispatch_queue_create("app.ish.guestfilebridge.selftest", DISPATCH_QUEUE_SERIAL), ^{
        for (int attempt = 0; attempt < 120 && !ISHGuestFileBridge.sharedBridge.isGuestAvailable; attempt++)
            [NSThread sleepForTimeInterval:0.5];
        if (!ISHGuestFileBridge.sharedBridge.isGuestAvailable) {
            NSLog(@"[bridge-selftest] skipped: the guest never became available");
            return;
        }
        ISHGuestFileBridgeRunSelfTest();
    });
}
