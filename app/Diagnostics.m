//
//  Diagnostics.m
//  AOK-Workstation
//
//  The diagnostics store: breadcrumbs, the launch journal, the guest's fatal
//  event and recent exits, the report and the export bundle; and the MetricKit
//  subscriber that keeps the system's crash and hang payloads beside them.
//

#include <sys/utsname.h>
#import <MetricKit/MetricKit.h>
#import <UIKit/UIKit.h>
#import "AppDelegate.h"
#import "AppGroup.h"
#import "Diagnostics.h"
#import "DiagnosticsBridge.h"
#import "Roots.h"

static NSString *const kMetricKitDiagnosticsDirectory = @"MetricKitDiagnostics";
NSString *const ISHDiagnosticsStoreDidUpdateNotification = @"ISHDiagnosticsStoreDidUpdateNotification";
static NSString *const kDiagnosticsBreadcrumbsFile = @"breadcrumbs.json";
static NSString *const kDiagnosticsLaunchJournalFile = @"launch-journal.json";
static NSString *const kDiagnosticsGuestFatalFile = @"guest-fatal-event.json";
static NSString *const kDiagnosticsGuestExitsFile = @"guest-exits.json";
static NSString *const kDiagnosticsLaunchGuardFile = @"launch-guard.json";
NSString *const ISHAutomaticRecoveryKey = @"recoveryAutomatic";
// Early ends in a row that turn Recovery Mode on.
static const NSInteger kLaunchGuardEarlyEndLimit = 2;

static NSString *MetricKitISO8601StringFromDate(NSDate *date) {
    if (date == nil)
        return nil;
    static NSISO8601DateFormatter *formatter;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        formatter = [NSISO8601DateFormatter new];
        formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
    });
    return [formatter stringFromDate:date];
}

static NSString *MetricKitSafeDescription(id value) {
    if (value == nil || value == [NSNull null])
        return nil;
    return [value description];
}

static NSURL *MetricKitDiagnosticsDirectoryURL(void) {
    NSURL *baseURL = ContainerURL();
    if (baseURL == nil) {
        baseURL = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                      inDomains:NSUserDomainMask].firstObject;
    }
    if (baseURL == nil)
        return nil;
    return [baseURL URLByAppendingPathComponent:kMetricKitDiagnosticsDirectory isDirectory:YES];
}

static NSURL *DiagnosticsDirectoryURL(void) {
    return ISHDiagnosticsDirectoryURL();
}

static NSURL *DiagnosticsBreadcrumbsURL(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return nil;
    return [directoryURL URLByAppendingPathComponent:kDiagnosticsBreadcrumbsFile isDirectory:NO];
}

static NSURL *DiagnosticsLaunchJournalURL(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return nil;
    return [directoryURL URLByAppendingPathComponent:kDiagnosticsLaunchJournalFile isDirectory:NO];
}

static NSURL *DiagnosticsGuestFatalURL(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return nil;
    return [directoryURL URLByAppendingPathComponent:kDiagnosticsGuestFatalFile isDirectory:NO];
}

static NSURL *DiagnosticsGuestExitsURL(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return nil;
    return [directoryURL URLByAppendingPathComponent:kDiagnosticsGuestExitsFile isDirectory:NO];
}

static NSString *DiagnosticsISO8601StringFromDate(NSDate *date) {
    return MetricKitISO8601StringFromDate(date);
}

static NSString *DiagnosticsHostMachine(void) {
    struct utsname systemInfo;
    if (uname(&systemInfo) != 0)
        return nil;
    return [NSString stringWithUTF8String:systemInfo.machine];
}

static NSString *DiagnosticsByteCountString(long long bytes) {
    return [NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile];
}

static void DiagnosticsEnsureDirectoryExists(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return;
    [NSFileManager.defaultManager createDirectoryAtURL:directoryURL
                           withIntermediateDirectories:YES
                                            attributes:nil
                                                 error:nil];
}

static void DiagnosticsWriteJSONObject(NSURL *url, id object) {
    if (url == nil || object == nil)
        return;
    DiagnosticsEnsureDirectoryExists();
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:object
                                                       options:NSJSONWritingPrettyPrinted
                                                         error:nil];
    if (jsonData != nil)
        [jsonData writeToURL:url options:NSDataWritingAtomic error:nil];
}

static NSDictionary<NSString *, id> *DiagnosticsGuestExitDictionary(int pid, int ppid, int tgid,
                                                                    NSString *comm, int code) {
    NSMutableDictionary<NSString *, id> *entry = [NSMutableDictionary dictionary];
    entry[@"timestamp"] = DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"";
    entry[@"pid"] = @(pid);
    entry[@"ppid"] = @(ppid);
    entry[@"tgid"] = @(tgid);
    if (comm.length != 0)
        entry[@"comm"] = comm;
    entry[@"code"] = @(code);
    if ((code & 0xff) == 0x7f) {
        entry[@"kind"] = @"stopped";
        entry[@"signal"] = @((code >> 8) & 0xff);
    } else if ((code & 0x7f) == 0) {
        entry[@"kind"] = @"exited";
        entry[@"exitCode"] = @((code >> 8) & 0xff);
    } else {
        entry[@"kind"] = @"signaled";
        entry[@"signal"] = @(code & 0x7f);
        entry[@"coreDumped"] = @((code & 0x80) != 0);
    }
    entry[@"statusHex"] = [NSString stringWithFormat:@"%#x", code];
    return entry;
}

void ISHDiagnosticsRecordGuestFatalSync(const char *kind, const char *summary, const char *detail) {
    @autoreleasepool {
        NSMutableDictionary<NSString *, id> *record = [NSMutableDictionary dictionary];
        record[@"timestamp"] = DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"";
        if (kind != NULL)
            record[@"kind"] = [NSString stringWithUTF8String:kind] ?: @"";
        if (summary != NULL)
            record[@"summary"] = [NSString stringWithUTF8String:summary] ?: @"";
        if (detail != NULL)
            record[@"detail"] = [NSString stringWithUTF8String:detail] ?: @"";
        DiagnosticsWriteJSONObject(DiagnosticsGuestFatalURL(), record);
    }
}

void ISHDiagnosticsRecordGuestExitSyncDetailed(int pid, int ppid, int tgid, const char *comm, int code) {
    @autoreleasepool {
        NSURL *url = DiagnosticsGuestExitsURL();
        if (url == nil)
            return;
        DiagnosticsEnsureDirectoryExists();

        NSData *existingData = [NSData dataWithContentsOfURL:url];
        NSMutableArray<NSDictionary<NSString *, id> *> *entries = [NSMutableArray array];
        if (existingData.length > 0) {
            id existingObject = [NSJSONSerialization JSONObjectWithData:existingData options:NSJSONReadingMutableContainers error:nil];
            if ([existingObject isKindOfClass:[NSArray class]])
                [entries addObjectsFromArray:existingObject];
        }

        NSString *commString = comm != NULL ? [NSString stringWithUTF8String:comm] : nil;
        [entries addObject:DiagnosticsGuestExitDictionary(pid, ppid, tgid, commString, code)];
        const NSUInteger maxEntries = 32;
        if (entries.count > maxEntries) {
            NSRange overflow = NSMakeRange(0, entries.count - maxEntries);
            [entries removeObjectsInRange:overflow];
        }
        DiagnosticsWriteJSONObject(url, entries);
    }
}

// ---- The launch guard (see Diagnostics.h) ----------------------------------
// launch-guard.json holds two things: "armed", set when a counted launch
// begins and cleared when it survives, so finding it set at the next launch
// means that one ended early; and "earlyEnds", how many have in a row. It is
// written synchronously, because the launch it describes may end a moment
// later. The launch journal says how far the early end got; the guard copies
// its last stage into the breadcrumb, since this launch replaces the journal.

@interface ISHDiagnosticsStore (Queue)
+ (dispatch_queue_t)queue;
@end

static NSURL *DiagnosticsLaunchGuardURL(void) {
    NSURL *directoryURL = DiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return nil;
    return [directoryURL URLByAppendingPathComponent:kDiagnosticsLaunchGuardFile isDirectory:NO];
}

static NSDictionary<NSString *, id> *LaunchGuardRead(void) {
    NSData *data = [NSData dataWithContentsOfURL:DiagnosticsLaunchGuardURL()];
    if (data.length == 0)
        return @{};
    id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [object isKindOfClass:[NSDictionary class]] ? object : @{};
}

static void LaunchGuardWrite(NSDictionary<NSString *, id> *guard) {
    NSURL *url = DiagnosticsLaunchGuardURL();
    if (url == nil)
        return;
    DiagnosticsEnsureDirectoryExists();
    NSData *data = [NSJSONSerialization dataWithJSONObject:guard options:0 error:nil];
    [data writeToURL:url options:NSDataWritingAtomic error:nil];
}

BOOL ISHLaunchGuardBegin(NSString *skipReason) {
    BOOL counts = skipReason == nil;
    NSDictionary<NSString *, id> *previousJournal = [ISHDiagnosticsStore currentLaunchJournal];
    __block NSInteger earlyEnds = 0;
    __block BOOL previousEndedEarly = NO;
    __block BOOL recover = NO;
    dispatch_sync(ISHDiagnosticsStore.queue, ^{
        NSDictionary<NSString *, id> *guard = LaunchGuardRead();
        previousEndedEarly = [guard[@"armed"] isKindOfClass:[NSNumber class]] && [guard[@"armed"] boolValue];
        BOOL previousCarried = [guard[@"carried"] isKindOfClass:[NSNumber class]] && [guard[@"carried"] boolValue];
        NSInteger previousEarlyEnds = [guard[@"earlyEnds"] isKindOfClass:[NSNumber class]] ? [guard[@"earlyEnds"] integerValue] : 0;
        if (previousEndedEarly)
            earlyEnds = previousEarlyEnds + 1;
        else if (previousCarried)
            earlyEnds = previousEarlyEnds;
        if (!counts) {
            // Neither judged nor a break in the run: a test or debugger launch
            // between two real ones carries the count over to the next.
            LaunchGuardWrite(@{@"armed": @NO, @"carried": @YES, @"earlyEnds": @(earlyEnds), @"skipped": skipReason});
            return;
        }
        recover = earlyEnds >= kLaunchGuardEarlyEndLimit;
        // A launch in recovery boots nothing, so it is not judged; leaving
        // recovery starts the count again.
        LaunchGuardWrite(@{@"armed": @(!recover),
                           @"earlyEnds": @(recover ? 0 : earlyEnds),
                           @"startedAt": DiagnosticsISO8601StringFromDate([NSDate date]) ?: @""});
    });
    if (previousEndedEarly) {
        NSMutableDictionary<NSString *, id> *details = [NSMutableDictionary dictionary];
        details[@"earlyEnds"] = @(earlyEnds);
        details[@"counted"] = @(counts);
        details[@"recovery"] = @(recover);
        if ([previousJournal[@"lastStage"] isKindOfClass:[NSString class]])
            details[@"previousLastStage"] = previousJournal[@"lastStage"];
        if ([previousJournal[@"startedAt"] isKindOfClass:[NSString class]])
            details[@"previousStartedAt"] = previousJournal[@"startedAt"];
        [ISHDiagnosticsStore recordBreadcrumb:@"launchGuard.previousEndedEarly" details:details];
    }
    if (recover) {
        [NSUserDefaults.standardUserDefaults setBool:YES forKey:@"recovery"];
        [NSUserDefaults.standardUserDefaults setInteger:earlyEnds forKey:ISHAutomaticRecoveryKey];
    }
    return recover;
}

void ISHLaunchGuardSurvived(NSString *reason) {
    dispatch_async(ISHDiagnosticsStore.queue, ^{
        NSDictionary<NSString *, id> *guard = LaunchGuardRead();
        if (![guard[@"armed"] isKindOfClass:[NSNumber class]] || ![guard[@"armed"] boolValue])
            return;
        LaunchGuardWrite(@{@"armed": @NO, @"earlyEnds": @0});
        ISHAppendDiagnosticsBreadcrumb(@"launchGuard.survived", @{@"reason": reason ?: @""});
    });
}

void ISHScheduleLaunchJournalCompletion(NSDictionary<NSString *, id> *details) {
    NSDictionary<NSString *, id> *detailsCopy = [details copy];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [ISHDiagnosticsStore completeLaunchWithDetails:detailsCopy];
    });
}

@implementation ISHDiagnosticsStore

+ (dispatch_queue_t)queue {
    static dispatch_queue_t queue;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        queue = dispatch_queue_create("app.ish.iSH-AOK.Diagnostics", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

+ (void)recordBreadcrumb:(NSString *)event {
    [self recordBreadcrumb:event details:nil];
}

+ (void)recordBreadcrumb:(NSString *)event details:(NSDictionary<NSString *,id> *)details {
    if (event.length == 0)
        return;
    dispatch_async(self.queue, ^{
        if (ISHAppendDiagnosticsBreadcrumb(event, details)) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [NSNotificationCenter.defaultCenter postNotificationName:ISHDiagnosticsStoreDidUpdateNotification object:nil];
            });
        }
    });
}

+ (void)updateLaunchJournal:(void (^)(NSMutableDictionary<NSString *, id> *journal))block {
    if (block == nil)
        return;
    dispatch_sync(self.queue, ^{
        NSURL *directoryURL = DiagnosticsDirectoryURL();
        NSURL *journalURL = DiagnosticsLaunchJournalURL();
        if (directoryURL == nil || journalURL == nil)
            return;
        [NSFileManager.defaultManager createDirectoryAtURL:directoryURL
                               withIntermediateDirectories:YES
                                                attributes:nil
                                                     error:nil];

        NSMutableDictionary<NSString *, id> *journal = [NSMutableDictionary dictionary];
        NSData *existingData = [NSData dataWithContentsOfURL:journalURL];
        if (existingData.length > 0) {
            id existingObject = [NSJSONSerialization JSONObjectWithData:existingData options:NSJSONReadingMutableContainers error:nil];
            if ([existingObject isKindOfClass:[NSDictionary class]])
                [journal addEntriesFromDictionary:existingObject];
        }

        block(journal);

        NSData *jsonData = [NSJSONSerialization dataWithJSONObject:journal options:NSJSONWritingPrettyPrinted error:nil];
        if (jsonData != nil)
            [jsonData writeToURL:journalURL options:NSDataWritingAtomic error:nil];
    });
}

+ (void)recordLaunchStage:(NSString *)stage {
    [self recordLaunchStage:stage details:nil];
}

+ (void)recordLaunchStage:(NSString *)stage details:(NSDictionary<NSString *,id> *)details {
    if (stage.length == 0)
        return;
    [self updateLaunchJournal:^(NSMutableDictionary<NSString *,id> *journal) {
        NSString *processIdentifier = [NSString stringWithFormat:@"%d", NSProcessInfo.processInfo.processIdentifier];
        NSString *existingProcessIdentifier = journal[@"processIdentifier"];
        if (![existingProcessIdentifier isEqualToString:processIdentifier]) {
            [journal removeAllObjects];
            journal[@"launchID"] = NSUUID.UUID.UUIDString;
            journal[@"processIdentifier"] = processIdentifier;
            journal[@"startedAt"] = DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"";
            journal[@"completed"] = @NO;
            journal[@"stages"] = [NSMutableArray array];
        }

        NSMutableArray<NSDictionary<NSString *, id> *> *stages = [journal[@"stages"] isKindOfClass:[NSMutableArray class]]
            ? journal[@"stages"]
            : [NSMutableArray array];
        NSMutableDictionary<NSString *, id> *entry = [NSMutableDictionary dictionary];
        entry[@"timestamp"] = DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"";
        entry[@"stage"] = stage;
        if (details.count != 0)
            entry[@"details"] = details;
        [stages addObject:entry];
        if (stages.count > 64) {
            NSRange overflow = NSMakeRange(0, stages.count - 64);
            [stages removeObjectsInRange:overflow];
        }
        journal[@"stages"] = stages;
        journal[@"lastStage"] = stage;
        journal[@"updatedAt"] = entry[@"timestamp"];
        journal[@"completed"] = @NO;
        [journal removeObjectForKey:@"completedAt"];
        [journal removeObjectForKey:@"completionDetails"];
    }];
}

+ (void)completeLaunchWithDetails:(NSDictionary<NSString *,id> *)details {
    [self updateLaunchJournal:^(NSMutableDictionary<NSString *,id> *journal) {
        if (journal.count == 0)
            return;
        journal[@"completed"] = @YES;
        journal[@"completedAt"] = DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"";
        if (details.count != 0)
            journal[@"completionDetails"] = details;
        else
            [journal removeObjectForKey:@"completionDetails"];
    }];
}

+ (NSDictionary<NSString *,id> *)currentLaunchJournal {
    __block NSDictionary<NSString *, id> *result = nil;
    dispatch_sync(self.queue, ^{
        NSData *data = [NSData dataWithContentsOfURL:DiagnosticsLaunchJournalURL()];
        if (data.length == 0)
            return;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([object isKindOfClass:[NSDictionary class]])
            result = object;
    });
    return result;
}

+ (NSDictionary<NSString *, id> *)currentGuestFatalEvent {
    __block NSDictionary<NSString *, id> *result = nil;
    dispatch_sync(self.queue, ^{
        NSData *data = [NSData dataWithContentsOfURL:DiagnosticsGuestFatalURL()];
        if (data.length == 0)
            return;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([object isKindOfClass:[NSDictionary class]])
            result = object;
    });
    return result;
}

+ (NSArray<NSDictionary<NSString *, id> *> *)recentGuestExitsWithLimit:(NSUInteger)limit {
    __block NSArray<NSDictionary<NSString *, id> *> *result = @[];
    dispatch_sync(self.queue, ^{
        NSData *data = [NSData dataWithContentsOfURL:DiagnosticsGuestExitsURL()];
        if (data.length == 0)
            return;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![object isKindOfClass:[NSArray class]])
            return;
        NSArray<NSDictionary<NSString *, id> *> *entries = object;
        if (limit == 0 || entries.count <= limit) {
            result = [[entries reverseObjectEnumerator] allObjects];
        } else {
            NSRange range = NSMakeRange(entries.count - limit, limit);
            result = [[[entries subarrayWithRange:range] reverseObjectEnumerator] allObjects];
        }
    });
    return result;
}

+ (NSArray<NSDictionary<NSString *,id> *> *)recentBreadcrumbsWithLimit:(NSUInteger)limit {
    __block NSArray<NSDictionary<NSString *, id> *> *result = @[];
    dispatch_sync(self.queue, ^{
        NSData *data = [NSData dataWithContentsOfURL:DiagnosticsBreadcrumbsURL()];
        if (data.length == 0)
            return;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![object isKindOfClass:[NSArray class]])
            return;
        NSArray<NSDictionary<NSString *, id> *> *entries = object;
        if (limit == 0 || entries.count <= limit) {
            result = [[entries reverseObjectEnumerator] allObjects];
        } else {
            NSRange range = NSMakeRange(entries.count - limit, limit);
            result = [[[entries subarrayWithRange:range] reverseObjectEnumerator] allObjects];
        }
    });
    return result;
}

+ (NSArray<NSDictionary<NSString *,id> *> *)recentMetricKitPayloadsWithLimit:(NSUInteger)limit {
    NSURL *directoryURL = MetricKitDiagnosticsDirectoryURL();
    if (directoryURL == nil)
        return @[];

    NSArray<NSURL *> *files = [NSFileManager.defaultManager contentsOfDirectoryAtURL:directoryURL
                                                          includingPropertiesForKeys:@[NSURLContentModificationDateKey]
                                                                             options:NSDirectoryEnumerationSkipsHiddenFiles
                                                                               error:nil];
    files = [files sortedArrayUsingComparator:^NSComparisonResult(NSURL *left, NSURL *right) {
        NSDate *leftDate = nil;
        NSDate *rightDate = nil;
        [left getResourceValue:&leftDate forKey:NSURLContentModificationDateKey error:nil];
        [right getResourceValue:&rightDate forKey:NSURLContentModificationDateKey error:nil];
        return [rightDate compare:leftDate];
    }];
    if (limit != 0 && files.count > limit)
        files = [files subarrayWithRange:NSMakeRange(0, limit)];

    NSMutableArray<NSDictionary<NSString *, id> *> *payloads = [NSMutableArray array];
    for (NSURL *fileURL in files) {
        NSData *data = [NSData dataWithContentsOfURL:fileURL];
        if (data.length == 0)
            continue;
        id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![object isKindOfClass:[NSDictionary class]])
            continue;
        NSMutableDictionary<NSString *, id> *entry = [object mutableCopy];
        entry[@"filename"] = fileURL.lastPathComponent ?: @"";
        [payloads addObject:entry];
    }
    return payloads;
}

+ (NSDictionary<NSString *, id> *)currentSummaryDictionary {
    NSMutableDictionary<NSString *, id> *summary = [NSMutableDictionary dictionary];
    NSDictionary *info = NSBundle.mainBundle.infoDictionary ?: @{};
    summary[@"appVersion"] = info[@"CFBundleShortVersionString"] ?: @"";
    summary[@"build"] = info[@"CFBundleVersion"] ?: @"";
    summary[@"deviceName"] = UIDevice.currentDevice.name ?: @"";
    summary[@"deviceModel"] = UIDevice.currentDevice.model ?: @"";
    summary[@"hostMachine"] = DiagnosticsHostMachine() ?: @"";
    summary[@"systemVersion"] = UIDevice.currentDevice.systemVersion ?: @"";
    summary[@"defaultRoot"] = Roots.instance.defaultRoot ?: @"";
    summary[@"bootedRoot"] = Roots.instance.bootedRoot ?: @"";
    summary[@"rootCount"] = @(Roots.instance.roots.count);
    summary[@"appGroupShared"] = @(ContainerIsSharedAppGroup());
    summary[@"containerPath"] = ContainerURL().path ?: @"";
    if (Roots.instance.fileProviderDomainStatus != nil)
        summary[@"fileProviderDomainStatus"] = Roots.instance.fileProviderDomainStatus;
    summary[@"needsInitialRootSelection"] = @(Roots.instance.needsInitialRootSelection);
    if (Roots.instance.initialBundledRootImportError != nil)
        summary[@"initialRootImportError"] = Roots.instance.initialBundledRootImportError.localizedDescription ?: @"";

    NSURL *containerURL = ContainerURL();
    if (containerURL != nil) {
        NSDictionary<NSFileAttributeKey, id> *attributes =
            [NSFileManager.defaultManager attributesOfFileSystemForPath:containerURL.path error:nil];
        NSNumber *freeBytes = attributes[NSFileSystemFreeSize];
        if (freeBytes != nil) {
            summary[@"freeBytes"] = freeBytes;
            summary[@"freeSpace"] = DiagnosticsByteCountString(freeBytes.longLongValue);
        }
    }
    return summary;
}

+ (NSString *)diagnosticsReport {
    NSMutableString *report = [NSMutableString string];
    NSDictionary<NSString *, id> *summary = [self currentSummaryDictionary];
    [report appendString:@"AOK-Workstation Diagnostics\n\n"];
    // When this snapshot was taken. The pane does not refresh itself any more --
    // it would drop the reader's selection mid-copy (see rebuildReport in
    // AboutViewController.m) -- so "how old is this?" became a question the
    // report has to answer for itself, both on screen and in an exported bundle
    // that may be read days later.
    [report appendFormat:@"Report taken: %@\n", DiagnosticsISO8601StringFromDate([NSDate date]) ?: @"unknown"];
    [report appendFormat:@"App: %@ (Build %@)\n", summary[@"appVersion"], summary[@"build"]];
    [report appendFormat:@"Device: %@ / %@ / %@\n", summary[@"deviceName"], summary[@"deviceModel"], summary[@"hostMachine"]];
    [report appendFormat:@"OS: iOS %@\n", summary[@"systemVersion"]];
    [report appendFormat:@"Free Space: %@\n", summary[@"freeSpace"] ?: @"unknown"];
    // Where everything lives, and whether Files can see it (#625, #676). A copy
    // re-signed without the App Group entitlement runs from its own private
    // container, which the File Provider extension cannot reach, so the app
    // keeps AOK-Workstation out of Files on purpose; that used to be a guess from the
    // symptoms.
    [report appendFormat:@"Storage: %@\n", [summary[@"appGroupShared"] boolValue] ?
        @"shared App Group container" :
        @"this app's own container -- no App Group (re-signed without it?), so AOK-Workstation is kept out of Files"];
    [report appendFormat:@"Container: %@\n", summary[@"containerPath"] ?: @"(none)"];
    [report appendFormat:@"Files: %@\n", summary[@"fileProviderDomainStatus"] ?: @"not tried yet this launch"];
    [report appendFormat:@"Default Root: %@\n", summary[@"defaultRoot"] ?: @"(none)"];
    if ([summary[@"bootedRoot"] length] != 0)
        [report appendFormat:@"Booted Root: %@\n", summary[@"bootedRoot"]];
    [report appendFormat:@"Roots: %@\n", summary[@"rootCount"]];
    [report appendFormat:@"Needs Initial Root Selection: %@\n", [summary[@"needsInitialRootSelection"] boolValue] ? @"yes" : @"no"];
    if (summary[@"initialRootImportError"] != nil)
        [report appendFormat:@"Initial Root Import Error: %@\n", summary[@"initialRootImportError"]];

    NSDictionary<NSString *, id> *launchJournal = [self currentLaunchJournal];
    [report appendString:@"\nLast Launch Journal\n"];
    if (launchJournal.count == 0) {
        [report appendString:@"  none\n"];
    } else {
        [report appendFormat:@"  launchID: %@\n", launchJournal[@"launchID"] ?: @"unknown"];
        [report appendFormat:@"  pid: %@\n", launchJournal[@"processIdentifier"] ?: @"unknown"];
        [report appendFormat:@"  started: %@\n", launchJournal[@"startedAt"] ?: @"unknown"];
        [report appendFormat:@"  updated: %@\n", launchJournal[@"updatedAt"] ?: @"unknown"];
        [report appendFormat:@"  completed: %@\n", [launchJournal[@"completed"] boolValue] ? @"yes" : @"no"];
        if (launchJournal[@"completedAt"] != nil)
            [report appendFormat:@"  completedAt: %@\n", launchJournal[@"completedAt"]];
        if (launchJournal[@"lastStage"] != nil)
            [report appendFormat:@"  lastStage: %@\n", launchJournal[@"lastStage"]];
        NSDictionary *completionDetails = launchJournal[@"completionDetails"];
        if (completionDetails.count != 0)
            [report appendFormat:@"  completionDetails: %@\n",
             [[completionDetails description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "]];
        NSArray<NSDictionary<NSString *, id> *> *stages = launchJournal[@"stages"];
        for (NSDictionary<NSString *, id> *entry in stages) {
            [report appendFormat:@"    %@  %@",
             entry[@"timestamp"] ?: @"",
             entry[@"stage"] ?: @""];
            NSDictionary *details = entry[@"details"];
            if (details.count != 0)
                [report appendFormat:@"  %@",
                 [[details description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "]];
            [report appendString:@"\n"];
        }
    }

    NSDictionary<NSString *, id> *guestFatal = [self currentGuestFatalEvent];
    [report appendString:@"\nLast Guest Fatal Event\n"];
    if (guestFatal.count == 0) {
        [report appendString:@"  none\n"];
    } else {
        [report appendFormat:@"  timestamp: %@\n", guestFatal[@"timestamp"] ?: @"unknown"];
        [report appendFormat:@"  kind: %@\n", guestFatal[@"kind"] ?: @"unknown"];
        [report appendFormat:@"  summary: %@\n", guestFatal[@"summary"] ?: @"unknown"];
        if ([guestFatal[@"detail"] length] != 0) {
            NSString *detail = [guestFatal[@"detail"] stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"];
            for (NSString *line in [detail componentsSeparatedByString:@"\n"]) {
                if (line.length == 0)
                    continue;
                [report appendFormat:@"    %@\n", line];
            }
        }
    }

    NSArray<NSDictionary<NSString *, id> *> *guestExits = [self recentGuestExitsWithLimit:20];
    [report appendString:@"\nRecent Guest Exits\n"];
    if (guestExits.count == 0) {
        [report appendString:@"  none\n"];
    } else {
        for (NSDictionary<NSString *, id> *entry in guestExits) {
            NSMutableArray<NSString *> *parts = [NSMutableArray array];
            [parts addObject:[NSString stringWithFormat:@"pid=%@", entry[@"pid"] ?: @"?"]];
            if (entry[@"ppid"] != nil)
                [parts addObject:[NSString stringWithFormat:@"ppid=%@", entry[@"ppid"]]];
            if (entry[@"tgid"] != nil)
                [parts addObject:[NSString stringWithFormat:@"tgid=%@", entry[@"tgid"]]];
            if ([entry[@"comm"] length] != 0)
                [parts addObject:[NSString stringWithFormat:@"comm=%@", entry[@"comm"]]];
            NSString *kind = entry[@"kind"];
            if ([kind isEqualToString:@"exited"]) {
                [parts addObject:[NSString stringWithFormat:@"exit=%@", entry[@"exitCode"] ?: @"?"]];
            } else if ([kind isEqualToString:@"signaled"]) {
                [parts addObject:[NSString stringWithFormat:@"signal=%@", entry[@"signal"] ?: @"?"]];
                if ([entry[@"coreDumped"] boolValue])
                    [parts addObject:@"core=1"];
            } else if ([kind isEqualToString:@"stopped"]) {
                [parts addObject:[NSString stringWithFormat:@"stopped=%@", entry[@"signal"] ?: @"?"]];
            } else {
                [parts addObject:[NSString stringWithFormat:@"code=%@", entry[@"code"] ?: @"?"]];
            }
            if (entry[@"statusHex"] != nil)
                [parts addObject:[NSString stringWithFormat:@"status=%@", entry[@"statusHex"]]];
            [report appendFormat:@"  %@  %@\n",
             entry[@"timestamp"] ?: @"",
             [parts componentsJoinedByString:@" "]];
        }
    }

    NSArray<NSDictionary<NSString *, id> *> *payloads = [self recentMetricKitPayloadsWithLimit:5];
    [report appendString:@"\nRecent MetricKit Payloads\n"];
    if (payloads.count == 0) {
        [report appendString:@"  none\n"];
    } else {
        for (NSDictionary<NSString *, id> *payload in payloads) {
            [report appendFormat:@"  %@\n", payload[@"filename"] ?: @"payload.json"];
            if (payload[@"receivedAt"] != nil)
                [report appendFormat:@"    received: %@\n", payload[@"receivedAt"]];
            if (payload[@"timeStampBegin"] != nil || payload[@"timeStampEnd"] != nil) {
                [report appendFormat:@"    window: %@ -> %@\n",
                 payload[@"timeStampBegin"] ?: @"?",
                 payload[@"timeStampEnd"] ?: @"?"];
            }
            NSArray *summaries = payload[@"summaries"];
            for (NSDictionary<NSString *, id> *entry in summaries) {
                [report appendFormat:@"    %@: ", entry[@"kind"] ?: @"diagnostic"];
                NSMutableArray<NSString *> *parts = [NSMutableArray array];
                if (entry[@"terminationReason"] != nil)
                    [parts addObject:[NSString stringWithFormat:@"termination=%@", entry[@"terminationReason"]]];
                if (entry[@"signal"] != nil)
                    [parts addObject:[NSString stringWithFormat:@"signal=%@", entry[@"signal"]]];
                if (entry[@"exceptionType"] != nil)
                    [parts addObject:[NSString stringWithFormat:@"exceptionType=%@", entry[@"exceptionType"]]];
                if (entry[@"hangDuration"] != nil)
                    [parts addObject:[NSString stringWithFormat:@"hang=%@", entry[@"hangDuration"]]];
                if (parts.count == 0)
                    [parts addObject:@"no summary fields"];
                [report appendFormat:@"%@\n", [parts componentsJoinedByString:@", "]];
            }
        }
    }

    NSArray<NSDictionary<NSString *, id> *> *breadcrumbs = [self recentBreadcrumbsWithLimit:50];
    [report appendString:@"\nRecent Breadcrumbs\n"];
    if (breadcrumbs.count == 0) {
        [report appendString:@"  none\n"];
    } else {
        for (NSDictionary<NSString *, id> *entry in breadcrumbs) {
            [report appendFormat:@"  %@  %@",
             entry[@"timestamp"] ?: @"",
             entry[@"event"] ?: @""];
            NSDictionary *details = entry[@"details"];
            if (details.count != 0)
                [report appendFormat:@"  %@",
                 [[details description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "]];
            [report appendString:@"\n"];
        }
    }
    return report;
}

+ (NSURL *)prepareExportBundle:(NSError **)error {
    NSURL *baseDirectory = [NSFileManager.defaultManager.temporaryDirectory
                            URLByAppendingPathComponent:[NSString stringWithFormat:@"diagnostics-%@", NSUUID.UUID.UUIDString]
                                            isDirectory:YES];
    if (![NSFileManager.defaultManager createDirectoryAtURL:baseDirectory
                                withIntermediateDirectories:YES
                                                 attributes:nil
                                                      error:error]) {
        return nil;
    }

    NSURL *reportURL = [baseDirectory URLByAppendingPathComponent:@"diagnostics-report.txt"];
    NSData *reportData = [[self diagnosticsReport] dataUsingEncoding:NSUTF8StringEncoding];
    if (![reportData writeToURL:reportURL options:NSDataWritingAtomic error:error])
        return nil;

    NSURL *breadcrumbsURL = DiagnosticsBreadcrumbsURL();
    if (breadcrumbsURL != nil && [NSFileManager.defaultManager fileExistsAtPath:breadcrumbsURL.path]) {
        [NSFileManager.defaultManager copyItemAtURL:breadcrumbsURL
                                              toURL:[baseDirectory URLByAppendingPathComponent:breadcrumbsURL.lastPathComponent]
                                              error:nil];
    }
    NSURL *launchJournalURL = DiagnosticsLaunchJournalURL();
    if (launchJournalURL != nil && [NSFileManager.defaultManager fileExistsAtPath:launchJournalURL.path]) {
        [NSFileManager.defaultManager copyItemAtURL:launchJournalURL
                                              toURL:[baseDirectory URLByAppendingPathComponent:launchJournalURL.lastPathComponent]
                                              error:nil];
    }
    NSURL *guestFatalURL = DiagnosticsGuestFatalURL();
    if (guestFatalURL != nil && [NSFileManager.defaultManager fileExistsAtPath:guestFatalURL.path]) {
        [NSFileManager.defaultManager copyItemAtURL:guestFatalURL
                                              toURL:[baseDirectory URLByAppendingPathComponent:guestFatalURL.lastPathComponent]
                                              error:nil];
    }
    NSURL *guestExitsURL = DiagnosticsGuestExitsURL();
    if (guestExitsURL != nil && [NSFileManager.defaultManager fileExistsAtPath:guestExitsURL.path]) {
        [NSFileManager.defaultManager copyItemAtURL:guestExitsURL
                                              toURL:[baseDirectory URLByAppendingPathComponent:guestExitsURL.lastPathComponent]
                                              error:nil];
    }

    NSURL *metricDirectoryURL = MetricKitDiagnosticsDirectoryURL();
    NSArray<NSURL *> *metricFiles = [NSFileManager.defaultManager contentsOfDirectoryAtURL:metricDirectoryURL
                                                                includingPropertiesForKeys:nil
                                                                                   options:NSDirectoryEnumerationSkipsHiddenFiles
                                                                                     error:nil];
    if (metricFiles.count != 0) {
        NSURL *exportMetricURL = [baseDirectory URLByAppendingPathComponent:kMetricKitDiagnosticsDirectory isDirectory:YES];
        [NSFileManager.defaultManager createDirectoryAtURL:exportMetricURL
                               withIntermediateDirectories:YES
                                                attributes:nil
                                                     error:nil];
        for (NSURL *fileURL in metricFiles) {
            [NSFileManager.defaultManager copyItemAtURL:fileURL
                                                  toURL:[exportMetricURL URLByAppendingPathComponent:fileURL.lastPathComponent]
                                                  error:nil];
        }
    }
    return baseDirectory;
}

@end

static NSDictionary *MetricKitDiagnosticSummary(MXDiagnostic *diagnostic, NSString *kind) API_AVAILABLE(ios(14.0));
static NSDictionary *MetricKitDiagnosticSummary(MXDiagnostic *diagnostic, NSString *kind) {
    NSMutableDictionary *summary = [NSMutableDictionary dictionary];
    summary[@"kind"] = kind;

    NSString *applicationVersion = diagnostic.applicationVersion;
    if (applicationVersion != nil)
        summary[@"applicationVersion"] = applicationVersion;

    MXMetaData *metadata = diagnostic.metaData;
    NSString *buildVersion = metadata.applicationBuildVersion;
    if (buildVersion != nil)
        summary[@"applicationBuildVersion"] = buildVersion;
    NSString *osVersion = metadata.osVersion;
    if (osVersion != nil)
        summary[@"osVersion"] = osVersion;
    NSString *deviceType = metadata.deviceType;
    if (deviceType != nil)
        summary[@"deviceType"] = deviceType;
    NSString *architecture = metadata.platformArchitecture;
    if (architecture != nil)
        summary[@"platformArchitecture"] = architecture;

    if ([kind isEqualToString:@"crash"]) {
        MXCrashDiagnostic *crashDiagnostic = (MXCrashDiagnostic *) diagnostic;
        NSString *terminationReason = crashDiagnostic.terminationReason;
        if (terminationReason != nil)
            summary[@"terminationReason"] = terminationReason;

        NSNumber *exceptionType = crashDiagnostic.exceptionType;
        if (exceptionType != nil)
            summary[@"exceptionType"] = exceptionType;

        NSNumber *exceptionCode = crashDiagnostic.exceptionCode;
        if (exceptionCode != nil)
            summary[@"exceptionCode"] = exceptionCode;

        NSNumber *signal = crashDiagnostic.signal;
        if (signal != nil)
            summary[@"signal"] = signal;

        NSString *vmInfo = crashDiagnostic.virtualMemoryRegionInfo;
        if (vmInfo != nil)
            summary[@"virtualMemoryRegionInfo"] = vmInfo;
    } else if ([kind isEqualToString:@"hang"]) {
        MXHangDiagnostic *hangDiagnostic = (MXHangDiagnostic *) diagnostic;
        NSString *hangDurationDescription = MetricKitSafeDescription(hangDiagnostic.hangDuration);
        if (hangDurationDescription != nil)
            summary[@"hangDuration"] = hangDurationDescription;
    }

    return summary;
}

@interface ISHMetricKitSubscriber () <MXMetricManagerSubscriber>

- (void)persistDiagnosticPayload:(id)payload index:(NSUInteger)index API_AVAILABLE(ios(14.0));

@end

@implementation ISHMetricKitSubscriber {
    id _metricManager;
}

- (void)registerIfAvailable {
    if (@available(iOS 14.0, *)) {
        MXMetricManager *metricManager = MXMetricManager.sharedManager;
        if (metricManager == nil) {
            NSLog(@"MetricKit unavailable: shared manager missing");
            return;
        }

        _metricManager = metricManager;
        [metricManager addSubscriber:self];
    }
}

- (void)unregisterIfNeeded {
    if (@available(iOS 14.0, *)) {
        if (_metricManager != nil)
            [(MXMetricManager *) _metricManager removeSubscriber:self];
        _metricManager = nil;
    }
}

- (void)didReceiveDiagnosticPayloads:(NSArray<MXDiagnosticPayload *> *)payloads API_AVAILABLE(ios(14.0)) {
    if (@available(iOS 14.0, *)) {
        NSLog(@"MetricKit delivered %lu diagnostic payload(s)", (unsigned long) payloads.count);
        [ISHDiagnosticsStore recordBreadcrumb:@"metrickit.payloads"
                                      details:@{@"count": @(payloads.count)}];
        for (NSUInteger i = 0; i < payloads.count; i++) {
            [self persistDiagnosticPayload:payloads[i] index:i];
        }
    }
}

- (void)persistDiagnosticPayload:(MXDiagnosticPayload *)payload index:(NSUInteger)index API_AVAILABLE(ios(14.0)) {
    NSArray<MXCrashDiagnostic *> *crashDiagnostics = payload.crashDiagnostics ?: @[];
    NSArray<MXHangDiagnostic *> *hangDiagnostics = payload.hangDiagnostics ?: @[];
    NSDate *timeStampBegin = payload.timeStampBegin;
    NSDate *timeStampEnd = payload.timeStampEnd;

    NSMutableArray *summaries = [NSMutableArray array];
    for (id crashDiagnostic in crashDiagnostics) {
        NSDictionary *summary = MetricKitDiagnosticSummary(crashDiagnostic, @"crash");
        [summaries addObject:summary];
        NSLog(@"MetricKit crash diagnostic: %@", summary);
    }
    for (id hangDiagnostic in hangDiagnostics) {
        NSDictionary *summary = MetricKitDiagnosticSummary(hangDiagnostic, @"hang");
        [summaries addObject:summary];
        NSLog(@"MetricKit hang diagnostic: %@", summary);
    }

    NSMutableDictionary *envelope = [NSMutableDictionary dictionary];
    NSString *receivedAt = MetricKitISO8601StringFromDate([NSDate date]);
    NSString *beginAt = MetricKitISO8601StringFromDate(timeStampBegin);
    NSString *endAt = MetricKitISO8601StringFromDate(timeStampEnd);
    if (receivedAt != nil)
        envelope[@"receivedAt"] = receivedAt;
    if (beginAt != nil)
        envelope[@"timeStampBegin"] = beginAt;
    if (endAt != nil)
        envelope[@"timeStampEnd"] = endAt;
    envelope[@"crashDiagnosticCount"] = @(crashDiagnostics.count);
    envelope[@"hangDiagnosticCount"] = @(hangDiagnostics.count);
    envelope[@"summaries"] = summaries;

    NSDictionary *payloadDictionary = payload.dictionaryRepresentation;
    if (payloadDictionary != nil)
        envelope[@"payload"] = payloadDictionary;

    NSURL *directoryURL = MetricKitDiagnosticsDirectoryURL();
    if (directoryURL == nil) {
        NSLog(@"MetricKit failed to resolve diagnostics directory");
        return;
    }

    NSError *directoryError = nil;
    if (![NSFileManager.defaultManager createDirectoryAtURL:directoryURL
                                withIntermediateDirectories:YES
                                                 attributes:nil
                                                      error:&directoryError]) {
        NSLog(@"MetricKit failed to create diagnostics directory: %@", directoryError);
        return;
    }

    NSString *beginString = MetricKitISO8601StringFromDate(timeStampBegin) ?: @"unknown";
    NSString *safeBeginString = [[beginString stringByReplacingOccurrencesOfString:@":" withString:@"-"]
                                 stringByReplacingOccurrencesOfString:@"/" withString:@"-"];
    NSString *filename = [NSString stringWithFormat:@"diagnostic-%@-%lu-%@.json",
                          safeBeginString, (unsigned long) index, NSUUID.UUID.UUIDString];
    NSURL *fileURL = [directoryURL URLByAppendingPathComponent:filename isDirectory:NO];

    NSError *jsonError = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:envelope
                                                       options:NSJSONWritingPrettyPrinted
                                                         error:&jsonError];
    if (jsonData == nil) {
        NSData *rawPayloadData = payload.JSONRepresentation;
        if (rawPayloadData != nil) {
            jsonData = rawPayloadData;
        } else {
            NSLog(@"MetricKit failed to serialize diagnostic payload: %@", jsonError);
            return;
        }
    }

    NSError *writeError = nil;
    if (![jsonData writeToURL:fileURL options:NSDataWritingAtomic error:&writeError]) {
        NSLog(@"MetricKit failed to persist diagnostic payload to %@: %@", fileURL.path, writeError);
        return;
    }

    NSLog(@"MetricKit wrote diagnostic payload to %@", fileURL.path);
}

@end
