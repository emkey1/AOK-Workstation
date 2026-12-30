#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString *const ISHDiagnosticsStoreDidUpdateNotification;

@interface ISHDiagnosticsStore : NSObject

+ (void)recordBreadcrumb:(NSString *)event;
+ (void)recordBreadcrumb:(NSString *)event details:(nullable NSDictionary<NSString *, id> *)details;
+ (void)recordLaunchStage:(NSString *)stage;
+ (void)recordLaunchStage:(NSString *)stage details:(nullable NSDictionary<NSString *, id> *)details;
+ (void)completeLaunchWithDetails:(nullable NSDictionary<NSString *, id> *)details;
+ (nullable NSDictionary<NSString *, id> *)currentLaunchJournal;
+ (nullable NSDictionary<NSString *, id> *)currentGuestFatalEvent;
+ (NSArray<NSDictionary<NSString *, id> *> *)recentGuestExitsWithLimit:(NSUInteger)limit;
+ (NSArray<NSDictionary<NSString *, id> *> *)recentBreadcrumbsWithLimit:(NSUInteger)limit;
+ (NSArray<NSDictionary<NSString *, id> *> *)recentMetricKitPayloadsWithLimit:(NSUInteger)limit;
+ (NSString *)diagnosticsReport;
+ (nullable NSURL *)prepareExportBundle:(NSError **)error;

@end

// The launch guard. A launch that ends before it has had kLaunchGuardSeconds
// (10) of running, and before it went to the background, ended early: a crash
// in the boot or a restore, a hang the system ended, a memory kill. After two
// early ends in a row the next launch starts in Recovery Mode, which boots
// nothing, so a filesystem or saved session that crashes the app at every
// launch can still be dealt with (it used to take the iOS Settings app).
//
// ISHLaunchGuardBegin goes first in willFinishLaunching, before anything can
// boot. `skipReason` is non-nil for a launch that must not be judged (one
// under a debugger, from a test harness, or already in recovery), and is kept
// in the file to say why.
// It returns YES when it has just turned Recovery Mode on; it has then set
// ISHAutomaticRecoveryKey to the number of early ends, for the recovery screen
// to explain. ISHLaunchGuardSurvived marks the launch as having lived.
extern NSString *const ISHAutomaticRecoveryKey;
BOOL ISHLaunchGuardBegin(NSString *_Nullable skipReason);
void ISHLaunchGuardSurvived(NSString *reason);

NS_ASSUME_NONNULL_END

// Receives MetricKit's diagnostic payloads (crashes, hangs) and keeps them
// with the store's other diagnostics. The AppDelegate makes and registers one.
@interface ISHMetricKitSubscriber : NSObject

- (void)registerIfAvailable;
- (void)unregisterIfNeeded;

@end
