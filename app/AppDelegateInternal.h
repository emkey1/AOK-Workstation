//
//  AppDelegateInternal.h
//  AOK-Workstation
//
//  What AppDelegate.m and its categories share: the class extension, the
//  category interfaces, and the C helpers more than one of them calls.
//

#import <SystemConfiguration/SystemConfiguration.h>
#if __has_include(<Network/Network.h>)
#import <Network/Network.h>
#endif
#import "AppDelegate.h"
#import "Diagnostics.h"
#include <stdatomic.h>
#include "kernel/task.h"

@interface AppDelegate ()

@property SCNetworkReachabilityRef reachability;
#if __has_include(<Network/Network.h>)
@property (strong, nonatomic) nw_path_monitor_t pathMonitor API_AVAILABLE(ios(12.0));
@property (strong, nonatomic) dispatch_queue_t pathMonitorQueue API_AVAILABLE(ios(12.0));
#endif
@property int localDnsServerFD;
@property BOOL localDnsServerRunning;
@property (strong, nonatomic) dispatch_source_t localDnsServerReadSource;
@property (strong, nonatomic) dispatch_queue_t localDnsServerQueue;
// Where the relay forwards: resolv.conf's servers less any loopback one
// (sockaddr bytes), set by each DNS refresh. Atomic: read per query.
@property (copy) NSArray<NSData *> *dnsUpstreamServers;
@property (strong, nonatomic) ISHMetricKitSubscriber *metricKitSubscriber;
@property BOOL dnsRefreshQueued;
@property NSUInteger dnsRefreshFailures;
@property BOOL dnsRefreshRunning;
@property BOOL waitingForInitialRootImport;

@end

// Defined in AppDelegate+DNS.m.
@interface AppDelegate (DNS)
- (void)stopLocalDnsServer;
- (void)configureDns;
- (void)scheduleDnsRefresh:(NSString *)reason;
@end

// Defined in AppDelegate.m, with default visibility (it always had it).
const char *getRenameRunDirString(void);

#pragma GCC visibility push(hidden)
void ISHRunHoldingBackgroundAssertion(NSString *name, void (^work)(void));
bool PushInitTaskAsCurrent(struct task **previousCurrent);
BOOL ISHSessionSlotResumable(NSDictionary *slot);
void ISHPresentNativeUserPrompt(int attempt);
int EnsureDirectory(const char *path, mode_t_ mode);
int EnsureCharacterDevice(const char *path, mode_t_ mode, dev_t_ device);
int EnsureSymlink(const char *path, const char *target);
void ProvisionGuestHostFiles(void);
void ios_handle_exit(struct task *task, int code);
void ios_handle_halt(int status);
void ios_handle_die(const char *msg);
void ios_handle_guest_suspend(const char *host_path);
BOOL ISHPublishSwapConfiguration(NSInteger *outSizeMB);
extern intptr_t bootError;
extern NSString *bootFailureTitle;
extern NSString *bootFailureMessage;
extern NSString *bootFailureOverlayText;
extern NSDictionary<NSString *, id> *bootFailureDetails;
extern BOOL bootUsesConsoleSessionFallback;
extern BOOL bootUsesNativeFakeInit;
NSString *ISHDescriptionForErrno(intptr_t err);
intptr_t RecordBootFailure(intptr_t err, NSString *stage, NSString *title, NSString *reason, NSString *recovery, NSDictionary<NSString *, id> *details);
NSString *BootExecRecovery(intptr_t err, NSString *guestABI);
NSData *BootEnvironmentForCommand(NSString *commandPath);
NSArray<NSString *> *FakeInitLoginShellArgvForCommand(NSArray<NSString *> *command);
void FakeInitPrepareGuestRoot(void);
intptr_t StartFallbackConsoleSupervisor(NSArray<NSString *> *command, NSArray<NSString *> *argvCommand, const char *argv, size_t argvSize, NSData *envpData);
NSArray<NSString *> *BootCommandWithInitFallback(NSArray<NSString *> *command, NSDictionary<NSString *, id> *details);
extern atomic_bool ishGuestHalted;
extern atomic_bool ishGuestSuspended;
extern NSString *ishSessionRestoredImage;
extern NSString *ishSessionResumeChoice;
extern BOOL ishSessionResumeDecided;
extern BOOL ishSessionBootHeldForChoice;
#pragma GCC visibility pop

// ISHGuestHalted() and ISHGuestSuspended(), which AppDelegate.h declares, for
// inlining in the files that include this one, as the compiler inlined them
// when all their callers were in AppDelegate.m. extern inline with gnu_inline
// is a definition used only for inlining: it never emits the function, so
// AppDelegate.m's own definitions stay the only ones, and other files still
// call those. The bodies must match AppDelegate.m's.
__attribute__((gnu_inline)) extern inline bool ISHGuestSuspended(void) {
    return atomic_load(&ishGuestSuspended);
}

__attribute__((gnu_inline)) extern inline bool ISHGuestHalted(void) {
    return atomic_load(&ishGuestHalted);
}

// Inlined wherever it is called, so each file compiles its own copy.
__attribute__((unused))
static void PopCurrentTask(struct task *previousCurrent) {
    struct task *borrowedCurrent = current;
    current = previousCurrent;
    if (borrowedCurrent != NULL) {
        task_ref_cnt_mod(borrowedCurrent, -1);
    }
}
