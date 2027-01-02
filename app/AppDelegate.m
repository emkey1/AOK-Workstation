//
//  AppDelegate.m
//  iSH
//
//  Created by Theodore Dubois on 10/17/17.
//

#include <resolv.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <ctype.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <stdatomic.h>
#if __has_include(<Network/Network.h>)
#import <Network/Network.h>
#endif
#import <MetricKit/MetricKit.h>
#import "AboutViewController.h"
#import "AppDelegateInternal.h"
#import "AppDelegate.h"
#import "AppGroup.h"
#import "CurrentRoot.h"
#import "Diagnostics.h"
#import "DiagnosticsBridge.h"
#import "GuestFileBridge.h"
#import "iOSFS.h"
#import "SceneDelegate.h"
#import "AudioDevice.h"
#import "AudioALSA.h"
#import "PasteboardDevice.h"
#import "URLDevice.h"
#import "NotificationDevice.h"
#import "LocationDevice.h"
#import "MicDevice.h"
#import "AudioPlayerEngine.h"
#import "SwapFilePicker.h"
#import "NSObject+SaneKVO.h"
#import "Roots.h"
#import "Terminal.h"
#import "TerminalViewController.h"
#import "TipJarViewController.h"
#import "NativeUserForm.h"
#include "kernel/checkpoint.h"
#include "kernel/BatteryStatus.h"
#import "UserPreferences.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "WorkspaceTestHooks.h"
#import "GameControllers.h"
#include "kernel/init.h"
#include "kernel/native_root.h"
#include "kernel/guest_sshd.h"
#include "kernel/foreign_exec.h"
#include "kernel/calls.h"
#include "kernel/task.h"
#include "fs/dyndev.h"
#include "fs/devices.h"
#include "fs/virtgpu.h"
#include "tools/fakefs.h"
#include "fs/path.h"
#include "fs/real.h"
#include "fs/tty.h"
#include "app/RTCDevice.h"
#include "util/sync.h"
#include "app/LocationDevice.h"
#include "fs/fake-db.h"
#include "kernel/swap.h"
#include "kernel/zswap.h"
#include "fs/sockrestart.h"
#include "fs/sock.h"
#import <os/log.h>
#import <os/lock.h>
#include "platform/platform.h"

// The App Store build refuses port 62078, lockdown (fs/sock.h). Set from a
// constructor so it holds before anything runs, whichever way the app boots or
// restores. AOK_REFUSE_LOCKDOWN is a build setting (app/Project.xcconfig): YES for
// Release, which App Store and TestFlight builds are archived from, and NO for
// the GitHub IPAs, which are for sideloading.
#if AOK_REFUSE_LOCKDOWN_YES
__attribute__((constructor)) static void ISHRefuseLockdown(void) {
    sock_refuse_lockdown = true;
}
#endif

// Visible in Console.app with subsystem app.ish.iSH-AOK, category suspend.
os_log_t ISHSuspendLog(void) {
    static os_log_t log;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ log = os_log_create("app.ish.iSH-AOK", "suspend"); });
    return log;
}

static const NSTimeInterval kISHBackgroundTimeUpSeconds = 5.0;

// Runs `work` holding a background-task assertion, so iOS does not suspend us
// partway through. Used for the boot mount phase: a fakefs mount opens a SQLite
// connection and can run a whole migration pass, and being suspended inside one
// is fatal (RUNNINGBOARD 0xdead10cc, "suspended while holding a file lock").
// Ten of the field reports are exactly that, killed 1 to 2 seconds after launch
// with a thread in fakefs_mount -> fake_db_init or in fakefs_migrate.
// Safe against the block's early returns, since the assertion is ended after
// `work` returns however it returns.
void ISHRunHoldingBackgroundAssertion(NSString *name, void (^work)(void)) {
    UIApplication *app = UIApplication.sharedApplication;
    __block UIBackgroundTaskIdentifier task = UIBackgroundTaskInvalid;
    __block os_unfair_lock taskLock = OS_UNFAIR_LOCK_INIT;
    void (^endTask)(void) = ^{
        os_unfair_lock_lock(&taskLock);
        UIBackgroundTaskIdentifier claimed = task;
        task = UIBackgroundTaskInvalid;
        os_unfair_lock_unlock(&taskLock);
        if (claimed != UIBackgroundTaskInvalid)
            [app endBackgroundTask:claimed];
    };
    task = [app beginBackgroundTaskWithName:name expirationHandler:endTask];
    // Asked for once iOS has said that the background time is up, with four
    // seconds left, it is given and its handler is never called; and iOS ends
    // the app for not giving it back (0x2182bad2). Seen on an M4 iPad: the Wi-Fi
    // changed 2.7 s after that, and the DNS refresh waited for a filesystem that
    // was closed for the suspension. It holds nothing off by then in any case.
    dispatch_async(dispatch_get_main_queue(), ^{
        if (app.backgroundTimeRemaining < kISHBackgroundTimeUpSeconds)
            endTask();
    });
    work();
    endTask();
}


void ios_handle_exit(struct task *task, int code) {
    // we are interested in init and in children of init
    // this is called with pids_lock as an implementation side effect, please do not cite as an example of good API design
    if (task == NULL)
        return;

    if (task->pid > MAX_PID) { // Corruption
        printk("ERROR: Insane PID in ios_handle_exit(%d)\n", task->pid);
        return;
    }

    // The exit hook runs under pids_lock, and for the leader exit path the task's
    // general_lock is still held by do_exit(). Taking it again here deadlocks the
    // exiting thread and wedges any later task creation behind pids_lock.
    bool should_notify = task->parent == NULL || task->parent->parent == NULL;
    if (!should_notify)
        return;

    // pid should be saved now since task would be freed
    pid_t pid = task->pid;
    pid_t ppid = task->parent != NULL ? task->parent->pid : -1;
    pid_t tgid = task->tgid;
    char comm[sizeof(task->comm)];
    snprintf(comm, sizeof(comm), "%s", task->comm);
    ISHDiagnosticsRecordGuestExitSyncDetailed(pid, ppid, tgid, comm, code);
    NSString *commString = [NSString stringWithUTF8String:comm] ?: @"";

    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *decoded = nil;
        if ((code & 0xff) == 0x7f) {
            decoded = [NSString stringWithFormat:@"stopped sig=%d status=%#x", (code >> 8) & 0xff, code];
        } else if ((code & 0x7f) == 0) {
            decoded = [NSString stringWithFormat:@"exited code=%d status=%#x", (code >> 8) & 0xff, code];
        } else {
            decoded = [NSString stringWithFormat:@"signaled sig=%d core=%d status=%#x",
                       code & 0x7f, (code & 0x80) != 0, code];
        }
        [ISHDiagnosticsStore recordBreadcrumb:@"process.exit"
                                      details:@{@"pid": @(pid),
                                                @"ppid": @(ppid),
                                                @"tgid": @(tgid),
                                                @"comm": commString,
                                                @"code": @(code),
                                                @"decoded": decoded ?: @""}];
        [[NSNotificationCenter defaultCenter] postNotificationName:ProcessExitedNotification
                                                            object:nil
                                                          userInfo:@{@"pid": @(pid),
                                                                     @"code": @(code)}];
    });
}

// ---- guest halt ------------------------------------------------------------
//
// `reboot`, `poweroff` and `halt` end in init exiting: AOK's reboot(2) refuses,
// so busybox init (like any init whose reboot call returns) just exits. AOK
// cannot boot a second machine inside the same process, so for the rest of this
// launch the guest is gone, and a new launch is the reboot.
//
// Before this hook existed the kernel host-SIGKILLed whatever task outlived
// init, which took the whole app with it, and a terminal opened afterwards
// crashed on the dead init (#587). The kernel now stops those tasks with a guest
// SIGKILL and refuses new ones; what is left for the app is to not keep trying,
// and to say what happened instead of looking broken.
atomic_bool ishGuestHalted;

// Set once a Suspend has written its image and left the machine frozen. The
// guest is not halted -- its processes are all still there, parked -- but it
// is just as finished, and for the same reason nothing may save it again: a
// second save would thaw what the suspend stopped and run the guest on past
// the moment its image describes.
atomic_bool ishGuestSuspended;

bool ISHGuestSuspended(void) {
    return atomic_load(&ishGuestSuspended);
}

bool ISHGuestHalted(void) {
    return atomic_load(&ishGuestHalted);
}

static NSString *ISHGuestHaltDescription(int status) {
    if ((status & 0x7f) == 0) {
        int code = (status >> 8) & 0xff;
        return code == 0 ? @"init exited" : [NSString stringWithFormat:@"init exited with status %d", code];
    }
    return [NSString stringWithFormat:@"init was killed by signal %d", status & 0x7f];
}

static void ISHPresentGuestHaltedAlert(int status, int attempt) {
    UIViewController *host = ISHActivePresentationViewController();
    if (host == nil || host.presentedViewController != nil) {
        // No scene yet, or something is already up (a resume picker, another
        // alert). Try again shortly rather than stack on top of it.
        if (attempt < 20) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                ISHPresentGuestHaltedAlert(status, attempt + 1);
            });
        }
        return;
    }
    NSString *message = [NSString stringWithFormat:
        NSLocalizedString(@"The Linux system has shut down (%@). That is what reboot, poweroff and halt do.\n\n"
        @"AOK-Workstation can't start it again while the app is running. Quit, then open AOK-Workstation again to boot it.", @"System Halted alert message; %@ says how init ended"),
        ISHGuestHaltDescription(status)];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"System Halted", @"Alert title after the guest shuts down")
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    // One button. There was a second, "Quit AOK-Workstation", which called exit(0):
    // an app may not terminate itself (see ISHPresentFinalScreen), and the
    // message above already says what to do. No final screen of its own
    // either, unlike a suspend: the terminal behind this alert has already
    // replaced itself with "System halted. Quit and reopen AOK-Workstation to boot it
    // again." (TerminalViewController), so that is what OK returns to.
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button") style:UIAlertActionStyleCancel handler:nil]];
    [host presentViewController:alert animated:YES completion:nil];
}

// halt_hook. Runs once, with pids_lock held (kernel/exit.c): on init's thread,
// with init's general_lock too, when init exits; on the caller's thread when a
// reboot(2) halts the machine first (halt_machine). So it takes no locks and
// waits for nothing: set the flag and hand the rest to the main queue. A suspend the guest asks for does not come
// here in the app: it goes to ios_handle_guest_suspend. (On the CLI it does,
// on its way to ending the process.)
void ios_handle_halt(int status) {
    atomic_store(&ishGuestHalted, true);
    dispatch_async(dispatch_get_main_queue(), ^{
        [ISHDiagnosticsStore recordBreadcrumb:@"guest.halted"
                                      details:@{@"status": @(status),
                                                @"description": ISHGuestHaltDescription(status)}];
        ISHPresentGuestHaltedAlert(status, 0);
    });
}

const char* getRenameRunDirString(void) {
    NSDate *currentDate = [NSDate date];
    NSDateFormatter *dateFormatter = [[NSDateFormatter alloc] init];
    [dateFormatter setDateFormat:@"yyyy-MM-dd_HH-mm-ss"];
    NSString *timestamp = [dateFormatter stringFromDate:currentDate];

    NSString *prefixedTimestamp = [NSString stringWithFormat:@"/tmp/old-run/%@", timestamp];

    // Convert to const char* and return
    return [prefixedTimestamp UTF8String];
}

// Put the abort message in the thread name so it gets included in the crash dump
void ios_handle_die(const char *msg) {
    char name[17];
    pthread_getname_np(pthread_self(), name, sizeof(name));
    NSString *newName = [NSString stringWithFormat:@"%s died: %s", name, msg];
    pthread_setname_np(newName.UTF8String);
    ISHDiagnosticsRecordGuestFatalSync("die", msg, NULL);
}

intptr_t bootError;
static NSString *const kSkipStartupMessage = @"Skip Startup Message";

bool PushInitTaskAsCurrent(struct task **previousCurrent) {
    *previousCurrent = current;

    struct task *init = pid_get_task_global_ref(1);

    if (init != NULL) {
        bool usable = false;
        lock(&init->general_lock, 0);
        usable = init->mm != NULL && init->mem != NULL &&
                 init->files != NULL && init->fs != NULL;
        unlock(&init->general_lock);
        if (!usable) {
            task_ref_cnt_mod(init, -1);
            init = NULL;
        }
    }

    current = init;
    return init != NULL;
}

BOOL ISHRunAsGuestInit(void (^block)(void)) {
    struct task *previous;
    if (!PushInitTaskAsCurrent(&previous)) {
        current = previous;
        return NO;
    }
    block();
    PopCurrentTask(previous);
    return YES;
}

// "Keep Screen Turned On". It was applied once, at launch, and that is not
// enough: the system's idea of the idle timer and the app's can part company
// while the app is inactive (reported 2026-10-12: the setting on, the screen
// locking after two minutes), and an assignment of the value the property
// already holds is then a no-op. So it is put again every time a scene
// becomes active, and through NO first so the YES is a change.
void ISHApplyIdleTimerPreference(void) {
    UIApplication *app = UIApplication.sharedApplication;
    BOOL keepOn = UserPreferences.shared.shouldDisableDimming;
    if (keepOn)
        app.idleTimerDisabled = NO;
    app.idleTimerDisabled = keepOn;
}

@implementation AppDelegate

+ (BOOL)pushUsableInitTaskAsCurrent:(struct task **)previousCurrent {
    return PushInitTaskAsCurrent(previousCurrent);
}

+ (void)popCurrentTask:(struct task *)previousCurrent {
    PopCurrentTask(previousCurrent);
}

// ---- Simulated swap: publishing the user's choice to the pager -------------
//
// docs/simulated_swap_plan.md section 3.13. Swap ships OFF and its size is the
// user's choice, so this is the one place those two preferences reach the
// pager. Both halves go across verbatim: swap_startup() in kernel/swap.c is
// where "enabled with no size" is refused, and it prints why, so this side must
// NOT quietly fold the pair into one flag -- a size the user never chose is
// exactly what section 3.13 forbids inventing, and an enable silently
// downgraded to "off" here would be indistinguishable from the pager having
// failed to start.
//
// swap_set_preference only RECORDS. Nothing allocates, opens a file or starts a
// thread until swap_startup() acts on it, which -boot does once, below, for the
// launch that is actually going to run a guest. That is the whole reason this
// can be called freely from a KVO observer: the observer's job is to make sure
// the record is current before the next boot reads it, not to reconfigure a
// running pager. Section 3.13 says settings take effect at the next launch, and
// swap_enable()'s own contract is that changing the size means paging
// everything back in first, so a live resize is deliberately not offered.
//
// -boot CALLS THIS ITSELF, and that call is the one that matters. The KVO
// observer alone would be too late: the usual launch boots from
// -application:willFinishLaunchingWithOptions:, which reaches +ensureBooted
// before -application:didFinishLaunchingWithOptions: has run at all, so the
// observer that the doEnableMulticore block sits beside does not yet exist when
// the guest starts. Multicore does not care, because it is re-read
// continuously; a launch-time decision read once by the pager does.
//
// The observer still earns its place, for the boots that happen later in a
// process's life -- the first one after choosing a root, a scene connecting to
// an app that had none, a Shortcuts intent waking a cold app -- and it publishes
// SYNCHRONOUSLY rather than hopping to the main queue like its neighbours, so a
// preference changed in the same turn as a boot cannot lose the race.
BOOL ISHPublishSwapConfiguration(NSInteger *outSizeMB) {
    UserPreferences *prefs = UserPreferences.shared;
    NSInteger sizeMB = prefs.swapSizeMB; // already clamped to 0...ISHSwapMaxSizeMB
    BOOL enabled = prefs.shouldEnableSwap;
    swap_set_preference(enabled ? true : false, (unsigned) sizeMB);
    // The compressed tier rides the same publish, for the same reason and with
    // the same contract: it only RECORDS, and zswap_startup acts on it. Both
    // are read once at boot, so a preference changed in the same turn as a boot
    // must already be recorded when the boot path looks.
    zswap_set_preference(prefs.shouldEnableCompressedMemory ? true : false,
                         (unsigned) prefs.compressedMemorySizeMB);
    if (outSizeMB != NULL)
        *outSizeMB = sizeMB;
    return enabled;
}

static UIViewController *CreateRootSelectionViewController(void) {
    UIViewController *rootsViewController = [[UIStoryboard storyboardWithName:@"Roots" bundle:nil] instantiateInitialViewController];
    UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:rootsViewController];
    return navigationController;
}

int ISHSuspendSessionSaveNow(BOOL leaveOutGPU) {
    // Nothing to save once init has exited: no machine is left to freeze.
    // Nor once a Suspend has stopped one -- see ishGuestSuspended.
    if (ISHGuestHalted() || ISHGuestSuspended())
        return _ESRCH;
    NSString *image = ISHSuspendSessionImagePath();
    if (image == nil)
        return _ENOENT;
    // The windows, in the same act as the guest. A checkpoint that describes
    // the processes but not the arrangement showing them comes back as a
    // running machine nobody can see -- which is exactly what a Workspace
    // suspend did before this: every shell alive, no terminals on screen.
    ISHWorkspaceCaptureLayoutForSuspend(image);
    return checkpoint_save_external_flags(image.fileSystemRepresentation,
                                          leaveOutGPU ? CKPT_SAVE_LEAVE_OUT : 0);
}

int ISHSuspendSessionSuspendAndStop(BOOL leaveOutGPU) {
    if (ISHGuestHalted() || ISHGuestSuspended())
        return _ESRCH;
    NSString *image = ISHSuspendSessionImagePath();
    if (image == nil)
        return _ENOENT;
    ISHWorkspaceCaptureLayoutForSuspend(image);
    // CKPT_SAVE_AND_HALT is what makes this a suspend rather than a save.
    // Up to 566 the stop was exit(0) on the line after this one, so taking
    // the exit out took the stop with it: the image was written and the guest
    // carried straight on, ticking away behind the final screen and writing
    // to the root the image would be resumed onto. Measured on 2026-11-15 --
    // a counter in the guest ran from 65 to 135 over the minute after
    // "Session suspended" went up.
    int err = checkpoint_save_external_flags(image.fileSystemRepresentation,
                                             CKPT_SAVE_AND_HALT |
                                             (leaveOutGPU ? CKPT_SAVE_LEAVE_OUT : 0));
    if (err < 0)
        return err;
    atomic_store(&ishGuestSuspended, true);
    os_log(ISHSuspendLog(), "session suspended on request; guest stopped");
    ISHPresentFinalScreen(NSLocalizedString(@"Session suspended", @"Final screen title after Suspend and Exit"),
                          NSLocalizedString(@"You can close AOK-Workstation now. The next launch picks this session up where you left it.",
                                            @"Final screen message after Suspend and Exit"));
    return 0;
}

// checkpoint_suspended_hook: the same ending, asked for from INSIDE the guest
// -- /AOK/tools/suspend.sh, or anything else that writes "suspend" to
// /proc/ish/checkpoint, which the guest may do once Suspend to Disk is on.
// The image is in place and every other task is frozen. This runs on the
// thread of the task that asked, which parks for good when it returns.
//
// Up to 566 the kernel ended the process at this point with exit(0): one
// documented command, typed at the prompt, and the app vanished. It had also
// thawed the guest first, so everything but the shell that asked ran on
// until the exit (tests/manual/suspend_stays.sh).
void ios_handle_guest_suspend(const char *host_path) {
    // First, and before anything that can wait: a save started now would thaw
    // the machine this suspend has just stopped. See ishGuestSuspended.
    atomic_store(&ishGuestSuspended, true);
    os_log(ISHSuspendLog(), "session suspended by the guest; guest stopped");
    // The windows, as for every other save. After the image here rather than
    // before it, because the request came from the guest and was not known
    // until it was done; nothing in the guest has moved since the freeze, so
    // what the terminals show is still what the image holds. Filed under the
    // path the image was written to, which is where a resume looks. Off the
    // main thread, so this waits for the capture, and gives up after 5 s.
    if (host_path != NULL && host_path[0] != '\0')
        ISHWorkspaceCaptureLayoutForSuspend(@(host_path));
    dispatch_async(dispatch_get_main_queue(), ^{
        [ISHDiagnosticsStore recordBreadcrumb:@"guest.suspended.byGuest"];
    });
    ISHPresentFinalScreen(NSLocalizedString(@"Session suspended", @"Final screen title after Suspend and Exit"),
                          NSLocalizedString(@"You can close AOK-Workstation now. The next launch picks this session up where you left it.",
                                            @"Final screen message after Suspend and Exit"));
}

static TerminalViewController *CreateTerminalViewController(void) {
    UIViewController *viewController = [[UIStoryboard storyboardWithName:@"Terminal" bundle:nil] instantiateInitialViewController];
    return [viewController isKindOfClass:TerminalViewController.class] ? (TerminalViewController *) viewController : nil;
}


+ (intptr_t)bootError {
    return bootError;
}

+ (NSString *)descriptionForISHErrno:(intptr_t)err {
    return ISHDescriptionForErrno(err);
}

+ (NSString *)bootFailureTitle {
    return bootFailureTitle;
}

+ (NSString *)bootFailureMessage {
    return bootFailureMessage;
}

+ (NSString *)bootFailureOverlayText {
    return bootFailureOverlayText;
}

+ (BOOL)bootUsesConsoleSessionFallback {
    return bootUsesConsoleSessionFallback;
}

+ (void)maybePresentStartupMessageOnViewController:(UIViewController *)vc {
    if ([NSUserDefaults.standardUserDefaults integerForKey:kSkipStartupMessage] >= 1)
        return;
    [NSUserDefaults.standardUserDefaults setInteger:1 forKey:kSkipStartupMessage];
}

// The relay's descriptor starts at -1 here, before anything can start it. It
// was set in didFinishLaunching, which runs after willFinishLaunching has
// booted the guest -- and the boot's DNS refresh had already started the relay
// on another thread by then. The reset made the app forget it: every later
// start bound a second relay and failed (EADDRINUSE), and resolv.conf lost
// the relay for the whole session (5th-generation iPad, 2026-10-01).
- (instancetype)init {
    if ((self = [super init]))
        _localDnsServerFD = -1;
    return self;
}

// Why the launch guard should not judge this launch (Diagnostics.h), or nil.
// Not one under a debugger, whose Stop ends it; not one from a test harness,
// which ends it on purpose (every harness passes an ISH_ variable); and not
// one that boots nothing anyway. A launch in the background cannot be told
// apart here: in a scene-based app applicationState is Background during
// willFinishLaunching for every launch (seen on the iOS 26.5 simulator).
// Those are covered instead by the background task in willFinishLaunching.
static NSString *LaunchGuardSkipReason(void) {
    struct kinfo_proc info = {0};
    size_t size = sizeof(info);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED))
        return @"debugger";
    for (NSString *name in NSProcessInfo.processInfo.environment)
        if ([name hasPrefix:@"ISH_"])
            return name;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults boolForKey:@"recovery"])
        return @"recovery";
    if ([defaults boolForKey:kPreferenceOpenDiagnosticsOnLaunchKey])
        return @"diagnostics";
    return nil;
}

- (BOOL)application:(UIApplication *)application willFinishLaunchingWithOptions:(NSDictionary<UIApplicationLaunchOptionsKey,id> *)launchOptions {
    // First, before anything can boot: two launches in a row that ended early
    // turn Recovery Mode on for this one. The 10 seconds start once the main
    // run loop does, so a boot that hangs it never counts as having lived.
    // A launch in the background (a location relaunch) could be suspended
    // before the 10 seconds and ended later, which would look like an early
    // end; the background task keeps it running for them, and if iOS ends
    // that time first, the launch lived long enough to be suspended.
    ISHLaunchGuardBegin(LaunchGuardSkipReason());
    static UIBackgroundTaskIdentifier launchGuardTask;
    launchGuardTask = [application beginBackgroundTaskWithName:@"launch guard" expirationHandler:^{
        ISHLaunchGuardSurvived(@"background time ended");
        [application endBackgroundTask:launchGuardTask];
        launchGuardTask = UIBackgroundTaskInvalid;
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (10 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        ISHLaunchGuardSurvived(@"10 s");
        if (launchGuardTask != UIBackgroundTaskInvalid) {
            [application endBackgroundTask:launchGuardTask];
            launchGuardTask = UIBackgroundTaskInvalid;
        }
    });
    [ISHDiagnosticsStore recordLaunchStage:@"application.willFinishLaunching"
                                   details:launchOptions.count != 0 ? @{@"launchOptions": launchOptions.description} : nil];
    [ISHDiagnosticsStore recordBreadcrumb:@"application.willFinishLaunching"
                                  details:launchOptions.count != 0 ? @{@"launchOptions": launchOptions.description} : nil];
    // Before anything can boot the guest.
    ISHSuspendGuardStart();
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults boolForKey:@"hail mary"]) {
        [defaults removeObjectForKey:kPreferenceBootCommandKey];
        [defaults removeObjectForKey:kPreferenceLaunchCommandKey];
        [defaults setBool:NO forKey:@"hail mary"];
    }
    // The battery, thermal state and time zone the kernel reports, cached on the
    // main queue (kernel/BatteryStatus.m). First, because this is the earliest
    // anything can boot the guest, and the boot reads the zone to set
    // /etc/localtime. Ahead of the recovery check too, so that no later path to
    // ensureBooted has to know whether it ran; it costs a few property reads.
    ISHHostStatusStart();
    if ([NSUserDefaults.standardUserDefaults boolForKey:@"recovery"])
        return YES;

    [Roots instance];
    // No filesystem: AOK-Workstation Native, rather than the Filesystems screen. The
    // first window is the one the picker gives the native root, unless the
    // person already chose the Workspace or the Wayland display.
    NSString *nativeInitialWindow = [Roots.instance provisionNativeRootIfEmpty];
    if (nativeInitialWindow.length != 0) {
        NSString *currentInitialWindow = [defaults stringForKey:kPreferenceInitialWindowKey];
        if (![currentInitialWindow isEqualToString:ISHInitialWindowWorkspaceValue] &&
                ![currentInitialWindow isEqualToString:ISHInitialWindowWaylandValue])
            [defaults setObject:nativeInitialWindow forKey:kPreferenceInitialWindowKey];
    }
    [ISHDiagnosticsStore recordLaunchStage:@"roots.loaded"
                                   details:@{@"needsInitialRootSelection": @(Roots.instance.needsInitialRootSelection),
                                             @"defaultRoot": Roots.instance.defaultRoot ?: @""}];
    // Held back when there is a saved session to choose between, because the
    // choice decides whether this boots at all or is rebuilt from an image, and
    // ensureBooted is dispatch_once -- whoever calls it first settles it.
    // TerminalViewController asks, then boots.
    //
    // Launching WITHOUT booting is already a path the app takes: it is what
    // happens while the root picker is up (the condition right here) -- with
    // no filesystem at all, which a fresh install no longer is (it gets AOK-Workstation
    // Native above) unless making that failed. This is the second reason.
    if (!Roots.instance.needsInitialRootSelection && ISHSessionResumeChoicePending()) {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.deferred.sessionChoice"];
    } else if (!Roots.instance.needsInitialRootSelection) {
        bootError = [AppDelegate ensureBooted];
        NSMutableDictionary<NSString *, id> *bootCheckDetails = [NSMutableDictionary dictionaryWithObject:@(bootError)
                                                                                                    forKey:@"bootError"];
        if (bootFailureDetails.count != 0)
            bootCheckDetails[@"failure"] = bootFailureDetails;
        [ISHDiagnosticsStore recordLaunchStage:@"application.boot.checked"
                                       details:bootCheckDetails];
    }


    return YES;
}

void NetworkReachabilityCallback(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags flags, void *info) {
    AppDelegate *self = (__bridge AppDelegate *) info;
    [self scheduleDnsRefresh:@"reachability"];
}

static UINavigationController *CreateAboutNavigationController(BOOL recoveryMode, BOOL startInDiagnostics) {
    UINavigationController *navigationController = [[UIStoryboard storyboardWithName:@"About" bundle:nil] instantiateInitialViewController];
    AboutViewController *aboutViewController = (AboutViewController *) navigationController.topViewController;
    aboutViewController.recoveryMode = recoveryMode;
    aboutViewController.startInDiagnostics = startInDiagnostics;
    return navigationController;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    // tests/workspace/restore_test.sh's remote control; inert without
    // ISH_WORKSPACE_TEST=1 in the environment.
    ISHWorkspaceTestHooksStart();
    ISHGameControllersStart();
    [ISHDiagnosticsStore recordLaunchStage:@"application.didFinishLaunching"
                                   details:launchOptions.count != 0 ? @{@"launchOptions": launchOptions.description} : nil];
    [ISHDiagnosticsStore recordBreadcrumb:@"application.didFinishLaunching"
                                  details:launchOptions.count != 0 ? @{@"launchOptions": launchOptions.description} : nil];
    ISHInstallHomeScreenQuickActions();
    // Install the UNUserNotificationCenter delegate up front so a /dev/notification
    // write always shows while the app is on screen. This only registers a delegate;
    // it never prompts -- authorization is still requested lazily on first write.
    notification_install_delegate();
    // Re-donate the App Shortcuts phrases (app/ISHAppShortcuts.swift). Looked
    // up at runtime rather than through the generated Swift header: that
    // header belongs to the app target, and this file compiles earlier, in
    // libiSH-AOKApp, where a __has_include would always be false. The class is
    // absent below iOS 16 or if AppIntents wasn't available at build time.
    // NSSelectorFromString for the same reason: no header here declares it.
    Class appShortcutsBridge = NSClassFromString(@"ISHAppShortcutsBridge");
    SEL refreshAppShortcuts = NSSelectorFromString(@"refreshAppShortcuts");
    if ([appShortcutsBridge respondsToSelector:refreshAppShortcuts])
        ((void (*)(id, SEL)) [appShortcutsBridge methodForSelector:refreshAppShortcuts])(appShortcutsBridge, refreshAppShortcuts);
    // Finishes a tip (Settings > Leave a Tip) that completed while no screen
    // was waiting for it. StoreKit hands an unfinished one over again at every
    // launch until something finishes it.
    ISHTipJarStartObservingTransactions();
    // get the network permissions popup to appear on chinese devices
    [[NSURLSession.sharedSession dataTaskWithURL:[NSURL URLWithString:@"http://captive.apple.com"]] resume];

    // Extraction temp files outlive the process that wrote them. The cache
    // that knows about them is in-memory only, so a previous run's copies are
    // unreachable -- never reused, never deleted -- and NSTemporaryDirectory is
    // purged by iOS on its own schedule, if at all. Reclaim them here, before
    // anything has had a chance to extract. Bulk lane, dispatched async with no
    // path claims: it neither holds launch nor orders against later work.
    [ISHGuestFileBridge.sharedBridge clearExtractionCache];

    // No-op unless ISH_BRIDGE_LANE_SELFTEST is set; it waits for the guest to
    // come up on a queue of its own rather than holding launch.
    ISHGuestFileBridgeRunSelfTestIfRequested();

    if ([NSUserDefaults.standardUserDefaults boolForKey:@"FASTLANE_SNAPSHOT"])
        [UIView setAnimationsEnabled:NO];

    NSString *ishVersion = [NSString stringWithFormat:@"AOK-Workstation %@ (%@)",
                         [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
                         [NSBundle.mainBundle objectForInfoDictionaryKey:(NSString *) kCFBundleVersionKey]];
    extern const char *proc_ish_version;
    proc_ish_version = strdup(ishVersion.UTF8String);
    // this defaults key is set when taking app store screenshots
    extern void uts_set_boot_hostname(const char *hostname);
    extern bool doEnableMulticore;
    extern bool doEnableExtraLocking;
    NSString *hostnameOverride = [NSUserDefaults.standardUserDefaults stringForKey:@"hostnameOverride"];
    if (hostnameOverride) {
        uts_set_boot_hostname(hostnameOverride.UTF8String);
    }
    
    [UserPreferences.shared observe:@[@"shouldDisableDimming"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            ISHApplyIdleTimerPreference();
        });
    }];
    
    [UserPreferences.shared observe:@[@"shouldEnableMulticore"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            doEnableMulticore = UserPreferences.shared.shouldEnableMulticore;
        });
    }];
    // Programs from other roots (kernel/foreign_exec.c): read by every exec,
    // so a change applies to the next program started, nothing restarted.
    [UserPreferences.shared observe:@[@"foreignExecMode"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        NSString *mode = UserPreferences.shared.foreignExecMode;
        int parsed = foreign_exec_parse_mode(mode.UTF8String, strlen(mode.UTF8String));
        if (parsed >= 0)
            foreign_exec_set_mode((enum foreign_exec_mode) parsed);
    }];
    [UserPreferences.shared observe:@[@"shouldEnableHLE"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            extern bool doEnableHLE;
            doEnableHLE = UserPreferences.shared.shouldEnableHLE;
        });
    }];
    // The cache of translated code (jit.c's exec cache). On turns the guest's
    // ASLR off with it, which is what the setting's footer tells the user.
    [UserPreferences.shared observe:@[@"shouldEnableJITCache"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            extern void jit_xcache_set_enabled(bool on);
            jit_xcache_set_enabled(UserPreferences.shared.shouldEnableJITCache);
        });
    }];
    [UserPreferences.shared observe:@[@"shouldShareLibraryAddresses"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            extern int library_addresses_get(void);
            extern void library_addresses_set(int value);
            // A write makes the addresses new ones, so not for nothing.
            if (library_addresses_get() != UserPreferences.shared.shouldShareLibraryAddresses)
                library_addresses_set(UserPreferences.shared.shouldShareLibraryAddresses);
        });
    }];
    [UserPreferences.shared observe:@[@"shouldEnableCryptoAccel"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            extern bool doEnableCryptoAccel;
            doEnableCryptoAccel = UserPreferences.shared.shouldEnableCryptoAccel;
        });
    }];
    [UserPreferences.shared observe:@[@"shouldEnablePixAccel"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            extern bool doEnablePixAccel;
            doEnablePixAccel = UserPreferences.shared.shouldEnablePixAccel;
        });
    }];
    [UserPreferences.shared observe:@[@"shouldEnableExtraLocking"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            doEnableExtraLocking = UserPreferences.shared.shouldEnableExtraLocking;
        });
    }];
    // Simulated swap. Both keys go to the same place; ISHPublishSwapConfiguration
    // above says why this observer does NOT hop to the main queue the way its
    // neighbours do, and why -boot publishes for itself as well. A change here
    // is recorded for the next boot and does not reach a running pager -- swap
    // is sized once at launch and is deliberately not resizable in place
    // (docs/simulated_swap_plan.md section 3.13).
    [UserPreferences.shared observe:@[@"shouldEnableSwap", @"swapSizeMB", @"shouldEnableCompressedMemory", @"compressedMemorySizeMB"] options:NSKeyValueObservingOptionInitial
                              owner:self usingBlock:^(typeof(self) self) {
        ISHPublishSwapConfiguration(NULL);
    }];

        // This code is IPv4 and IPv6 aware: see https://developer.apple.com/library/archive/samplecode/Reachability/Listings/ReadMe_md.html.
    struct sockaddr_in address = {
        .sin_len = sizeof(address),
        .sin_family = AF_INET,
    };

    // Stored in the ivar: the property is a plain assign, so the +1 reference
    // from Create is owned here and released where it is unscheduled.
    _reachability = SCNetworkReachabilityCreateWithAddress(kCFAllocatorDefault, (struct sockaddr *) &address);
    if (_reachability != NULL) {
        SCNetworkReachabilityContext context = {
            .info = (__bridge void *) self,
        };
        SCNetworkReachabilitySetCallback(_reachability, NetworkReachabilityCallback, &context);
        SCNetworkReachabilityScheduleWithRunLoop(_reachability, CFRunLoopGetMain(), kCFRunLoopCommonModes);
    }
    [self configureDns];

    self.metricKitSubscriber = [ISHMetricKitSubscriber new];
    [self.metricKitSubscriber registerIfAvailable];

    if (self.window != nil) {
        // For iOS <13, where the app delegate owns the window instead of the scene
        if ([NSUserDefaults.standardUserDefaults boolForKey:kPreferenceOpenDiagnosticsOnLaunchKey]) {
            [ISHDiagnosticsStore recordLaunchStage:@"launch.rootController.diagnostics"];
            self.window.rootViewController = CreateAboutNavigationController(NO, YES);
            ISHScheduleLaunchJournalCompletion(@{@"rootController": @"diagnostics"});
            return YES;
        }
        if ([NSUserDefaults.standardUserDefaults boolForKey:@"recovery"]) {
            [ISHDiagnosticsStore recordLaunchStage:@"launch.rootController.recovery"];
            self.window.rootViewController = CreateAboutNavigationController(YES, NO);
            ISHScheduleLaunchJournalCompletion(@{@"rootController": @"recovery"});
            return YES;
        }
        if (Roots.instance.needsInitialRootSelection) {
            [NSNotificationCenter.defaultCenter removeObserver:self
                                                          name:RootsDidFinishInitialSelectionNotification
                                                        object:nil];
            [NSNotificationCenter.defaultCenter addObserver:self
                                                   selector:@selector(rootsDidFinishInitialSelection:)
                                                       name:RootsDidFinishInitialSelectionNotification
                                                     object:nil];
            [ISHDiagnosticsStore recordLaunchStage:@"launch.rootController.initialRootSelection"];
            self.window.rootViewController = CreateRootSelectionViewController();
            ISHScheduleLaunchJournalCompletion(@{@"rootController": @"initial-root-selection"});
            return YES;
        }
        if (ISHShouldLaunchWorkspaceAtStartup()) {
            [ISHDiagnosticsStore recordLaunchStage:@"launch.rootController.workspace"];
            self.window.rootViewController = ISHCreateWorkspaceNavigationController();
            ISHScheduleLaunchJournalCompletion(@{@"rootController": @"workspace"});
            return YES;
        }
        TerminalViewController *vc = (TerminalViewController *) self.window.rootViewController;
        currentTerminalViewController = vc;
        [ISHDiagnosticsStore recordLaunchStage:@"launch.terminal.startNewSession"];
        [vc startNewSession];
    }
    return YES;
}

- (void)continueAfterInitialRootImportIfNeeded {
    if (Roots.instance.needsInitialRootSelection)
        return;
    if (self.window == nil)
        return;
    if ([self.window.rootViewController isKindOfClass:TerminalViewController.class])
        return;

    self.waitingForInitialRootImport = NO;
    if (ISHShouldLaunchWorkspaceAtStartup()) {
        [ISHDiagnosticsStore recordLaunchStage:@"launch.rootController.workspace.afterInitialImport"];
        self.window.rootViewController = ISHCreateWorkspaceNavigationController();
        ISHScheduleLaunchJournalCompletion(@{@"rootController": @"workspace"});
        return;
    }
    TerminalViewController *vc = CreateTerminalViewController();
    if (vc == nil)
        return;

    self.window.rootViewController = vc;
    currentTerminalViewController = vc;
    [ISHDiagnosticsStore recordLaunchStage:@"launch.terminal.startNewSession.afterInitialImport"];
    [vc startNewSession];
}

- (void)rootsDidFinishInitialSelection:(__unused NSNotification *)notification {
    [self continueAfterInitialRootImportIfNeeded];
}

- (void)application:(UIApplication *)application didDiscardSceneSessions:(NSSet<UISceneSession *> *)sceneSessions API_AVAILABLE(ios(13.0)) {
    for (UISceneSession *sceneSession in sceneSessions) {
        NSString *terminalUUID = sceneSession.stateRestorationActivity.userInfo[@"TerminalUUID"];
        [[Terminal terminalWithUUID:[[NSUUID alloc] initWithUUIDString:terminalUUID]] destroy];
    }
}

- (void)dealloc {
    [self.metricKitSubscriber unregisterIfNeeded];
    [self stopLocalDnsServer];
#if __has_include(<Network/Network.h>)
    if (@available(iOS 12.0, *)) {
        if (self.pathMonitor != nil) {
            nw_path_monitor_cancel(self.pathMonitor);
            self.pathMonitor = nil;
            self.pathMonitorQueue = nil;
        }
    }
#endif
    if (self.reachability != NULL) {
        SCNetworkReachabilityUnscheduleFromRunLoop(self.reachability, CFRunLoopGetMain(), kCFRunLoopCommonModes);
        CFRelease(self.reachability);
    }
}

- (void)exitApp {
    // Was: destroy the scenes, [app suspend] (a private selector reached
    // through an id so it did not have to be declared), then exit(0) 750 ms
    // later. The suspend existed only to make the exit look like an ordinary
    // backgrounding rather than a crash -- so removing the exit removes the
    // reason for the private call too, and both are gone.
    //
    // The filesystem has already been set by the caller; it takes effect on
    // the next launch either way. The same alert also offers "Next Launch",
    // which is this without the restart.
    ISHPresentFinalScreen(NSLocalizedString(@"Filesystem changed", @"Final screen title after choosing to switch filesystem"),
                          NSLocalizedString(@"Close AOK-Workstation and open it again to start on the filesystem you chose.",
                                            @"Final screen message after choosing to switch filesystem"));
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    [ISHDiagnosticsStore recordBreadcrumb:@"application.didEnterBackground"];
    // No suspend-guard work here on purpose: this app adopts UIScene, so UIKit
    // never calls this method and anything hung off it would silently not run.
    // SceneDelegate's sceneDidEnterBackground: drives it instead.
}

- (void)applicationWillEnterForeground:(UIApplication *)application {
    [ISHDiagnosticsStore recordBreadcrumb:@"application.willEnterForeground"];
    // Re-published here because changing it is what put us in the background:
    // the iOS Settings app is a different app, so flipping the switch there
    // and coming back is exactly this path. Without it the guest's own control
    // of suspend would only follow the switch across a relaunch.
    checkpoint_set_guest_control(UserPreferences.shared.shouldSuspendToDisk);
    // External swap was switched on in Settings with no directory chosen yet:
    // ask for one now. Settings.bundle cannot run code, so coming back from the
    // Settings app is the first chance. The picker holds itself until it
    // answers (SwapFilePicker). Cancelling turns the switch back off, so a user
    // who changed their mind is not asked again on every return to the app.
    // The choice takes effect at the next launch, like the rest of swap.
    UserPreferences *prefs = UserPreferences.shared;
    // Switched off: forget the directory, so switching it on again asks afresh.
    // That is the only way to move swap to a different folder or drive.
    if (!prefs.shouldEnableSwapOnExternal && prefs.swapExternalBookmark != nil) {
        prefs.swapExternalBookmark = nil;
        prefs.swapExternalPath = @"";
    }
    static BOOL swapPickerShowing;
    if (prefs.shouldEnableSwapOnExternal && prefs.swapExternalBookmark == nil && !swapPickerShowing) {
        UIViewController *presenter = ISHActivePresentationViewController();
        if (presenter != nil) {
            swapPickerShowing = YES;
            [[SwapFilePicker new] presentFrom:presenter completion:^(NSURL *url) {
                swapPickerShowing = NO;
                if (url == nil) {
                    prefs.shouldEnableSwapOnExternal = NO;
                    NSLog(@"swap: no directory chosen; external swap switched back off");
                    return;
                }
                // A bookmark of a picked URL is made while holding its access.
                BOOL accessing = [url startAccessingSecurityScopedResource];
                NSError *error = nil;
                NSData *bookmark = [url bookmarkDataWithOptions:0
                                 includingResourceValuesForKeys:nil
                                                  relativeToURL:nil
                                                          error:&error];
                if (accessing)
                    [url stopAccessingSecurityScopedResource];
                if (bookmark == nil) {
                    NSLog(@"swap: cannot remember %@: %@", url.path, error);
                    prefs.shouldEnableSwapOnExternal = NO;
                    return;
                }
                prefs.swapExternalBookmark = bookmark;
                prefs.swapExternalPath = url.path;
                NSLog(@"swap: external swap directory chosen: %@ (used from the next launch)", url.path);
            }];
        }
    }
}

- (void)refreshDnsConfiguration {
    [self scheduleDnsRefresh:@"preference-change"];
}

@end

NSString *const ProcessExitedNotification = @"ProcessExitedNotification";
