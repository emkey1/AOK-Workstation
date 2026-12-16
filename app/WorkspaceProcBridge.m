//
//  WorkspaceProcBridge.m
//  AOK-Workstation
//
//  The /proc/ish/workspace and /proc/ish/applets bridge: what a guest may
//  ask of the Workspace.
//

#import <os/lock.h>
#import "WorkspaceInternal.h"
#include "fs/proc/ish.h"
#include "kernel/errno.h"

#pragma mark - /proc/ish/workspace bridge

// The guest side of Workspace. Two questions a guest could not previously ask:
// "am I running under Workspace?" and "will you open this file for me?".
//
// GuestFileBridge goes the other way -- the app reading guest files -- so this
// is the first path in the other direction, and it is deliberately narrow: one
// verb, a fixed set of tool names, and a path the app resolves itself.

static char *ISHWorkspaceStatusImpl(void) {
    // Called from a guest thread. Reading a __weak under ARC is atomic, and a
    // stale-but-live controller is harmless here: the worst case is reporting
    // hosted=1 a moment after Workspace went away, and the open request that
    // follows is refused on the main thread where the check is authoritative.
    BOOL hosted = ISHWorkspaceActiveController != nil;
    NSMutableString *body = [NSMutableString string];
    [body appendFormat:@"hosted=%d\n", hosted ? 1 : 0];
    if (hosted) {
        [body appendFormat:@"tools=%@\n",
            [ISHWorkspaceOpenableToolIdentifiers() componentsJoinedByString:@","]];
        [body appendString:@"verbs=open\n"];
    } else {
        [body appendString:@"reason=this session is not hosted by Workspace\n"];
    }
    return strdup(body.UTF8String);
}

// `open <tool> [path]`. Returns 0 or a negative errno; never blocks, because
// it is called from a guest write(2) and UIKit must not be touched from a task
// thread -- the presenting is dispatched to the main queue and this returns.
//
// That means success here means "accepted", not "on screen". It is the honest
// answer available synchronously: whether a window can actually be presented
// depends on state only the main thread can see, and blocking a guest write on
// the UI queue is how you deadlock a terminal that is itself hosted by that UI.
static int ISHWorkspaceOpenImpl(const char *request) {
    if (request == NULL)
        return _EINVAL;
    NSString *line = [[NSString stringWithUTF8String:request]
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (line.length == 0)
        return _EINVAL;

    // Split into at most three: verb, tool, and the rest as the path. The path
    // is NOT split on whitespace -- guest filenames contain spaces, and a
    // launcher should not have to quote around this interface.
    NSRange firstGap = [line rangeOfString:@" "];
    if (firstGap.location == NSNotFound)
        return _EINVAL;
    NSString *verb = [line substringToIndex:firstGap.location];
    if (![verb isEqualToString:@"open"])
        return _EINVAL;
    NSString *rest = [[line substringFromIndex:NSMaxRange(firstGap)]
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    NSRange secondGap = [rest rangeOfString:@" "];
    NSString *tool = secondGap.location == NSNotFound ? rest
                                                      : [rest substringToIndex:secondGap.location];
    NSString *path = secondGap.location == NSNotFound ? nil
        : [[rest substringFromIndex:NSMaxRange(secondGap)]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (path.length == 0)
        path = nil;

    // Refuse an unknown tool HERE, synchronously, so the guest gets a real
    // errno it can act on rather than silence from a queue it cannot observe.
    if (![ISHWorkspaceOpenableToolIdentifiers() containsObject:tool])
        return _EINVAL;
    // A relative path has no meaning by the time this reaches the main queue:
    // the guest's cwd is not the app's, and it may have changed or the process
    // exited. Make the caller resolve it. The one exception is a stream's web
    // address for the video player (`ws-videoplayer https://.../live.m3u8`).
    BOOL streamAddress = ([tool isEqualToString:@"videoplayer"] || [tool isEqualToString:@"browser"]) &&
        ([path hasPrefix:@"http://"] || [path hasPrefix:@"https://"]);
    if (path != nil && ![path hasPrefix:@"/"] && !streamAddress)
        return _EINVAL;

    if (ISHWorkspaceActiveController == nil)
        return _EOPNOTSUPP;

    dispatch_async(dispatch_get_main_queue(), ^{
        // Re-read on the main thread: this is the authoritative check, and
        // Workspace may have gone away between the guest's write and now.
        WorkspaceViewController *workspace = ISHWorkspaceActiveController;
        if (workspace == nil)
            return;
        // Wayland is one desktop session, not a document window:
        // start-wayland.sh runs one session at a time and refuses a second,
        // so a second window would only show that refusal. It is brought
        // forward the way the dock and the Launcher bring it forward, and a
        // path, which it has no use for, is ignored.
        if ([tool isEqualToString:ISHWorkspaceToolDisplayIdentifier]) {
            [workspace openOrFocusWorkspaceToolIdentifier:tool];
            return;
        }
        if (path != nil)
            [workspace openWorkspaceToolWithIdentifier:tool fileGuestPath:path];
        else
            [workspace openWorkspaceToolWithIdentifier:tool];
    });
    return 0;
}

#pragma mark - /proc/ish/applets bridge

// The applets are app UI, not processes (fs/proc/ish.c says why they are not
// given pids), so this is where a guest finds them. Every tool window counts.
// Terminal windows do not: what runs in a terminal is a guest process, and ps
// already shows it.
//
// Main thread only: it walks UIKit views.
static NSString *ISHWorkspaceAppletsBody(void) {
    WorkspaceViewController *workspace = ISHWorkspaceActiveController;
    if (workspace == nil)
        return @"";
    ISHWorkspaceContainedWindowView *front = nil;
    NSMutableArray<ISHWorkspaceContainedWindowView *> *applets = [NSMutableArray array];
    for (UIView *view in workspace.desktopSurfaceView.subviews.reverseObjectEnumerator) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        // Whatever window is on top, applet or terminal: an applet is only
        // "front" if nothing covers it.
        if (front == nil && !windowView.hidden && windowView != workspace.dockWindow)
            front = windowView;
        if (windowView.workspaceToolIdentifier.length == 0)
            continue;
        [applets addObject:windowView];
    }
    // Opening order, which stays put, rather than stacking order, which
    // changes every time one is tapped.
    [applets sortUsingComparator:^NSComparisonResult(ISHWorkspaceContainedWindowView *a,
                                                     ISHWorkspaceContainedWindowView *b) {
        if (a.workspaceWindowSerial == b.workspaceWindowSerial)
            return NSOrderedSame;
        return a.workspaceWindowSerial < b.workspaceWindowSerial ? NSOrderedAscending : NSOrderedDescending;
    }];
    CFTimeInterval now = CACurrentMediaTime();
    NSMutableString *body = [NSMutableString string];
    for (ISHWorkspaceContainedWindowView *windowView in applets) {
        // Desktops are numbered as the Desktops applet numbers them. The
        // Launcher and the Desktops applet are shared by every Desktop.
        NSString *desktop = [workspace isGlobalToolIdentifier:windowView.workspaceToolIdentifier]
            ? @"*" : [NSString stringWithFormat:@"%ld", (long) windowView.workspaceDesktopIndex + 1];
        // hidden: open, but on another Desktop.
        NSString *state = windowView == front ? @"front" : windowView.hidden ? @"hidden" : @"shown";
        NSString *title = [[(windowView.titleLabel.text ?: @"")
            componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]
            componentsJoinedByString:@" "];
        if (title.length == 0)
            title = @"-";
        long age = (long) MAX(0.0, now - windowView.workspaceOpenedAt);
        [body appendFormat:@"%lu %@ %@ %@ %ld %@\n", (unsigned long) windowView.workspaceWindowSerial,
            windowView.workspaceToolIdentifier, desktop, state, age, title];
    }
    return body;
}

// The last body the main thread built, for when it cannot answer in time.
static NSString *ISHWorkspaceAppletsLastBody = @"";
static os_unfair_lock ISHWorkspaceAppletsLastBodyLock = OS_UNFAIR_LOCK_INIT;

static void ISHWorkspaceAppletsRemember(NSString *body) {
    os_unfair_lock_lock(&ISHWorkspaceAppletsLastBodyLock);
    ISHWorkspaceAppletsLastBody = body;
    os_unfair_lock_unlock(&ISHWorkspaceAppletsLastBodyLock);
}

// Called from a guest read. The answer lives on the main thread, but a guest
// thread must not block on the UI indefinitely: that is how a terminal hosted
// by that same UI deadlocks (see ISHWorkspaceOpenImpl). So ask, wait a bounded
// time, and if the main thread is busy, answer with the last list it built.
static char *ISHAppletsStatusImpl(void) {
    if (NSThread.isMainThread) {
        NSString *body = ISHWorkspaceAppletsBody();
        ISHWorkspaceAppletsRemember(body);
        return strdup(body.UTF8String);
    }
    __block NSString *fresh = nil;
    dispatch_semaphore_t built = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *body = ISHWorkspaceAppletsBody();
        ISHWorkspaceAppletsRemember(body);
        fresh = body;
        dispatch_semaphore_signal(built);
    });
    if (dispatch_semaphore_wait(built, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC)) != 0) {
        os_unfair_lock_lock(&ISHWorkspaceAppletsLastBodyLock);
        NSString *last = ISHWorkspaceAppletsLastBody;
        os_unfair_lock_unlock(&ISHWorkspaceAppletsLastBodyLock);
        return strdup(last.UTF8String);
    }
    return strdup(fresh.UTF8String);
}

@interface ISHWorkspaceBridgeInstaller : NSObject
@end
@implementation ISHWorkspaceBridgeInstaller
// +load, matching ISHRootsControlInstaller: a guest can read /proc/ish/workspace
// the moment it is running, and a NULL hook there would report "no Workspace"
// rather than "not yet".
+ (void)load {
    ish_workspace_status = ISHWorkspaceStatusImpl;
    ish_workspace_open = ISHWorkspaceOpenImpl;
    ish_applets_status = ISHAppletsStatusImpl;
}
@end
