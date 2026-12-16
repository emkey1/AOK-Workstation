#import <os/lock.h>
#import <os/log.h>
#import "WorkspaceViewController.h"

#import "AboutNavigationController.h"
#import "AboutViewController.h"
#import "AppDelegate.h"
#import "Diagnostics.h"
#import "ExternalDisplaySceneDelegate.h"
#import "Roots.h"
#import "SceneDelegate.h"
#include "fs/devices.h"
#include "kernel/init.h"
#import "TerminalViewController.h"
#import "Snippets.h"
#import "DisplayViewController.h"
#import "UserPreferences.h"
#import "NSObject+SaneKVO.h"
#import "AudioPlayerEngine.h"
#import "AudioLibrary.h"
#import "MotePadDocumentStore.h"
#import "WorkspaceFileManager.h"
#import "WorkspaceSound.h"
#import "WorkspaceNotifications.h"
#import "WorkspaceMarkdownViewer.h"
#import "WorkspaceImageViewer.h"
#import "WorkspaceVideoPlayer.h"
#import "WorkspaceTranscoder.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import <WebKit/WebKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "GuestFileBridge.h"
#import <objc/runtime.h>
#include "kernel/task.h"
#include "fs/proc/ish.h"
#include "kernel/checkpoint.h"
#include "kernel/errno.h"
#include "kernel/swap.h"
#import "AppGroup.h"
#include <arpa/inet.h>
#include <fts.h>
#include <sys/stat.h>
#include <ifaddrs.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <net/if.h>
#include <sys/sysctl.h>
#include <string.h>

#import "WorkspaceInternal.h"

NSString *const ISHInitialWindowWorkspaceValue = @"workspace";
NSString *const ISHInitialWindowChooseFilesystemValue = @"choose-filesystem";
NSString *const ISHInitialWindowWaylandValue = @"wayland";

// The live Workspace, for the /proc/ish/workspace bridge to reach from a guest
// thread. Weak on purpose: leaving Workspace mode deallocates the controller
// and this goes nil by itself, which is exactly the answer the guest should
// get -- "there is no Workspace" rather than a dangling one.
__weak WorkspaceViewController *ISHWorkspaceActiveController = nil;


// Every tool a guest may name. The guest gets this list by reading
// /proc/ish/workspace, and anything not on it is refused: a guest asking the
// app to put something on screen must only be able to ask for things that were
// decided here, not for whatever string it can construct.
NSArray<NSString *> *ISHWorkspaceOpenableToolIdentifiers(void) {
    static NSArray<NSString *> *tools;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        tools = @[ISHWorkspaceToolMotePadIdentifier, ISHWorkspaceToolFileManagerIdentifier,
                  ISHWorkspaceToolMarkdownViewerIdentifier, ISHWorkspaceToolImageViewerIdentifier,
                  ISHWorkspaceToolVideoPlayerIdentifier, ISHWorkspaceToolTranscodeIdentifier, ISHWorkspaceToolAudioIdentifier,
                  ISHWorkspaceToolEqualizerIdentifier, ISHWorkspaceToolSoundIdentifier,
                  ISHWorkspaceToolNotificationsIdentifier,
                  ISHWorkspaceToolBrowserIdentifier, ISHWorkspaceToolLLMIdentifier,
                  ISHWorkspaceToolFilesystemsIdentifier, ISHWorkspaceToolStorageIdentifier,
                  ISHWorkspaceToolMonitorIdentifier, ISHWorkspaceToolNetworksIdentifier,
                  ISHWorkspaceToolStatusIdentifier, ISHWorkspaceToolSettingsIdentifier,
                  ISHWorkspaceToolThemesIdentifier, ISHWorkspaceToolLauncherIdentifier,
                  ISHWorkspaceToolClockIdentifier, ISHWorkspaceToolInfoIdentifier,
                  ISHWorkspaceToolDiagnosticsIdentifier, ISHWorkspaceToolSessionsIdentifier,
                  ISHWorkspaceToolDisplayIdentifier, ISHWorkspaceToolWorkspacesIdentifier,
                  ISHWorkspaceToolShortcutsIdentifier];
    });
    return tools;
}

BOOL ISHWorkspaceUsesPhoneLayout(void) {
    return UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone;
}

// The Workspace ships two coexisting experiences, selected by the "Workspace Style"
// preference: Classic (the long-standing look) and Modern (the flat, ctwm-inspired
// reskin). Modern currently mirrors Classic; each rung fills in its divergences behind
// this gate so the Classic experience is never disturbed.
BOOL ISHWorkspaceUsesModernStyle(void) {
    return UserPreferences.shared.workspaceStyle == WorkspaceStyleModern;
}

// User-defined launcher shortcuts: each is @{@"name", @"command"} (a leaf that runs a command
// in a fresh terminal) or @{@"name", @"children"} (a group whose "children" is itself an array
// of shortcuts, recursively — lets a shortcut like "Remote Login" hold multiple hosts). Stored
// as a single tree in NSUserDefaults.
static NSString *const ISHWorkspaceLauncherShortcutsKey = @"ISHWorkspaceLauncherShortcuts";

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherShortcuts(void) {
    NSArray *stored = [NSUserDefaults.standardUserDefaults arrayForKey:ISHWorkspaceLauncherShortcutsKey];
    return [stored isKindOfClass:NSArray.class] ? stored : @[];
}

static void ISHWorkspaceSetLauncherShortcuts(NSArray<NSDictionary<NSString *, id> *> *shortcuts) {
    [NSUserDefaults.standardUserDefaults setObject:shortcuts forKey:ISHWorkspaceLauncherShortcutsKey];
    // Live-update any open Launcher applet (and the menu next time it's built).
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceLauncherShortcutsDidChangeNotification object:nil];
}

BOOL ISHWorkspaceShortcutIsGroup(NSDictionary<NSString *, id> *shortcut) {
    return [shortcut[@"children"] isKindOfClass:NSArray.class];
}

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceShortcutChildren(NSDictionary<NSString *, id> *shortcut) {
    NSArray *children = shortcut[@"children"];
    return [children isKindOfClass:NSArray.class] ? children : @[];
}

// Resolves the shortcut array living at `path` (a chain of child indices from the root),
// e.g. an empty path is the root list; @[@1] is the children of the group at root index 1.
// Returns an empty array for a path that no longer resolves (deleted out from under a stale view).
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherArrayAtPath(NSArray<NSNumber *> *path) {
    NSArray<NSDictionary<NSString *, id> *> *current = ISHWorkspaceLauncherShortcuts();
    for (NSNumber *indexNumber in path) {
        NSUInteger index = indexNumber.unsignedIntegerValue;
        if (index >= current.count)
            return @[];
        current = ISHWorkspaceShortcutChildren(current[index]);
    }
    return current;
}

// Deep-copies a shortcut tree into nested NSMutableArrays (dictionaries stay immutable leaves;
// only the arrays need to be mutable since edits replace/insert/remove/move whole dictionaries).
static NSMutableArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherDeepMutableCopy(NSArray<NSDictionary<NSString *, id> *> *array) {
    NSMutableArray<NSDictionary<NSString *, id> *> *copy = [NSMutableArray arrayWithCapacity:array.count];
    for (NSDictionary<NSString *, id> *item in array) {
        if (ISHWorkspaceShortcutIsGroup(item)) {
            NSMutableDictionary<NSString *, id> *mutableItem = [item mutableCopy];
            mutableItem[@"children"] = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceShortcutChildren(item));
            [copy addObject:mutableItem];
        } else {
            [copy addObject:item];
        }
    }
    return copy;
}

// Walks a deep-mutable-copied tree (as produced by ISHWorkspaceLauncherDeepMutableCopy) down to
// `path`, materializing an empty mutable "children" array for any group along the way that
// doesn't have one yet, and returns the mutable array living at that path. Returns nil on a
// stale/invalid path (an index that no longer exists). Shared by both -MutateAtPath: (a single
// level) and -MoveShortcut:::: (moving an item between two levels of the same tree).
static NSMutableArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherWalkToMutableLevel(
    NSMutableArray<NSDictionary<NSString *, id> *> *root, NSArray<NSNumber *> *path) {
    NSMutableArray<NSDictionary<NSString *, id> *> *level = root;
    for (NSNumber *indexNumber in path) {
        NSUInteger index = indexNumber.unsignedIntegerValue;
        if (index >= level.count)
            return nil;
        NSMutableDictionary<NSString *, id> *item = [level[index] mutableCopy];
        NSMutableArray<NSDictionary<NSString *, id> *> *children = ISHWorkspaceShortcutIsGroup(item)
            ? item[@"children"] : [NSMutableArray new];
        item[@"children"] = children;
        level[index] = item;
        level = children;
    }
    return level;
}

// Mutates the shortcut array living at `path` and persists the whole tree back. Hands the
// mutable array at that level to `block` (add/remove/replace/move as needed), then saves.
// Silently no-ops on a stale/invalid path.
void ISHWorkspaceLauncherMutateAtPath(NSArray<NSNumber *> *path, ISHWorkspaceLauncherMutationBlock block) {
    NSMutableArray<NSDictionary<NSString *, id> *> *root = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceLauncherShortcuts());
    NSMutableArray<NSDictionary<NSString *, id> *> *level = ISHWorkspaceLauncherWalkToMutableLevel(root, path);
    if (level == nil)
        return;
    block(level);
    ISHWorkspaceSetLauncherShortcuts(root);
}

// Relocates a single shortcut from one level of the tree to another (e.g. dragging it into a
// group, or out to that group's parent via the "‹ Back" row) — both within the same persisted
// write, so the tree never transiently loses the item. Silently no-ops on a stale path/index.
void ISHWorkspaceLauncherMoveShortcut(NSArray<NSNumber *> *sourcePath, NSUInteger sourceIndex,
                                       NSArray<NSNumber *> *destinationPath, NSUInteger destinationIndex) {
    NSMutableArray<NSDictionary<NSString *, id> *> *root = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceLauncherShortcuts());
    NSMutableArray<NSDictionary<NSString *, id> *> *sourceLevel = ISHWorkspaceLauncherWalkToMutableLevel(root, sourcePath);
    if (sourceLevel == nil || sourceIndex >= sourceLevel.count)
        return;
    // Resolve the destination level BEFORE removing the source item. destinationPath's indices
    // describe the tree's state right now — e.g. "the group currently at index 2" — which can be
    // the very same array sourceIndex is being removed from (dropping onto a sibling group).
    // Removing first would shift every index after sourceIndex down by one, so looking up the
    // destination afterward could land on the wrong item (or past the end) whenever the
    // destination sits later in that shared array — which read as the shortcut just vanishing.
    NSMutableArray<NSDictionary<NSString *, id> *> *destinationLevel = ISHWorkspaceLauncherWalkToMutableLevel(root, destinationPath);
    if (destinationLevel == nil)
        return;

    NSDictionary<NSString *, id> *moved = sourceLevel[sourceIndex];
    [sourceLevel removeObjectAtIndex:sourceIndex];
    [destinationLevel insertObject:moved atIndex:MIN(destinationIndex, destinationLevel.count)];
    ISHWorkspaceSetLauncherShortcuts(root);
}

BOOL ISHWorkspaceSupportsSceneWindows(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return NO;
    if (@available(iOS 13.0, *))
        return UIApplication.sharedApplication.supportsMultipleScenes;
    return NO;
}

// Classic style's Layout Manager: a two-line note and two buttons, plus "New
// Workspace Window" on iPad. At 312x176 / 360x214 the card ran off the bottom,
// and on iPad the third button was hidden altogether.
static CGSize ISHWorkspacePreferredDashboardContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(312, 204);
    return CGSizeMake(360, 284);
}

static CGSize ISHWorkspaceMinimumDashboardContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(284, 154);
    return CGSizeMake(324, 184);
}

static CGSize ISHWorkspaceMinimumTerminalContentSize(void) {
    // Half the previous minimums, so terminals can be dragged down to ~half their old smallest.
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(150, 110);
    return CGSizeMake(260, 170);
}

BOOL ISHShouldLaunchWorkspaceAtStartup(void) {
    NSString *initialWindow = [NSUserDefaults.standardUserDefaults stringForKey:kPreferenceInitialWindowKey];
    return [initialWindow isEqualToString:ISHInitialWindowWorkspaceValue];
}

BOOL ISHShouldLaunchWaylandDisplayAtStartup(void) {
    NSString *initialWindow = [NSUserDefaults.standardUserDefaults stringForKey:kPreferenceInitialWindowKey];
    return [initialWindow isEqualToString:ISHInitialWindowWaylandValue];
}

NSString *ISHInitialWindowTitle(void) {
    NSString *initialWindow = [NSUserDefaults.standardUserDefaults stringForKey:kPreferenceInitialWindowKey];
    if ([initialWindow isEqualToString:ISHInitialWindowWorkspaceValue])
        return NSLocalizedString(@"Workspace", @"startup screen setting value");
    if ([initialWindow isEqualToString:ISHInitialWindowChooseFilesystemValue])
        return NSLocalizedString(@"Choose Filesystem", @"startup screen setting value");
    if ([initialWindow isEqualToString:ISHInitialWindowWaylandValue])
        return NSLocalizedString(@"Wayland Display", @"startup screen setting value");
    if ([initialWindow isEqualToString:@"session-shell"])
        return NSLocalizedString(@"Session Shell (pts/1)", @"startup screen setting value");
    return NSLocalizedString(@"Plain Terminal", @"startup screen setting value");
}

NSString *ISHWorkspaceTerminalDisplayName(Terminal *terminal) {
    if (terminal == nil)
        return NSLocalizedString(@"Unknown Terminal", @"terminal name when unknown");
    int consoleMajor = TTY_CONSOLE_MAJOR;
    int consoleMinor = 1;
    get_console_device(&consoleMajor, &consoleMinor);
    if (terminal.type == consoleMajor && terminal.number == consoleMinor) {
        if (consoleMajor == TTY_CONSOLE_MAJOR)
            return [NSString stringWithFormat:NSLocalizedString(@"System Console (tty%d)", @"terminal name"), consoleMinor];
        if (consoleMajor == TTY_PSEUDO_SLAVE_MAJOR)
            return [NSString stringWithFormat:NSLocalizedString(@"System Console (pts/%d)", @"terminal name"), consoleMinor];
        return [NSString stringWithFormat:NSLocalizedString(@"System Console (%d:%d)", @"terminal name (major:minor)"), consoleMajor, consoleMinor];
    }
    if (terminal.type == TTY_CONSOLE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"Terminal (tty%d)", @"terminal name"), terminal.number];
    if (terminal.type == TTY_PSEUDO_SLAVE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"Pseudo Terminal (pts/%d)", @"terminal name"), terminal.number];
    return [NSString stringWithFormat:NSLocalizedString(@"Terminal (%d:%d)", @"terminal name (major:minor)"), terminal.type, terminal.number];
}

NSString *ISHWorkspaceTerminalRoleForTerminal(Terminal *terminal) {
    if (terminal == nil)
        return ISHWorkspaceTerminalRoleGeneric;
    int consoleMajor = TTY_CONSOLE_MAJOR;
    int consoleMinor = 1;
    get_console_device(&consoleMajor, &consoleMinor);
    if ((terminal.type == consoleMajor && terminal.number == consoleMinor) ||
        terminal.type == TTY_CONSOLE_MAJOR) {
        return ISHWorkspaceTerminalRoleSystemConsole;
    }
    if (terminal.type == TTY_PSEUDO_SLAVE_MAJOR)
        return ISHWorkspaceTerminalRoleSessionShell;
    return ISHWorkspaceTerminalRoleGeneric;
}

NSString *ISHWorkspaceTitleForTerminalRole(NSString *terminalRole, Terminal *terminal) {
    if ([terminalRole isEqualToString:ISHWorkspaceTerminalRoleSystemConsole])
        return NSLocalizedString(@"System Console", @"terminal window title");
    if ([terminalRole isEqualToString:ISHWorkspaceTerminalRoleSessionShell])
        return NSLocalizedString(@"Session Shell", @"terminal window title");
    if (terminal != nil)
        return ISHWorkspaceTerminalDisplayName(terminal);
    return NSLocalizedString(@"Terminal", @"terminal window title");
}

NSString *ISHWorkspaceNetworkSummaryText(void) {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0 || interfaces == NULL)
        return NSLocalizedString(@"Network: unavailable", @"network summary");

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSMutableArray<NSString *> *interfaceOrder = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSMutableDictionary<NSString *, NSString *> *> *interfaceAddresses = [NSMutableDictionary dictionary];
    NSString *loopbackLine = nil;
    char addressBuffer[INET6_ADDRSTRLEN] = {0};

    for (struct ifaddrs *cursor = interfaces; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_addr == NULL || cursor->ifa_name == NULL)
            continue;
        sa_family_t family = cursor->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6)
            continue;
        if ((cursor->ifa_flags & IFF_UP) == 0)
            continue;

        const void *source = family == AF_INET
            ? (const void *) &((const struct sockaddr_in *) cursor->ifa_addr)->sin_addr
            : (const void *) &((const struct sockaddr_in6 *) cursor->ifa_addr)->sin6_addr;
        if (inet_ntop(family, source, addressBuffer, sizeof(addressBuffer)) == NULL)
            continue;

        if (family == AF_INET6 && strncmp(addressBuffer, "fe80", 4) == 0)
            continue;  // IPv6 link-local (fe80::) is noise; humans want IPv4
        NSString *interfaceName = [NSString stringWithUTF8String:cursor->ifa_name];
        NSString *address = [NSString stringWithUTF8String:addressBuffer];
        BOOL isLoopback = (cursor->ifa_flags & IFF_LOOPBACK) != 0;
        if (isLoopback) {
            // Prefer the IPv4 loopback address (127.0.0.1) over ::1.
            if (loopbackLine == nil || family == AF_INET)
                loopbackLine = [NSString stringWithFormat:NSLocalizedString(@"Loopback: %@ (%@)", @"network summary line: interface name, address"), interfaceName, address];
            continue;
        }

        NSMutableDictionary<NSString *, NSString *> *addresses = interfaceAddresses[interfaceName];
        if (addresses == nil) {
            addresses = [NSMutableDictionary dictionary];
            interfaceAddresses[interfaceName] = addresses;
            [interfaceOrder addObject:interfaceName];
        }
        NSString *familyKey = family == AF_INET ? @"ipv4" : @"ipv6";
        if (addresses[familyKey] == nil)
            addresses[familyKey] = address;
    }

    freeifaddrs(interfaces);

    NSUInteger activeInterfaces = 0;
    for (NSString *interfaceName in interfaceOrder) {
        NSDictionary<NSString *, NSString *> *addresses = interfaceAddresses[interfaceName];
        NSString *ipv4 = addresses[@"ipv4"];
        NSString *ipv6 = addresses[@"ipv6"];
        NSString *address = ipv4 ?: ipv6;
        if (address.length == 0)
            continue;
        NSString *familyName = ipv4.length > 0 ? @"IPv4" : @"IPv6";
        [lines addObject:[NSString stringWithFormat:@"%@: %@  %@", interfaceName, familyName, address]];
        activeInterfaces += 1;
        if (activeInterfaces >= 3)
            break;
    }

    if (loopbackLine != nil)
        [lines addObject:loopbackLine];

    if (activeInterfaces == 0 && loopbackLine == nil)
        return NSLocalizedString(@"Network: no active interfaces", @"network summary");

    return [NSString stringWithFormat:NSLocalizedString(@"Active interfaces: %lu\n%@", @"network summary: count, then one line per interface"),
                                      (unsigned long) activeInterfaces,
                                      [lines componentsJoinedByString:@"\n"]];
}

uint64_t ISHWorkspacePhysicalMemoryBytes(void) {
    return NSProcessInfo.processInfo.physicalMemory;
}

static NSString *const ISHWorkspaceStartupLowMemoryWarningDisabledPreferenceKey = @"ISHWorkspaceStartupLowMemoryWarningDisabled";
static BOOL ISHWorkspaceLowMemoryWarningShownThisLaunch = NO;

@implementation WorkspaceViewController

- (void)applyWorkspaceWallpaperImage:(UIImage *)image {
    self.desktopWallpaperView.image = image;
    self.desktopWallpaperView.hidden = (image == nil);
    [self.desktopSurfaceView sendSubviewToBack:self.desktopWallpaperView];
    self.desktopSurfaceView.layer.contents = nil;
}

- (CGSize)workspaceWallpaperTargetImageSize {
    CGSize targetSize = self.desktopSurfaceView.bounds.size;
    if (targetSize.width <= 1 || targetSize.height <= 1)
        targetSize = self.view.bounds.size;
    if (targetSize.width <= 1 || targetSize.height <= 1)
        targetSize = UIScreen.mainScreen.bounds.size;

    CGFloat scale = MAX(UIScreen.mainScreen.scale, 2.0);
    return CGSizeMake(MAX(1.0, round(targetSize.width * scale)),
                      MAX(1.0, round(targetSize.height * scale)));
}

- (void)applyCurrentThemeWallpaperIfNeededForced:(BOOL)forced {
    CGSize imageSize = [self workspaceWallpaperTargetImageSize];
    if (imageSize.width <= 1 || imageSize.height <= 1)
        return;

    NSString *identifier = ISHWorkspaceCurrentThemeIdentifier();
    BOOL sizeMatches = CGSizeEqualToSize(self.appliedWallpaperImageSize, imageSize);
    if (!forced &&
        self.desktopWallpaperView.image != nil &&
        sizeMatches &&
        [self.appliedWallpaperThemeIdentifier isEqualToString:identifier]) {
        return;
    }

    UIImage *image = ISHWorkspaceThemeArtworkImage(identifier,
                                                   ISHWorkspaceThemeEditablePaletteForIdentifier(identifier),
                                                   imageSize,
                                                   YES);
    if (image == nil)
        return;

    [self applyWorkspaceWallpaperImage:image];
    self.appliedWallpaperThemeIdentifier = identifier;
    self.appliedWallpaperImageSize = imageSize;
}

- (void)openWorkspaceToolWithIdentifier:(NSString *)toolIdentifier fileGuestPath:(NSString *)guestPath {
    ISHWorkspaceContainedWindowView *windowView = [self openWorkspaceToolWindowWithIdentifier:toolIdentifier];
    if (windowView == nil)
        return;
    [self focusDesktopWindow:windowView];
    UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
    if ([contentViewController conformsToProtocol:@protocol(WorkspaceFileOpenable)])
        [(id<WorkspaceFileOpenable>) contentViewController workspaceOpenFileAtGuestPath:guestPath];
}

- (id<ISHExternalDisplayContent>)frontmostExternalDisplayContent {
    // Front-to-back over the visible desktop windows: whichever capable window
    // is frontmost is the one the user means. Covers both terminal windows and
    // the Display applet, since both content controllers adopt the protocol.
    for (UIView *view in [self.desktopSurfaceView.subviews reverseObjectEnumerator]) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView.hidden)
            continue;
        // A terminal window's content is its tabs controller, which can't drive
        // a display; the terminal showing is the selected tab, kept as the
        // window's hosted one. Asking the content alone skipped every terminal
        // window and left the display idle.
        UIViewController *contentViewController = windowView.hostedTerminalViewController
            ?: [self contentViewControllerForDesktopWindow:windowView];
        if ([contentViewController conformsToProtocol:@protocol(ISHExternalDisplayContent)])
            return (id<ISHExternalDisplayContent>) contentViewController;
    }
    return nil;
}

- (void)launchTerminalWithCommand:(NSString *)command {
    [self launchTerminalWithCommand:command title:nil];
}

// An empty command just opens a fresh terminal (so a shortcut named "terminal" with no
// command gives you a plain shell); a non-empty command is injected once the shell is up.
- (void)launchTerminalWithCommand:(NSString *)command title:(NSString *)title {
    NSString *windowTitle = title.length > 0 ? title : (command.length > 0 ? command : NSLocalizedString(@"Terminal", @"terminal window title fallback"));
    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil) {
        [self presentSceneActivationError:nil];
        return;
    }
    terminalViewController.freshSessionTerminalDisplayMode = ISHFreshSessionTerminalDisplayModeSessionShell;
    // A window the user just asked for is not a restore. The restored-session
    // queue outlives the launch that filled it, and "any session will do" --
    // the full-screen terminal's rule -- handed a terminal opened minutes
    // later some leftover shell instead of starting one, which shows up as a
    // window that never prints a prompt.
    terminalViewController.declinesRestoredSession = YES;
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalWindowWithTitle:windowTitle terminalViewController:terminalViewController];
    [terminalViewController startNewSession];
    [terminalViewController showSessionShellForCurrentSession];
    windowView.workspaceTerminalRole = ISHWorkspaceTerminalRoleGeneric;
    windowView.titleLabel.text = windowTitle;
    [self refreshDockButtons];

    if (command.length == 0)
        return;

    // Inject the command once the shell has had a moment to come up. The pty buffers
    // it, so the shell runs it as soon as it starts reading.
    Terminal *terminal = terminalViewController.terminal;
    NSData *line = [[command stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [terminal sendInput:line];
    });
}

// In-app Desktops: a Desktop is a set of contained windows sharing a workspaceDesktopIndex.
// Only the active Desktop's windows are visible; switching just shows/hides by index (the dock
// and Layout Manager are global chrome and stay put). Terminals keep running while hidden.
// The Desktops applet and the Launcher are global singletons — one window shared by every
// Desktop, never duplicated, so their state (launcher items, the Desktop list) stays consistent.
- (BOOL)isGlobalToolIdentifier:(NSString *)toolIdentifier {
    return [toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier] ||
           [toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier];
}

// Defensive: if more than one window exists for a global tool — duplicates created before the
// singleton guard, or restored from an old layout that had them on several Desktops — keep the
// first and close the rest so the Launcher / Desktops applet is genuinely one shared instance.
- (void)collapseGlobalToolDuplicates {
    for (NSString *toolIdentifier in @[ISHWorkspaceToolWorkspacesIdentifier, ISHWorkspaceToolLauncherIdentifier]) {
        ISHWorkspaceContainedWindowView *kept = nil;
        for (UIView *view in self.desktopWindows.copy) {
            if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
                continue;
            ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
            if (![windowView.workspaceToolIdentifier isEqualToString:toolIdentifier])
                continue;
            if (kept == nil) {
                kept = windowView;
                windowView.workspaceDesktopIndex = 0;
                windowView.hidden = NO;
            } else if (windowView.closeHandler != nil) {
                windowView.closeHandler();
            }
        }
    }
}

- (void)applyDesktopVisibility {
    [self collapseGlobalToolDuplicates];
    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView == self.dashboardWindow)
            continue;
        // Global chrome appears on every Desktop, brought to front so it isn't covered.
        if ([self isGlobalToolIdentifier:windowView.workspaceToolIdentifier]) {
            windowView.hidden = NO;
            [self.desktopSurfaceView bringSubviewToFront:windowView];
            continue;
        }
        windowView.hidden = (windowView.workspaceDesktopIndex != self.activeDesktopIndex);
    }
}

// Put a restored window back on its saved Desktop, growing the Desktop count to fit.
- (void)assignRestoredWindow:(ISHWorkspaceContainedWindowView *)windowView toDesktopFromDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    if (windowView == nil)
        return;
    if ([self isGlobalToolIdentifier:windowView.workspaceToolIdentifier]) {
        windowView.workspaceDesktopIndex = 0;  // global singletons aren't tied to a Desktop
        return;
    }
    NSInteger index = MAX((NSInteger)0, [descriptor[@"desktopIndex"] integerValue]);
    windowView.workspaceDesktopIndex = index;
    if (index + 1 > self.desktopCount)
        self.desktopCount = index + 1;
}

- (void)postDesktopsDidChange {
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceDesktopsDidChangeNotification object:self];
}

- (void)switchToDesktopIndex:(NSInteger)index {
    index = MAX((NSInteger)0, MIN(index, self.desktopCount - 1));
    if (index == self.activeDesktopIndex)
        return;
    self.activeDesktopIndex = index;
    [self applyDesktopVisibility];
    [self showDesktopIndicator];
    [self postDesktopsDidChange];
}

- (void)createNewDesktop {
    self.desktopCount += 1;
    [self switchToDesktopIndex:self.desktopCount - 1];
    [self postDesktopsDidChange];
}

- (void)removeDesktopAtIndex:(NSInteger)indexToRemove {
    if (self.desktopCount <= 1)
        return;
    indexToRemove = MAX((NSInteger)0, MIN(indexToRemove, self.desktopCount - 1));
    // A locked Desktop can't be removed.
    if ([self isDesktopLockedAtIndex:indexToRemove])
        return;
    // Close the removed Desktop's windows; shift higher Desktops down. Global tools stay put.
    for (UIView *view in self.desktopWindows.copy) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView == self.dashboardWindow)
            continue;
        if ([self isGlobalToolIdentifier:windowView.workspaceToolIdentifier])
            continue;
        if (windowView.workspaceDesktopIndex == indexToRemove) {
            if (windowView.closeHandler != nil)
                windowView.closeHandler();
        } else if (windowView.workspaceDesktopIndex > indexToRemove) {
            windowView.workspaceDesktopIndex -= 1;
        }
    }
    // Renumber locked Desktops to match the shift (the removed index is never locked).
    if (_lockedDesktopIndices.count > 0) {
        NSMutableIndexSet *shifted = [NSMutableIndexSet indexSet];
        [_lockedDesktopIndices enumerateIndexesUsingBlock:^(NSUInteger i, BOOL *stop) {
            (void) stop;
            if ((NSInteger)i > indexToRemove)
                [shifted addIndex:i - 1];
            else if ((NSInteger)i < indexToRemove)
                [shifted addIndex:i];
        }];
        _lockedDesktopIndices = shifted;
    }
    if (indexToRemove < (NSInteger) _desktopNames.count)
        [_desktopNames removeObjectAtIndex:(NSUInteger) indexToRemove];
    ISHWorkspaceTrimDesktopNames(_desktopNames);
    self.desktopCount -= 1;
    if (self.activeDesktopIndex >= self.desktopCount)
        self.activeDesktopIndex = self.desktopCount - 1;
    else if (self.activeDesktopIndex > indexToRemove)
        self.activeDesktopIndex -= 1;
    [self applyDesktopVisibility];
    [self postDesktopsDidChange];
}

- (NSMutableIndexSet *)lockedDesktopIndices {
    if (_lockedDesktopIndices == nil)
        _lockedDesktopIndices = [NSMutableIndexSet indexSet];
    return _lockedDesktopIndices;
}

- (BOOL)isDesktopLockedAtIndex:(NSInteger)index {
    if (index == 0)
        return YES;  // the first Desktop is permanently protected and can't be removed
    return index >= 0 && [self.lockedDesktopIndices containsIndex:(NSUInteger)index];
}

// The names are what the Desktops applet, the switch toast and the Desktops menu
// show. A Desktop without one is named for its position, so removing a Desktop
// renumbers the unnamed ones after it, as it always has.
- (NSString *)nameForDesktopAtIndex:(NSInteger)index {
    return [self customNameForDesktopAtIndex:index]
        ?: [NSString stringWithFormat:NSLocalizedString(@"Desktop %ld", @"default desktop name with number"), (long)(index + 1)];
}

- (NSString *)customNameForDesktopAtIndex:(NSInteger)index {
    if (index < 0 || index >= (NSInteger) _desktopNames.count)
        return nil;
    NSString *name = _desktopNames[(NSUInteger) index];
    return name.length > 0 ? name : nil;
}

// An empty (or all-space) name gives the Desktop back its positional one.
- (void)setName:(NSString *)name forDesktopAtIndex:(NSInteger)index {
    if (index < 0 || index >= self.desktopCount)
        return;
    NSString *trimmed = [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    if (_desktopNames == nil)
        _desktopNames = [NSMutableArray array];
    while ((NSInteger) _desktopNames.count <= index)
        [_desktopNames addObject:@""];
    _desktopNames[(NSUInteger) index] = trimmed;
    ISHWorkspaceTrimDesktopNames(_desktopNames);
    [self postDesktopsDidChange];
}

// What both arrangement writers record for the Desktops themselves.
- (NSDictionary<NSString *, id> *)desktopsLayoutDescriptor {
    NSMutableDictionary<NSString *, id> *descriptor = [@{@"kind": ISHWorkspaceSavedLayoutKindDesktops,
                                                         @"count": @(self.desktopCount),
                                                         @"active": @(self.activeDesktopIndex)} mutableCopy];
    if (_desktopNames.count > 0)
        descriptor[@"names"] = [_desktopNames copy];
    return descriptor;
}

- (void)toggleDesktopLockAtIndex:(NSInteger)index {
    if (index <= 0 || index >= self.desktopCount)
        return;  // the first Desktop is always locked; only Desktops 2+ can be toggled
    if ([self.lockedDesktopIndices containsIndex:(NSUInteger)index])
        [self.lockedDesktopIndices removeIndex:(NSUInteger)index];
    else
        [self.lockedDesktopIndices addIndex:(NSUInteger)index];
    [self postDesktopsDidChange];
}

- (void)handleDesktopSwitchSwipe:(UISwipeGestureRecognizer *)recognizer {
    NSInteger delta = recognizer.direction == UISwipeGestureRecognizerDirectionLeft ? 1 : -1;
    [self switchToDesktopIndex:self.activeDesktopIndex + delta];
}

// The line (paragraph, hard-newline-delimited) containing `index` — mirrors the same convention
// MotePad's own "Ln/Col" status bar uses (see -updateStatusBar), not the visually-wrapped line.
static NSRange ISHWorkspaceLineRangeContainingIndex(NSString *text, NSUInteger index) {
    NSUInteger length = text.length;
    index = MIN(index, length);
    NSUInteger start = index;
    while (start > 0 && [text characterAtIndex:start - 1] != '\n')
        start--;
    NSUInteger end = index;
    while (end < length && [text characterAtIndex:end] != '\n')
        end++;
    return NSMakeRange(start, end - start);
}

// Cmd+Arrow, not Ctrl+Arrow: the guest terminal already claims Ctrl/Shift/Alt+Arrow (and every
// other modifier combo on arrows) for escape-sequence passthrough — e.g. Ctrl-Left/Right is a
// shell word-jump. Cmd+Arrow is the one combination arrows don't already use anywhere in the app.
//
// When a text-editing view has focus (MotePad today, any future text-input applet for free),
// this moves the cursor to the start/end of the current line instead of switching Desktops —
// the standard text-editing convention for Cmd+Arrow, reimplemented here rather than left to
// iOS's own default handling. -keyCommands always registers these two with system priority
// regardless of what's focused (see there for why): the branch lives here in the action instead.
- (void)hotkeyPreviousDesktop:(UIKeyCommand *)command {
    UIView *responder = ISHWorkspaceFindFirstResponder(self.view);
    // EDITABLE text only. A read-only text view (the Markdown reader, the
    // Diagnostics report) takes first responder when tapped, and a caret move
    // there does nothing visible -- the chord would simply stop switching
    // Desktops.
    if ([responder isKindOfClass:UITextView.class] && ((UITextView *) responder).isEditable) {
        UITextView *textView = (UITextView *)responder;
        NSRange line = ISHWorkspaceLineRangeContainingIndex(textView.text, textView.selectedRange.location);
        textView.selectedRange = NSMakeRange(line.location, 0);
        return;
    }
    [self switchToDesktopIndex:self.activeDesktopIndex - 1];
}

- (void)hotkeyNextDesktop:(UIKeyCommand *)command {
    UIView *responder = ISHWorkspaceFindFirstResponder(self.view);
    if ([responder isKindOfClass:UITextView.class] && ((UITextView *) responder).isEditable) {
        UITextView *textView = (UITextView *)responder;
        NSRange line = ISHWorkspaceLineRangeContainingIndex(textView.text, textView.selectedRange.location);
        textView.selectedRange = NSMakeRange(NSMaxRange(line), 0);
        return;
    }
    [self switchToDesktopIndex:self.activeDesktopIndex + 1];
}

// Ctrl+Tab / Ctrl+Shift+Tab: cycle which applet window is frontmost on the
// active Desktop. Forward rotates the current frontmost to the back of the
// window stack (kept above the wallpaper and other non-window subviews) and
// activates the next one, so repeated presses visit every open window;
// Shift reverses (the backmost window comes forward). Activation goes
// through the window's own bringWindowToFront -- the same path a tap uses --
// so focus hand-off (didBecomeFrontmostHandler) and the dock highlight stay
// consistent with pointer interaction. Ctrl rather than Cmd: Cmd+Tab is the
// iOS app switcher (system-reserved, unwinnable), and the guest terminal
// doesn't claim Ctrl+Tab (plain Tab passes through; the RFB applet registers
// unmodified \t only).
// ---- text size: Cmd+= / Cmd++ / Cmd+- / Cmd+0 --------------------------------
//
// Terminal windows (TerminalViewController) and the Wayland display
// (DisplayRFBView) bind these chords themselves. When one of them holds first
// responder it is the nearer responder, so it wins and these never run. What
// reaches here is everything else: an applet's text view, an applet that is
// first responder itself, or the Workspace.

// The Workspace takes first responder when a text-scalable applet with nothing
// focused of its own comes to the front. Without that, a terminal in another
// window kept first responder, and Cmd+= resized the terminal.
- (BOOL)canBecomeFirstResponder {
    return YES;
}

- (nullable id<WorkspaceTextScalable>)textScalableForDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
    if ([contentViewController conformsToProtocol:@protocol(WorkspaceTextScalable)])
        return (id<WorkspaceTextScalable>) contentViewController;
    return nil;
}

static UIResponder *ISHWorkspaceFirstResponderAmongViewControllers(UIViewController *viewController) {
    if (viewController.isFirstResponder)
        return viewController;
    for (UIViewController *child in viewController.childViewControllers) {
        UIResponder *responder = ISHWorkspaceFirstResponderAmongViewControllers(child);
        if (responder != nil)
            return responder;
    }
    return nil;
}

// The first responder inside the Workspace: the Workspace itself, a view
// controller in one of its windows (the File Manager is first responder
// itself), or a view.
//
// Asked of each responder with -isFirstResponder. It used to be found by
// sending an action to nil and recording who received it, and that route is
// not the first responder: it goes where UIKit sends EDITING actions, which can
// still be a text view after something else took first responder. Measured:
// with MotePad's editor left behind and the Workspace first responder, it named
// the editor, and Cmd+= resized MotePad while a Markdown window was in front.
- (nullable UIResponder *)workspaceFirstResponder {
    return ISHWorkspaceFirstResponderAmongViewControllers(self) ?: ISHWorkspaceFindFirstResponder(self.view);
}

// Called when a non-terminal window comes to the front. Leaves focus alone when
// the window already holds it -- MotePad's editor, a text field being typed in
// -- or when the applet has no text to scale, so tapping a Clock does not take
// the keyboard from a terminal.
- (void)claimKeyboardFocusForTextScalableWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil || [self textScalableForDesktopWindow:windowView] == nil)
        return;
    if (ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]) == windowView)
        return;
    [self becomeFirstResponder];
}

// The window a text-size chord is for: the one holding first responder, else
// the frontmost window on the active Desktop.
- (nullable ISHWorkspaceContainedWindowView *)textSizeTargetWindow {
    ISHWorkspaceContainedWindowView *focused = ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]);
    if (focused != nil && focused != self.dockWindow && !focused.hidden &&
            focused.superview == self.desktopSurfaceView)
        return focused;
    for (UIView *view in self.desktopSurfaceView.subviews.reverseObjectEnumerator) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView.hidden)
            continue;
        return windowView;
    }
    return nil;
}

- (void)adjustTextSizeForToolViewController:(UIViewController *)viewController step:(NSInteger)step {
    if (![viewController conformsToProtocol:@protocol(WorkspaceTextScalable)])
        return;
    id<WorkspaceTextScalable> scalable = (id<WorkspaceTextScalable>) viewController;
    scalable.workspaceTextScale = ISHWorkspaceSteppedTextScale(scalable.workspaceTextScale, step);
}

- (void)hotkeyTextSize:(UIKeyCommand *)command {
    NSInteger step = [command.input isEqualToString:@"-"] ? -1 : [command.input isEqualToString:@"0"] ? 0 : 1;
    ISHWorkspaceContainedWindowView *windowView = [self textSizeTargetWindow];
    if (windowView == nil)
        return;
    TerminalViewController *terminal = windowView.hostedTerminalViewController;
    if (terminal != nil) {
        if (step > 0)
            [terminal increaseFontSize:nil];
        else if (step < 0)
            [terminal decreaseFontSize:nil];
        else
            [terminal resetFontSize:nil];
        return;
    }
    [self adjustTextSizeForToolViewController:[self contentViewControllerForDesktopWindow:windowView] step:step];
}

- (void)hotkeyCycleWindows:(UIKeyCommand *)command {
    NSMutableArray<ISHWorkspaceContainedWindowView *> *windows = [NSMutableArray array];
    for (UIView *view in self.desktopSurfaceView.subviews) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView.hidden)
            continue;
        [windows addObject:windowView];
    }
    if (windows.count < 2)
        return;
    if ((command.modifierFlags & UIKeyModifierShift) != 0) {
        [windows.firstObject bringWindowToFront];
    } else {
        [self.desktopSurfaceView insertSubview:windows.lastObject belowSubview:windows.firstObject];
        [windows[windows.count - 2] bringWindowToFront];
    }
}

- (NSArray<UIKeyCommand *> *)keyCommands {
    UIView *editingResponder = ISHWorkspaceFindFirstResponder(self.view);
    BOOL textEditing = [editingResponder isKindOfClass:UITextView.class] && ((UITextView *) editingResponder).isEditable;
    UIKeyCommand *previous = [UIKeyCommand keyCommandWithInput:UIKeyInputLeftArrow
                                                 modifierFlags:UIKeyModifierCommand
                                                        action:@selector(hotkeyPreviousDesktop:)
                                          discoverabilityTitle:textEditing ? NSLocalizedString(@"Move to Start of Line", @"keyboard shortcut title") : NSLocalizedString(@"Previous Desktop", @"keyboard shortcut title")];
    UIKeyCommand *next = [UIKeyCommand keyCommandWithInput:UIKeyInputRightArrow
                                             modifierFlags:UIKeyModifierCommand
                                                    action:@selector(hotkeyNextDesktop:)
                                      discoverabilityTitle:textEditing ? NSLocalizedString(@"Move to End of Line", @"keyboard shortcut title") : NSLocalizedString(@"Next Desktop", @"keyboard shortcut title")];
    UIKeyCommand *cycleForward = [UIKeyCommand keyCommandWithInput:@"\t"
                                                     modifierFlags:UIKeyModifierControl
                                                            action:@selector(hotkeyCycleWindows:)
                                              discoverabilityTitle:NSLocalizedString(@"Next Window", @"keyboard shortcut title")];
    UIKeyCommand *cycleBackward = [UIKeyCommand keyCommandWithInput:@"\t"
                                                      modifierFlags:UIKeyModifierControl | UIKeyModifierShift
                                                             action:@selector(hotkeyCycleWindows:)
                                               discoverabilityTitle:NSLocalizedString(@"Previous Window", @"keyboard shortcut title")];
    // Without this, iOS's own system-reserved default for Cmd+Arrow silently wins over the app:
    // the command still shows up in the Cmd-hold discoverability HUD (which lists everything
    // registered, not just what wins), but the action never fires. Same fix TerminalView.m
    // already applies to its own keys.
    //
    // Crucially, these two commands are ALWAYS returned here, never conditionally omitted — only
    // the discoverability title varies with focus. Omitting them entirely while MotePad's text
    // view had focus (the first cut of this fix) left Cmd+Arrow permanently defeated by the
    // system default afterward, even once MotePad closed, until the app was relaunched: iOS
    // appears to decide app-vs-system priority for a given key command once per responder
    // instance and stick with it, rather than re-deciding on every query. Keeping presence and
    // the priority flag constant sidesteps that; see the actions above for the actual branch.
    if (@available(iOS 15, *)) {
        previous.wantsPriorityOverSystemBehavior = YES;
        next.wantsPriorityOverSystemBehavior = YES;
        // Ctrl+Tab is iOS's own focus-navigation chord in some contexts;
        // claim it for window cycling the same way (and per the same
        // always-present rule documented above).
        cycleForward.wantsPriorityOverSystemBehavior = YES;
        cycleBackward.wantsPriorityOverSystemBehavior = YES;
    }
    // Text size. Always present, by the rule above; only the titles vary. A
    // focused terminal lists its own identical commands in the Cmd-hold HUD,
    // so these go untitled then rather than appearing twice.
    BOOL terminalFocused = ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]).hostedTerminalViewController != nil;
    NSMutableArray<UIKeyCommand *> *commands = [@[previous, next, cycleForward, cycleBackward] mutableCopy];
    NSArray<NSArray<NSString *> *> *textSizeChords = @[@[@"+", NSLocalizedString(@"Increase Text Size", @"keyboard shortcut title")], @[@"=", @""],
                                                      @[@"-", NSLocalizedString(@"Decrease Text Size", @"keyboard shortcut title")], @[@"0", NSLocalizedString(@"Reset Text Size", @"keyboard shortcut title")]];
    for (NSArray<NSString *> *chord in textSizeChords) {
        UIKeyCommand *textSize = [UIKeyCommand keyCommandWithInput:chord[0]
                                                     modifierFlags:UIKeyModifierCommand
                                                            action:@selector(hotkeyTextSize:)];
        if (!terminalFocused && chord[1].length > 0)
            textSize.discoverabilityTitle = chord[1];
        if (@available(iOS 15, *))
            textSize.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:textSize];
    }
    // Ctrl+Option+Left/Right and Ctrl+Option+1-9 switch Desktops too: the
    // keys the Wayland desktop switches its own desktops with, so one habit
    // works in both. Inside a Wayland window its view takes them first and
    // they go to labwc; everywhere else they come here. Unlike Cmd+arrows,
    // never a caret move in a text view.
    NSArray<NSArray *> *ctrlOptArrows = @[@[UIKeyInputLeftArrow, NSLocalizedString(@"Previous Desktop", @"keyboard shortcut title"), NSStringFromSelector(@selector(hotkeyCtrlOptPreviousDesktop:))],
                                          @[UIKeyInputRightArrow, NSLocalizedString(@"Next Desktop", @"keyboard shortcut title"), NSStringFromSelector(@selector(hotkeyCtrlOptNextDesktop:))]];
    for (NSArray *arrow in ctrlOptArrows) {
        UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:arrow[0]
                                                    modifierFlags:UIKeyModifierControl | UIKeyModifierAlternate
                                                           action:NSSelectorFromString(arrow[2])];
        if (@available(iOS 15, *))
            command.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:command];
    }
    for (NSInteger n = 1; n <= 9; n++) {
        UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:[NSString stringWithFormat:@"%ld", (long) n]
                                                    modifierFlags:UIKeyModifierControl | UIKeyModifierAlternate
                                                           action:@selector(hotkeyGoToDesktop:)];
        if (@available(iOS 15, *))
            command.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:command];
    }
    return commands;
}

- (void)hotkeyCtrlOptPreviousDesktop:(UIKeyCommand *)command {
    [self switchToDesktopIndex:self.activeDesktopIndex - 1];
}

- (void)hotkeyCtrlOptNextDesktop:(UIKeyCommand *)command {
    [self switchToDesktopIndex:self.activeDesktopIndex + 1];
}

- (void)hotkeyGoToDesktop:(UIKeyCommand *)command {
    NSInteger index = command.input.integerValue - 1;
    if (index >= 0 && index < self.desktopCount)
        [self switchToDesktopIndex:index];
}

// A brief "Desktop N / M" toast so the swipe-only switch stays oriented.
- (void)showDesktopIndicator {
    [self showDesktopToastWithText:
        ([self customNameForDesktopAtIndex:self.activeDesktopIndex] != nil
             ? [NSString stringWithFormat:@"  %@  %ld / %ld  ",
                [self customNameForDesktopAtIndex:self.activeDesktopIndex],
                (long)(self.activeDesktopIndex + 1), (long)self.desktopCount]
             : [NSString stringWithFormat:NSLocalizedString(@"  Desktop %ld / %ld  ", @"toast when switching desktops: current / total"),
                (long)(self.activeDesktopIndex + 1), (long)self.desktopCount])
                           holdFor:0.7];
}

// The same transient label the desktop switch uses, for anything that needs to
// say one short thing and get out of the way. `holdFor` is how long it stays at
// full strength before fading; a NEGATIVE hold keeps it there, for "doing
// something slow", where the fade has to wait for the something to finish.
//
// The desktop switch keeps the 0.7s it was tuned with -- it says two numbers
// you already expected. A message you have to READ needs longer.
- (void)hideDesktopToast {
    self.desktopIndicatorLabel.hidden = YES;
    self.desktopIndicatorLabel.alpha = 0.0;
}

- (void)showDesktopToastWithText:(NSString *)text holdFor:(NSTimeInterval)holdFor {
    if (self.desktopIndicatorLabel == nil) {
        UILabel *label = [UILabel new];
        label.translatesAutoresizingMaskIntoConstraints = NO;
        label.textAlignment = NSTextAlignmentCenter;
        label.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightSemibold];
        label.textColor = UIColor.whiteColor;
        label.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.55];
        label.layer.cornerRadius = 14.0;
        label.layer.masksToBounds = YES;
        label.userInteractionEnabled = NO;
        [self.view addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [label.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
            [label.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:12.0],
            [label.heightAnchor constraintEqualToConstant:28.0],
            [label.widthAnchor constraintGreaterThanOrEqualToConstant:130.0],
        ]];
        self.desktopIndicatorLabel = label;
    }
    self.desktopIndicatorLabel.text = text;
    [self.view bringSubviewToFront:self.desktopIndicatorLabel];
    self.desktopIndicatorLabel.hidden = NO;
    [self.desktopIndicatorLabel.layer removeAllAnimations];
    self.desktopIndicatorLabel.alpha = 1.0;
    if (holdFor < 0.0)
        return;
    [UIView animateWithDuration:0.3 delay:holdFor options:UIViewAnimationOptionBeginFromCurrentState animations:^{
        self.desktopIndicatorLabel.alpha = 0.0;
    } completion:nil];
}

// Reached by long-pressing the terminal accessory bar's 4-way arrow key in place (see
// ArrowBarButton.longPressHandler) — the keyboard-adjacent equivalent of the Cmd+Arrow hotkeys
// and the two-finger swipe, for when reaching either of those isn't convenient.
- (void)presentDesktopSwitchMenuFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect {
    if (self.desktopCount <= 1)
        return;

    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Switch Desktop", @"action sheet title") message:nil];

    if (self.activeDesktopIndex > 0) {
        [sheet addActionWithTitle:NSLocalizedString(@"Previous Desktop", @"switch desktop action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self switchToDesktopIndex:self.activeDesktopIndex - 1];
        }];
    }
    if (self.activeDesktopIndex < self.desktopCount - 1) {
        [sheet addActionWithTitle:NSLocalizedString(@"Next Desktop", @"switch desktop action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self switchToDesktopIndex:self.activeDesktopIndex + 1];
        }];
    }
    for (NSInteger index = 0; index < self.desktopCount; index++) {
        if (index == self.activeDesktopIndex)
            continue;
        NSString *title = [self nameForDesktopAtIndex:index];
        [sheet addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self switchToDesktopIndex:index];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceRect];
}

- (ISHWorkspaceContainedWindowView *)desktopWindowHostingTerminalUUID:(NSUUID *)terminalUUID {
    if (terminalUUID == nil)
        return nil;

    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
        if (tabs != nil) {
            if ([tabs selectTabShowingTerminalUUID:terminalUUID orSessionUUID:YES])
                return windowView;
            continue;
        }
        TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
        if (terminalViewController == nil)
            continue;
        if ([terminalViewController.sessionTerminalUUID isEqual:terminalUUID])
            return windowView;
        if ([terminalViewController.terminal.uuid isEqual:terminalUUID])
            return windowView;
    }
    return nil;
}

- (TerminalViewController *)createDesktopTerminalViewController {
    TerminalViewController *terminalViewController =
        (TerminalViewController *) [[UIStoryboard storyboardWithName:@"Terminal" bundle:nil] instantiateInitialViewController];
    if (![terminalViewController isKindOfClass:TerminalViewController.class])
        return nil;
    if (@available(iOS 13.0, *)) {
        terminalViewController.sceneSession = self.view.window.windowScene.session;
    }
    terminalViewController.showsWorkspaceDashboardButton = NO;
    terminalViewController.embeddedInWorkspaceWindow = YES;
    return terminalViewController;
}

- (ISHWorkspaceContainedWindowView *)openDesktopTerminalWindowWithTitle:(NSString *)title
                                                 terminalViewController:(TerminalViewController *)terminalViewController {
    CGSize preferredSize = ISHWorkspacePreferredTerminalContentSize();
    terminalViewController.preferredContentSize = preferredSize;
    // Default open: a window scaled to orientation so terminals don't dominate. In landscape,
    // half the usable width x half the height (a quadrant); in portrait, the full usable width
    // x 1/4 the height (a wide strip). Both iPad and iPhone. Clamped/placed by
    // desktopFrameForWindowWithPreferredSize; the window stays user-resizable down to
    // ISHWorkspaceMinimumTerminalContentSize.
    CGSize windowSize = preferredSize;
    CGRect usable = [self desktopUsableBounds];
    if (CGRectGetWidth(usable) > 1.0 && CGRectGetHeight(usable) > 1.0) {
        BOOL landscape = CGRectGetWidth(usable) >= CGRectGetHeight(usable);
        windowSize = landscape
            ? CGSizeMake(CGRectGetWidth(usable) / 2.0, CGRectGetHeight(usable) / 2.0)
            : CGSizeMake(CGRectGetWidth(usable), CGRectGetHeight(usable) / 4.0);
    }
    ISHWorkspaceContainedWindowView *windowView =
        [self createDesktopWindowWithTitle:title
                             preferredSize:windowSize
                          showsCloseButton:YES];
    windowView.resizable = YES;
    windowView.titleBarDoubleTapZoomEnabled = YES;
    windowView.minimumSize = ISHWorkspaceMinimumTerminalContentSize();
    // The window holds its terminals as tabs; this one is the first.
    ISHWorkspaceTerminalTabsViewController *tabs = [ISHWorkspaceTerminalTabsViewController new];
    tabs.windowView = windowView;
    tabs.preferredContentSize = preferredSize;
    [self attachViewController:tabs toDesktopWindow:windowView];
    [tabs addTab:terminalViewController role:nil select:YES];
    __weak typeof(self) weakSelf = self;
    __weak typeof(windowView) weakTabsWindow = windowView;
    tabs.newTabHandler = ^{
        [weakSelf openNewTerminalTabInWindow:weakTabsWindow];
    };

    // A workspace terminal window owns its shell session (desktop-style): closing the window
    // ends the shell, and an exiting shell ("exit") closes the window instead of relaunching the
    // login shell. Both converge on the same teardown the chrome × uses.
    //   - Wrap the generic close handler set by attachViewController: so the × (and any
    //     programmatic close) first disposes the session, then tears the window down.
    //   - Hand the terminal a workspaceSessionDidEndHandler so a shell exit routes back through
    //     that same close handler rather than respawning.
    //     (Every tab's shell: the window closes with all of them.)
    //   - Each tab's workspaceSessionDidEndHandler (set by the tabs controller) closes that
    //     tab, and the window with its last one, rather than respawning.
    dispatch_block_t genericCloseHandler = windowView.closeHandler;
    __weak typeof(tabs) weakTabs = tabs;
    windowView.closeHandler = ^{
        [weakTabs disposeAllSessions];
        if (genericCloseHandler != nil)
            genericCloseHandler();
    };
    return windowView;
}

- (nullable ISHWorkspaceTerminalTabsViewController *)terminalTabsForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    UIViewController *content = windowView != nil ? [self contentViewControllerForDesktopWindow:windowView] : nil;
    return [content isKindOfClass:ISHWorkspaceTerminalTabsViewController.class]
        ? (ISHWorkspaceTerminalTabsViewController *) content : nil;
}

// Every terminal a window holds, the selected one included.
- (NSArray<TerminalViewController *> *)terminalViewControllersInWindow:(ISHWorkspaceContainedWindowView *)windowView {
    ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
    if (tabs != nil)
        return tabs.tabs;
    return windowView.hostedTerminalViewController != nil ? @[windowView.hostedTerminalViewController] : @[];
}

// A new tab in a Terminal window: a fresh shell, as a plain Terminal (the
// default-user preference applies, whatever the window's first tab is).
- (void)openNewTerminalTabInWindow:(ISHWorkspaceContainedWindowView *)windowView {
    ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
    if (tabs == nil)
        return;
    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil)
        return;
    terminalViewController.freshSessionTerminalDisplayMode = ISHFreshSessionTerminalDisplayModeSessionShell;
    terminalViewController.alwaysLoginAsRoot = NO;
    terminalViewController.declinesRestoredSession = YES;
    [tabs addTab:terminalViewController role:ISHWorkspaceTerminalRoleGeneric select:YES];
    [terminalViewController startNewSession];
    [terminalViewController showSessionShellForCurrentSession];
    [self focusDesktopWindow:windowView];
    [self refreshDockButtons];
}

- (void)workspaceClearArrangedSubviewsFromStack:(UIStackView *)stackView {
    NSArray<UIView *> *arrangedSubviews = stackView.arrangedSubviews.copy;
    for (UIView *view in arrangedSubviews) {
        [stackView removeArrangedSubview:view];
        [view removeFromSuperview];
    }
}

- (void)rebuildWorkspaceColumns {
    [self workspaceClearArrangedSubviewsFromStack:self.bodyStack];
    self.bodyStack.axis = UILayoutConstraintAxisVertical;
    self.bodyStack.spacing = ISHWorkspaceUsesPhoneLayout() ? 14.0 : 20.0;
    self.bodyStack.alignment = UIStackViewAlignmentFill;
    self.bodyStack.distribution = UIStackViewDistributionFill;
    if (self.windowCard != nil)
        [self.bodyStack addArrangedSubview:self.windowCard];
}

- (void)applyWorkspaceDesktopBackground {
    self.modernMenuPip.hidden = !ISHWorkspaceUsesModernStyle();
    // Modern hides the dock and the standalone Layout Manager — replaced by the root menu
    // and the Workspaces applet (which now carries Save/Restore).
    self.dockWindow.hidden = ISHWorkspaceUsesModernStyle();
    if (ISHWorkspaceUsesModernStyle())
        self.dashboardWindow.hidden = YES;
    if (ISHWorkspaceUsesModernStyle()) {
        // Modern: a calm flat desktop that follows the user's light/dark choice,
        // so the whole canvas changes — not just the window frames.
        self.desktopSurfaceView.backgroundColor = UserPreferences.shared.requestingDarkAppearance
            ? [UIColor colorWithRed:0.07 green:0.08 blue:0.11 alpha:1.0]
            : [UIColor colorWithRed:0.92 green:0.93 blue:0.96 alpha:1.0];
    } else if (@available(iOS 13.0, *)) {
        self.desktopSurfaceView.backgroundColor = [UIColor.systemGroupedBackgroundColor colorWithAlphaComponent:1.0];
    } else {
        self.desktopSurfaceView.backgroundColor = [UIColor colorWithWhite:0.92 alpha:1.0];
    }
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Desktop", @"workspace view controller title");
    if (@available(iOS 13.0, *)) {
        self.view.backgroundColor = UIColor.systemBackgroundColor;
    } else {
        self.view.backgroundColor = UIColor.whiteColor;
    }
    self.desktopWindows = [NSMutableArray array];
    self.activeDesktopIndex = 0;
    self.desktopCount = MAX((NSInteger)1, UserPreferences.shared.workspaceLaunchCount);

    self.desktopSurfaceView = [UIView new];
    self.desktopSurfaceView.translatesAutoresizingMaskIntoConstraints = NO;
    [self applyWorkspaceDesktopBackground];
    [self.view addSubview:self.desktopSurfaceView];

    UILongPressGestureRecognizer *desktopRootMenuRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleDesktopLongPress:)];
    desktopRootMenuRecognizer.minimumPressDuration = 0.4;
    desktopRootMenuRecognizer.delegate = self;
    [self.desktopSurfaceView addGestureRecognizer:desktopRootMenuRecognizer];

    // A tap on the bare desktop gives the Workspace the keyboard, so its
    // shortcuts (Desktop switching among them) work with no window focused;
    // without it nothing held first responder and every key went nowhere.
    UITapGestureRecognizer *desktopFocusRecognizer =
        [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleDesktopTap:)];
    desktopFocusRecognizer.cancelsTouchesInView = NO;
    desktopFocusRecognizer.delegate = self;
    [self.desktopSurfaceView addGestureRecognizer:desktopFocusRecognizer];

    UILongPressGestureRecognizer *desktopTwoFingerMenuRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleDesktopTwoFingerLongPress:)];
    desktopTwoFingerMenuRecognizer.minimumPressDuration = 0.4;
    desktopTwoFingerMenuRecognizer.numberOfTouchesRequired = 2;
    [self.view addGestureRecognizer:desktopTwoFingerMenuRecognizer];

    // Two-finger horizontal swipe switches between in-app Desktops.
    for (NSNumber *direction in @[@(UISwipeGestureRecognizerDirectionLeft), @(UISwipeGestureRecognizerDirectionRight)]) {
        UISwipeGestureRecognizer *swipe =
            [[UISwipeGestureRecognizer alloc] initWithTarget:self action:@selector(handleDesktopSwitchSwipe:)];
        swipe.direction = (UISwipeGestureRecognizerDirection) direction.unsignedIntegerValue;
        swipe.numberOfTouchesRequired = 2;
        [self.view addGestureRecognizer:swipe];
    }

    self.modernMenuPip = [self makeModernMenuPip];
    [self.view addSubview:self.modernMenuPip];
    [NSLayoutConstraint activateConstraints:@[
        [self.modernMenuPip.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-16.0],
        [self.modernMenuPip.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-16.0],
        [self.modernMenuPip.widthAnchor constraintEqualToConstant:44.0],
        [self.modernMenuPip.heightAnchor constraintEqualToConstant:44.0],
    ]];

    [NSLayoutConstraint activateConstraints:@[
        [self.desktopSurfaceView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.desktopSurfaceView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.desktopSurfaceView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.desktopSurfaceView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];

    self.desktopWallpaperView = [UIImageView new];
    self.desktopWallpaperView.translatesAutoresizingMaskIntoConstraints = NO;
    self.desktopWallpaperView.contentMode = UIViewContentModeScaleAspectFill;
    self.desktopWallpaperView.clipsToBounds = YES;
    self.desktopWallpaperView.hidden = YES;
    [self.desktopSurfaceView addSubview:self.desktopWallpaperView];
    [NSLayoutConstraint activateConstraints:@[
        [self.desktopWallpaperView.topAnchor constraintEqualToAnchor:self.desktopSurfaceView.topAnchor],
        [self.desktopWallpaperView.leadingAnchor constraintEqualToAnchor:self.desktopSurfaceView.leadingAnchor],
        [self.desktopWallpaperView.trailingAnchor constraintEqualToAnchor:self.desktopSurfaceView.trailingAnchor],
        [self.desktopWallpaperView.bottomAnchor constraintEqualToAnchor:self.desktopSurfaceView.bottomAnchor],
    ]];

    ISHWorkspaceContainedWindowView *dashboardWindow =
        [self createDesktopWindowWithTitle:NSLocalizedString(@"Layout Manager", @"window title")
                             preferredSize:ISHWorkspacePreferredDashboardContentSize()
                          showsCloseButton:YES];
    self.dashboardWindow = dashboardWindow;
    dashboardWindow.draggable = YES;
    dashboardWindow.resizable = YES;
    dashboardWindow.minimumSize = ISHWorkspaceMinimumDashboardContentSize();
    __weak typeof(self) weakSelf = self;
    __weak typeof(dashboardWindow) weakDashboardWindow = dashboardWindow;
    dashboardWindow.closeHandler = ^{
        weakDashboardWindow.hidden = YES;
        [weakSelf refreshDockButtons];
    };
    [self createDockWindow];
    self.dockWindow.hidden = ISHWorkspaceUsesModernStyle();
    if (ISHWorkspaceUsesModernStyle())
        self.dashboardWindow.hidden = YES;

    UIScrollView *scrollView = [UIScrollView new];
    scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    [dashboardWindow.contentContainerView addSubview:scrollView];

    UIStackView *contentStack = [UIStackView new];
    contentStack.axis = UILayoutConstraintAxisVertical;
    contentStack.spacing = ISHWorkspaceUsesPhoneLayout() ? 14.0 : 20.0;
    contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    [scrollView addSubview:contentStack];

    UIStackView *windowCardStack = nil;
    self.windowCard = [self workspaceCardWithContentStack:&windowCardStack];
    self.layoutManagerWorkspaceLabel = [self workspaceLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
    self.layoutManagerWorkspaceLabel.numberOfLines = 2;
    [windowCardStack addArrangedSubview:self.layoutManagerWorkspaceLabel];
    [windowCardStack addArrangedSubview:[self workspaceActionButtonWithTitle:NSLocalizedString(@"Save Current Layout", @"layout manager button")
                                                                    selector:@selector(saveWorkspaceLayout:)]];
    [windowCardStack addArrangedSubview:[self workspaceActionButtonWithTitle:NSLocalizedString(@"Restore Saved Layout", @"layout manager button")
                                                                   selector:@selector(restoreWorkspaceLayout:)]];
    if (ISHWorkspaceSupportsSceneWindows() && !ISHWorkspaceUsesModernStyle()) {
        [windowCardStack addArrangedSubview:[self workspaceActionButtonWithTitle:NSLocalizedString(@"New Workspace Window", @"layout manager button")
                                                                       selector:@selector(openNewWorkspaceWindow:)]];
    }

    self.bodyStack = [UIStackView new];
    self.bodyStack.translatesAutoresizingMaskIntoConstraints = NO;
    [contentStack addArrangedSubview:self.bodyStack];
    [self rebuildWorkspaceColumns];

    UILayoutGuide *safeArea = dashboardWindow.contentContainerView.safeAreaLayoutGuide;
    CGFloat contentInsetY = ISHWorkspaceUsesPhoneLayout() ? 16.0 : 24.0;
    CGFloat contentInsetX = ISHWorkspaceUsesPhoneLayout() ? 12.0 : 20.0;
    [NSLayoutConstraint activateConstraints:@[
        [scrollView.topAnchor constraintEqualToAnchor:safeArea.topAnchor],
        [scrollView.leadingAnchor constraintEqualToAnchor:safeArea.leadingAnchor],
        [scrollView.trailingAnchor constraintEqualToAnchor:safeArea.trailingAnchor],
        [scrollView.bottomAnchor constraintEqualToAnchor:safeArea.bottomAnchor],

        [contentStack.topAnchor constraintEqualToAnchor:scrollView.topAnchor constant:contentInsetY],
        [contentStack.leadingAnchor constraintEqualToAnchor:scrollView.leadingAnchor constant:contentInsetX],
        [contentStack.trailingAnchor constraintEqualToAnchor:scrollView.trailingAnchor constant:-contentInsetX],
        [contentStack.bottomAnchor constraintEqualToAnchor:scrollView.bottomAnchor constant:-contentInsetY],
        [contentStack.widthAnchor constraintEqualToAnchor:scrollView.widthAnchor constant:-(contentInsetX * 2.0)],
    ]];

    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshWorkspaceStatus)
                                               name:TerminalRegistryDidChangeNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshWorkspaceStatus)
                                               name:TerminalDidLoadNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshWorkspaceStatus)
                                               name:TerminalLoadFailedNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(workspaceActivationDidChange:)
                                               name:UIApplicationDidBecomeActiveNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(workspaceThemeDidChange:)
                                               name:ISHWorkspaceToolThemeDidChangeNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(workspaceDockFrameDidChange:)
                                               name:ISHWorkspaceDockFrameDidChangeNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(workspaceWorkspacesFrameDidChange:)
                                               name:ISHWorkspaceWorkspacesFrameDidChangeNotification
                                             object:nil];
    if (@available(iOS 13.0, *)) {
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(workspaceActivationDidChange:)
                                                   name:UISceneDidActivateNotification
                                                 object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(refreshWorkspaceStatus)
                                                   name:UISceneDidDisconnectNotification
                                                 object:nil];
    }

    [UserPreferences.shared observe:@[@"workspaceStyle", @"colorScheme"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        // Re-skin every open window and the desktop when the Classic/Modern style is
        // switched from anywhere (Settings, the dock menu, or the guest `defaults` tool).
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyWorkspaceDesktopBackground];
            [self refreshDockButtons];
        });
    }];

    [self refreshWorkspaceStatus];
    [self refreshDockButtons];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if (previousTraitCollection == nil)
        return;
    if (previousTraitCollection.horizontalSizeClass != self.traitCollection.horizontalSizeClass) {
        [self rebuildWorkspaceColumns];
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self applyCurrentThemeWallpaperIfNeededForced:NO];
    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        [self applyInitialFrameIfNeededToDesktopWindow:windowView];
        [self clampDesktopWindowToVisibleBounds:windowView];
        if (windowView.pinnedToBottomCenter)
            [self pinDesktopWindowToBottomCenter:windowView];
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshWorkspaceStatus];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.view.window endEditing:YES];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    ISHWorkspaceActiveController = self;
    // For whichever of its windows is frontmost (ExternalDisplaySceneDelegate
    // picks); a terminal it hosts doesn't ask for itself.
    ISHRegisterExternalDisplayAccessory(self);
    // Nothing focused yet: take the keyboard, so the Workspace's shortcuts work
    // before anything is tapped. A window that claims it later still does.
    if ([self workspaceFirstResponder] == nil)
        [self becomeFirstResponder];
    [self applyCurrentThemeWallpaperIfNeededForced:NO];
    [self applyCompactSizingToOpenWorkspaceToolWindows];
    // Which saved session, before a single window opens.
    //
    // Everything below latches. -didEnsureDefaultWorkspaceUtilities fires once
    // and reads checkpoint_get_status to decide between restoring the saved
    // arrangement and opening the default utilities -- so running it before the
    // question is answered and the guest rebuilt misses the resume branch and
    // never retries it. The comment down there predicted exactly this case
    // ("the session picker still up, say"); this is what stops it happening.
    if ([self presentSessionResumeChoiceIfNeeded])
        return;
    [self performWorkspaceLaunchWork];
}

// The question, and the boot that was waiting on it.
//
// YES means "asked, and this pass is over": the launch work runs again from the
// completion, with the answer in hand.
- (BOOL)presentSessionResumeChoiceIfNeeded {
    if (!ISHSessionResumeChoicePending())
        return NO;
    // Asked, and still unanswered -- which is a state this can genuinely be
    // re-entered in: backgrounding the app with the sheet up and coming back
    // runs viewDidAppear again. Answering "no, carry on" there would run the
    // launch work with the boot still held, so every terminal it opened would
    // fail and the layout latch would fire on the wrong branch.
    if (self.didAskSessionResumeChoice)
        return YES;
    // Something else is on screen (a tool's own alert). Presenting into that
    // loses the sheet, so come back for it -- the launch work must not run
    // ahead of the answer either way.
    if (self.presentedViewController != nil) {
        __weak typeof(self) weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (250 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (strongSelf != nil && ![strongSelf presentSessionResumeChoiceIfNeeded])
                [strongSelf performWorkspaceLaunchWork];
        });
        return YES;
    }
    self.didAskSessionResumeChoice = YES;
    __weak typeof(self) weakSelf = self;
    ISHSessionPresentResumePicker(self, ^(NSString *imageToConsume) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (strongSelf == nil)
            return;
        // The boot ISHSessionHoldBootUntilResumeChoice was holding. A resume
        // rebuilds the guest from the image inside this call, so
        // checkpoint_get_status only describes THIS launch once it returns --
        // which is why the layout work comes after it and not before.
        intptr_t bootError = [AppDelegate ensureBooted];
        [ISHDiagnosticsStore recordBreadcrumb:@"workspace.sessionChoice.answered"
                                      details:@{@"bootError": @(bootError),
                                                @"consumed": @(imageToConsume.length > 0)}];
        ISHSessionConsumeResumedImage(imageToConsume);
        [strongSelf performWorkspaceLaunchWork];
    });
    return YES;
}

- (void)performWorkspaceLaunchWork {
    if (!self.didOpenInitialTool && self.initialToolIdentifier.length > 0) {
        self.didOpenInitialTool = YES;
        [self openWorkspaceToolWithIdentifier:self.initialToolIdentifier];
    }
    if (!self.didEnsureDefaultWorkspaceUtilities) {
        self.didEnsureDefaultWorkspaceUtilities = YES;
        // The arrangement belonging to the image this launch actually resumed,
        // falling back to the shared one only when that image has none (an
        // older suspend, written before layouts were filed beside their image).
        NSArray<NSDictionary<NSString *, id> *> *savedLayout =
            ISHWorkspaceLayoutForSessionImage(ISHSessionRestoredImagePath());
        if (savedLayout.count == 0)
            savedLayout = [self savedWorkspaceLayoutForCurrentScene];
        BOOL hasSavedLayout = [savedLayout isKindOfClass:NSArray.class] && savedLayout.count > 0;
        // Did this launch resume a suspended session? Then the guest is
        // ALREADY RUNNING, and the arrangement that was showing it has to come
        // back with it -- terminals included. Without this the restore
        // published its sessions and nothing ever claimed them: a device
        // suspend-and-exit in Workspace mode came back with the shells alive
        // and not one terminal on screen, which reads as total data loss.
        //
        // applyResumeWorkspaceLayout ends by opening the default utilities
        // itself, so the branch below is the ordinary not-resuming launch.
        // Make the boot decision HAPPEN before asking what it was.
        //
        // The picker path already does this: its completion calls ensureBooted
        // and only then runs this work, "which is why the layout work comes
        // after it and not before". Every launch WITHOUT a picker -- nothing to
        // ask, or already answered -- skipped straight here, read a status
        // describing a guest that had not been restored yet, and latched on the
        // ordinary Desktops branch. The session then came back with its shells
        // alive and not one terminal on screen, which is exactly the case the
        // comment below predicted and the breadcrumb was added to catch.
        //
        // ensureBooted happens exactly once however many callers reach it, so
        // this is the same call the picker makes, not a second boot.
        intptr_t launchBootError = [AppDelegate ensureBooted];
        struct checkpoint_status resumeStatus;
        checkpoint_get_status(&resumeStatus);
        // Recorded either way, because this runs ONCE per launch and latches:
        // if the workspace somehow appears before the restore has happened
        // (the session picker still up, say) the resume branch is missed and
        // never retried, and the symptom -- no terminals -- looks identical to
        // the bug this replaced. The breadcrumb says which branch ran and why,
        // so the next report is one line to diagnose instead of a hunt.
        [ISHDiagnosticsStore recordBreadcrumb:@"workspace.launch.layout"
                                      details:@{@"restored": @(resumeStatus.restored),
                                                @"hasSavedLayout": @(hasSavedLayout),
                                                @"windows": @(savedLayout.count),
                                                @"bootError": @(launchBootError),
                                                @"applied": @(resumeStatus.restored && hasSavedLayout)}];
        os_log(OS_LOG_DEFAULT,
               "workspace launch layout: restored=%{public}d saved=%{public}d "
               "windows=%{public}lu boot=%{public}ld -> %{public}s",
               resumeStatus.restored, hasSavedLayout ? 1 : 0,
               (unsigned long) savedLayout.count, (long) launchBootError,
               (resumeStatus.restored && hasSavedLayout) ? "resume layout"
                       : ([self savedWorkspaceDesktops].count > 0 ? "desktops snapshot"
                                                                 : "defaults"));
        if (resumeStatus.restored && hasSavedLayout) {
            [self applyResumeWorkspaceLayout:savedLayout];
        } else if ([self savedWorkspaceDesktops].count > 0) {
            // An ordinary launch with a Desktops snapshot on file.
            //
            // This branch did not exist, which is the whole of "Save Desktop(s)
            // still doesn't work": the saved layout was consulted ONLY when the
            // launch had resumed a checkpoint, so pressing Save, killing the app
            // and restarting took the else below and opened the defaults. The
            // snapshot had been written correctly every time and never once read.
            [self restoreWorkspaceDesktops];
            [self ensureDefaultLLMChatWindowOpenIfNeeded];
        } else {
        [self ensureDefaultWorkspaceUtilitiesOpen];
        // Honor a saved arrangement: don't force the LLM chat back open if it was closed before
        // saving, and reopen the Launcher (at its saved spot) if it was shown on the desktop.
        if (!hasSavedLayout || [self savedLayout:savedLayout toolDescriptorForIdentifier:ISHWorkspaceToolLLMIdentifier] != nil)
            [self ensureDefaultLLMChatWindowOpenIfNeeded];
        NSDictionary<NSString *, id> *launcherDescriptor =
            hasSavedLayout ? [self savedLayout:savedLayout toolDescriptorForIdentifier:ISHWorkspaceToolLauncherIdentifier] : nil;
        if (launcherDescriptor != nil && [self desktopWindowForToolIdentifier:ISHWorkspaceToolLauncherIdentifier] == nil) {
            ISHWorkspaceContainedWindowView *launcherWindow = [self openWorkspaceToolWindowWithIdentifier:ISHWorkspaceToolLauncherIdentifier];
            [self applySavedFrameDescriptor:launcherDescriptor[@"frame"]
                                   toWindow:launcherWindow
                               fallbackSize:ISHWorkspacePreferredToolContentSize(ISHWorkspaceToolLauncherIdentifier)];
        }
        [self applyDesktopVisibility];
        }
    }
    if (self.dockWindow != nil) {
        [self applyInitialPlacementToDockWindow:self.dockWindow];
    }
    // Pinned placement is iPad-only; on phone the Desktops applet keeps its normal placement.
    if (!ISHWorkspaceUsesPhoneLayout()) {
        ISHWorkspaceContainedWindowView *workspacesWindow =
            [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
        if (workspacesWindow != nil) {
            [self applyInitialPlacementToWorkspacesWindow:workspacesWindow];
        }
    }
    [self presentStartupLowMemoryWarningIfNeeded];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
}

- (void)presentStartupLowMemoryWarningIfNeeded {
    if (self.didEvaluateStartupMemoryWarning)
        return;
    self.didEvaluateStartupMemoryWarning = YES;
    if (ISHWorkspaceLowMemoryWarningShownThisLaunch)
        return;
    if (!ISHWorkspaceDeviceHasLowMemoryForWorkspace())
        return;
    if ([NSUserDefaults.standardUserDefaults boolForKey:ISHWorkspaceStartupLowMemoryWarningDisabledPreferenceKey])
        return;
    if (self.presentedViewController != nil)
        return;

    ISHWorkspaceLowMemoryWarningShownThisLaunch = YES;

    NSDictionary<NSString *, UIColor *> *theme = ISHWorkspaceThemeDescriptor();
    UIView *overlay = [UIView new];
    overlay.translatesAutoresizingMaskIntoConstraints = NO;
    overlay.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.34];

    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [theme[@"card"] colorWithAlphaComponent:0.98];
    card.layer.cornerRadius = 18.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [theme[@"stroke"] colorWithAlphaComponent:0.95].CGColor;
    [overlay addSubview:card];

    UILabel *titleLabel = [UILabel new];
    titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    titleLabel.textColor = theme[@"primary"];
    titleLabel.text = NSLocalizedString(@"Limited Memory Device", @"low memory warning title");
    [card addSubview:titleLabel];

    UILabel *bodyLabel = [UILabel new];
    bodyLabel.translatesAutoresizingMaskIntoConstraints = NO;
    bodyLabel.numberOfLines = 0;
    bodyLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    bodyLabel.textColor = theme[@"secondary"];
    bodyLabel.text = NSLocalizedString(@"This device has less than 4 GB of RAM. Workspace is more stable with fewer windows and browser tabs open. Browser tabs are limited to 2 on this device.", @"low memory warning body");
    [card addSubview:bodyLabel];

    UIView *toggleRow = [UIView new];
    toggleRow.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:toggleRow];

    UISwitch *disableSwitch = [UISwitch new];
    disableSwitch.translatesAutoresizingMaskIntoConstraints = NO;
    disableSwitch.onTintColor = theme[@"accent"];
    [toggleRow addSubview:disableSwitch];
    self.startupMemoryWarningDisableSwitch = disableSwitch;

    UILabel *toggleLabel = [UILabel new];
    toggleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    toggleLabel.numberOfLines = 2;
    toggleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    toggleLabel.textColor = theme[@"primary"];
    toggleLabel.text = NSLocalizedString(@"Don't show this warning again", @"low memory warning toggle label");
    [toggleRow addSubview:toggleLabel];

    UIButton *okButton = [UIButton buttonWithType:UIButtonTypeSystem];
    okButton.translatesAutoresizingMaskIntoConstraints = NO;
    okButton.layer.cornerRadius = 12.0;
    okButton.layer.borderWidth = 1.0;
    okButton.layer.borderColor = theme[@"stroke"].CGColor;
    okButton.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.96];
    okButton.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    [okButton setTitle:NSLocalizedString(@"OK", @"low memory warning button") forState:UIControlStateNormal];
    [okButton setTitleColor:theme[@"primary"] forState:UIControlStateNormal];
    [okButton addTarget:self action:@selector(dismissStartupLowMemoryWarning:) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:okButton];

    [self.view addSubview:overlay];
    self.startupMemoryWarningOverlayView = overlay;

    CGFloat horizontalInset = ISHWorkspaceUsesPhoneLayout() ? 18.0 : 28.0;
    [NSLayoutConstraint activateConstraints:@[
        [overlay.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [overlay.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [overlay.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [overlay.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],

        [card.centerXAnchor constraintEqualToAnchor:overlay.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:overlay.centerYAnchor],
        [card.leadingAnchor constraintGreaterThanOrEqualToAnchor:overlay.leadingAnchor constant:horizontalInset],
        [card.trailingAnchor constraintLessThanOrEqualToAnchor:overlay.trailingAnchor constant:-horizontalInset],
        [card.widthAnchor constraintGreaterThanOrEqualToConstant:(ISHWorkspaceUsesPhoneLayout() ? 280.0 : 360.0)],
        [card.widthAnchor constraintLessThanOrEqualToConstant:(ISHWorkspaceUsesPhoneLayout() ? 340.0 : 420.0)],

        [titleLabel.topAnchor constraintEqualToAnchor:card.topAnchor constant:18.0],
        [titleLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18.0],
        [titleLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18.0],

        [bodyLabel.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor constant:10.0],
        [bodyLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18.0],
        [bodyLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18.0],

        [toggleRow.topAnchor constraintEqualToAnchor:bodyLabel.bottomAnchor constant:16.0],
        [toggleRow.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18.0],
        [toggleRow.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18.0],

        [disableSwitch.leadingAnchor constraintEqualToAnchor:toggleRow.leadingAnchor],
        [disableSwitch.topAnchor constraintEqualToAnchor:toggleRow.topAnchor],
        [disableSwitch.bottomAnchor constraintEqualToAnchor:toggleRow.bottomAnchor],

        [toggleLabel.leadingAnchor constraintEqualToAnchor:disableSwitch.trailingAnchor constant:12.0],
        [toggleLabel.trailingAnchor constraintEqualToAnchor:toggleRow.trailingAnchor],
        [toggleLabel.centerYAnchor constraintEqualToAnchor:disableSwitch.centerYAnchor],

        [okButton.topAnchor constraintEqualToAnchor:toggleRow.bottomAnchor constant:18.0],
        [okButton.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18.0],
        [okButton.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18.0],
        [okButton.heightAnchor constraintEqualToConstant:44.0],
        [okButton.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18.0],
    ]];

    overlay.alpha = 0.0;
    card.transform = CGAffineTransformMakeScale(0.96, 0.96);
    [UIView animateWithDuration:0.18 animations:^{
        overlay.alpha = 1.0;
        card.transform = CGAffineTransformIdentity;
    }];
}

- (void)dismissStartupLowMemoryWarning:(id)sender {
    (void) sender;
    if (self.startupMemoryWarningDisableSwitch.on) {
        [NSUserDefaults.standardUserDefaults setBool:YES forKey:ISHWorkspaceStartupLowMemoryWarningDisabledPreferenceKey];
    }
    UIView *overlay = self.startupMemoryWarningOverlayView;
    self.startupMemoryWarningOverlayView = nil;
    self.startupMemoryWarningDisableSwitch = nil;
    [UIView animateWithDuration:0.16 animations:^{
        overlay.alpha = 0.0;
    } completion:^(__unused BOOL finished) {
        [overlay removeFromSuperview];
    }];
}

- (void)workspaceThemeDidChange:(__unused NSNotification *)notification {
    [self applyCurrentThemeWallpaperIfNeededForced:YES];
    [self applyCompactSizingToOpenWorkspaceToolWindows];
    [self refreshDockButtons];
}

- (void)workspaceActivationDidChange:(NSNotification *)notification {
    if (@available(iOS 13.0, *)) {
        if ([notification.name isEqualToString:UISceneDidActivateNotification]) {
            UIWindowScene *currentScene = self.view.window.windowScene;
            if (notification.object != nil && notification.object != currentScene)
                return;
        }
    }
    [self refreshWorkspaceStatus];
    if (self.dockWindow != nil) {
        [self applyInitialPlacementToDockWindow:self.dockWindow];
    }
    [self restoreLauncherWindowPlacement];
    // The Desktops applet is a pinned utility only on iPad. On phone it uses normal cascade
    // placement, so re-pinning it here would yank it off-screen on every scene activation
    // (which is why it "vanished" after interacting). Leave the phone applet where it is.
    if (!ISHWorkspaceUsesPhoneLayout()) {
        ISHWorkspaceContainedWindowView *workspacesWindow =
            [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
        if (workspacesWindow != nil) {
            [self applyInitialPlacementToWorkspacesWindow:workspacesWindow];
        }
    }
}

- (void)workspaceDockFrameDidChange:(NSNotification *)notification {
    if (notification.object == self)
        return;
    if (self.dockWindow != nil) {
        [self applyInitialPlacementToDockWindow:self.dockWindow];
    }
}

- (void)workspaceWorkspacesFrameDidChange:(NSNotification *)notification {
    if (notification.object == self)
        return;
    // iPad-only pinned-utility frame sync across scenes; on phone the applet isn't pinned, so
    // re-placing it here would push it off-screen.
    if (ISHWorkspaceUsesPhoneLayout())
        return;
    ISHWorkspaceContainedWindowView *workspacesWindow =
        [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
    if (workspacesWindow != nil) {
        [self applyInitialPlacementToWorkspacesWindow:workspacesWindow];
    }
}

- (NSString *)currentWorkspaceDisplayName {
    if (@available(iOS 13.0, *)) {
        UIScene *scene = self.view.window.windowScene;
        if (scene != nil)
            return [NSString stringWithFormat:@"Workspace %@", ISHWorkspaceNameForSession(scene.session)];
    }
    return @"Workspace One";
}

// Returns the window it opened or focused, or nil.
- (nullable ISHWorkspaceContainedWindowView *)openDesktopTerminalHerePreferringConsole:(BOOL)preferConsole
                                                                        reuseExisting:(BOOL)reuseExisting
                                                                      trackPrimaryRole:(BOOL)trackPrimaryRole {
    NSString *terminalRole = preferConsole ? ISHWorkspaceTerminalRoleSystemConsole : ISHWorkspaceTerminalRoleSessionShell;
    if (reuseExisting) {
        ISHWorkspaceContainedWindowView *existingWindow = [self desktopWindowForTerminalRole:terminalRole];
        if (existingWindow != nil) {
            [self focusDesktopWindow:existingWindow];
            return existingWindow;
        }
    }

    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil) {
        [self presentSceneActivationError:nil];
        return nil;
    }
    terminalViewController.freshSessionTerminalDisplayMode =
        preferConsole ? ISHFreshSessionTerminalDisplayModeSystemConsole
                      : ISHFreshSessionTerminalDisplayModeSessionShell;
    // The tracked Session Shell window is the admin surface: always root. The
    // untracked dock "Terminal" windows are ordinary terminals that honor the
    // default-user preference, so they're titled accordingly.
    terminalViewController.alwaysLoginAsRoot = !preferConsole && trackPrimaryRole;
    // Opened from the dock, now, by the user: see launchTerminalWithCommand.
    terminalViewController.declinesRestoredSession = YES;

    NSString *title = preferConsole ? NSLocalizedString(@"System Console", @"terminal window title")
                    : trackPrimaryRole ? NSLocalizedString(@"Session Shell", @"terminal window title") : NSLocalizedString(@"Terminal", @"terminal window title");
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalWindowWithTitle:title terminalViewController:terminalViewController];
    [terminalViewController startNewSession];
    if (preferConsole) {
        [terminalViewController showSystemConsoleForCurrentSession];
    } else {
        [terminalViewController showSessionShellForCurrentSession];
    }

    if (trackPrimaryRole) {
        windowView.workspaceTerminalRole = terminalRole;
        windowView.titleLabel.text = ISHWorkspaceTitleForTerminalRole(terminalRole, terminalViewController.terminal);
    } else {
        windowView.workspaceTerminalRole = ISHWorkspaceTerminalRoleGeneric;
        windowView.titleLabel.text = title;
    }
    [self refreshDockButtons];
    return windowView;
}

// A terminal a saved arrangement names whose window is not here -- the case on
// every launch, since the Terminal it named went with the last process. It
// comes back as a fresh shell in a window of the same kind, with as many tabs
// as it had: an arrangement carries no processes, and a terminal that is
// simply missing read as "layouts do not save terminals". A Session Shell or
// System Console that IS open is used rather than doubled, as everywhere else.
- (nullable ISHWorkspaceContainedWindowView *)openTerminalWindowForArrangementDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    NSString *role = [descriptor[@"terminalRole"] isKindOfClass:NSString.class] ? descriptor[@"terminalRole"] : nil;
    BOOL console = [role isEqualToString:ISHWorkspaceTerminalRoleSystemConsole];
    BOOL primary = console || [role isEqualToString:ISHWorkspaceTerminalRoleSessionShell];
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalHerePreferringConsole:console reuseExisting:primary trackPrimaryRole:primary];
    if (windowView == nil)
        return nil;
    NSArray *savedTabs = [descriptor[@"tabs"] isKindOfClass:NSArray.class] ? descriptor[@"tabs"] : nil;
    NSUInteger have = [self terminalViewControllersInWindow:windowView].count;
    for (NSUInteger tab = have; tab < savedTabs.count; tab++)
        [self openNewTerminalTabInWindow:windowView];
    if (savedTabs.count > 1)
        [[self terminalTabsForWindow:windowView] selectTabAtIndex:[descriptor[@"selectedTab"] integerValue]];
    return windowView;
}

- (void)openTerminalHerePreferringConsole:(BOOL)preferConsole {
    [self openDesktopTerminalHerePreferringConsole:preferConsole
                                     reuseExisting:YES
                                   trackPrimaryRole:YES];
}

- (void)openWorkspaceToolWithIdentifier:(NSString *)toolIdentifier {
    // The Desktops applet manages in-app Desktops, available on every device (incl. iPhone).
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier]) {
        ISHWorkspaceContainedWindowView *existingWindow = [self desktopWindowForToolIdentifier:toolIdentifier];
        if (existingWindow != nil) {
            [self focusDesktopWindow:existingWindow];
            return;
        }
    }
    ISHWorkspaceContainedWindowView *existingWindow = [self desktopWindowForToolIdentifier:toolIdentifier];
    ISHWorkspaceContainedWindowView *windowView = [self openWorkspaceToolWindowWithIdentifier:toolIdentifier];
    // An applet kept to one window (the Launcher, Music, the Browser, the
    // Equalizer, Sound, Notifications) comes back as the window already open,
    // wherever it sits in the stack, and `ws-sound` behind three other windows
    // looked like it did nothing. Bring it up as a new window opens: on top,
    // leaving the keyboard where it is, since a new one does not take it either.
    if (windowView != nil && windowView == existingWindow) {
        [self.desktopSurfaceView bringSubviewToFront:windowView];
        [self refreshDockButtons];
    }
}

- (void)openOrFocusWorkspaceToolIdentifier:(NSString *)toolIdentifier {
    if (toolIdentifier.length == 0)
        return;
    ISHWorkspaceContainedWindowView *existingWindow = [self desktopWindowForToolIdentifier:toolIdentifier];
    if (existingWindow != nil) {
        // Summon the existing tool to the current Desktop and reveal it (it may have been on
        // another Desktop, i.e. hidden) instead of spawning a duplicate.
        existingWindow.workspaceDesktopIndex = self.activeDesktopIndex;
        existingWindow.hidden = NO;
        [self focusDesktopWindow:existingWindow];
        // Summoning an applet from another Desktop CHANGES the arrangement, so
        // the saved/unsaved indicator has to hear about it. Opening an applet
        // that already existed took this branch and posted nothing, which is
        // why the Save icon stayed green after opening a Clock -- the window was
        // already there, hidden, and only its Desktop moved.
        [self postDesktopsDidChange];
        return;
    }
    [self openWorkspaceToolWithIdentifier:toolIdentifier];
}

@end

// Where an image's arrangement lives: beside the image, named after it.
//
// It used to live in NSUserDefaults under the scene, one blob for the whole app,
// and the resume took the newest one it could find. With two saved sessions that
// is simply wrong: pick the OLDER session and the newest layout is still the one
// applied, so the windows came back painted with the NEWER session's scrollback
// over the older session's shells. Reported as "I resumed the older of two
// sessions and got the new session" -- the machine was right, the text on it was
// a lie about which machine it was.
//
// An arrangement describes one suspended machine. It belongs with that machine.
static NSString *ISHWorkspaceLayoutPathForSessionImage(NSString *imagePath) {
    if (imagePath.length == 0)
        return nil;
    return [imagePath.stringByDeletingPathExtension stringByAppendingPathExtension:@"layout"];
}

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLayoutForSessionImage(NSString *imagePath) {
    NSString *path = ISHWorkspaceLayoutPathForSessionImage(imagePath);
    if (path == nil)
        return nil;
    NSArray *layout = [NSArray arrayWithContentsOfFile:path];
    return [layout isKindOfClass:NSArray.class] && layout.count > 0 ? layout : nil;
}

void ISHWorkspaceForgetLayoutForSessionImage(NSString *imagePath) {
    NSString *path = ISHWorkspaceLayoutPathForSessionImage(imagePath);
    if (path != nil)
        [NSFileManager.defaultManager removeItemAtPath:path error:nil];
}

static void ISHWorkspaceWriteLayoutBesideImage(WorkspaceViewController *workspace, NSString *imagePath) {
    NSString *path = ISHWorkspaceLayoutPathForSessionImage(imagePath);
    if (path == nil || workspace == nil)
        return;
    NSArray<NSDictionary<NSString *, id> *> *layout = [workspace workspaceSuspendLayoutDescriptors];
    if (layout.count == 0)
        return;
    [layout writeToFile:path atomically:YES];
}

WorkspaceViewController *ISHWorkspaceCurrentController(void) {
    return ISHWorkspaceActiveController;
}

void ISHWorkspaceCaptureLayoutForSuspend(NSString *imagePath) {
    WorkspaceViewController *workspace = ISHWorkspaceActiveController;
    if (workspace == nil)
        return;   // shell mode: nothing on screen to describe
    // UIKit, so main. Synchronous on purpose: this runs immediately BEFORE
    // checkpoint_save_external, and a layout captured after the guest is
    // frozen -- or after the app has exited -- describes a different machine
    // than the image does. Nothing is holding the main thread at this point;
    // the freeze has not started yet.
    if (NSThread.isMainThread) {
        // Cannot collect the terminals' history from here: evaluateJavaScript
        // answers ON THIS THREAD, so waiting for it would deadlock. Geometry
        // only -- every caller that can afford to wait comes in off-main.
        // Beside the image FIRST: saveWorkspaceLayout: consumes the captured
        // scrollback on its way out, so building the sidecar after it would file
        // an arrangement with every terminal blank.
        ISHWorkspaceWriteLayoutBesideImage(workspace, imagePath);
        [workspace saveWorkspaceLayout:nil];
        return;
    }
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        [workspace captureTerminalContentsThen:^{
            ISHWorkspaceWriteLayoutBesideImage(workspace, imagePath);   // before the consume
            [workspace saveWorkspaceLayout:nil];
            dispatch_semaphore_signal(done);
        }];
    });
    // Bounded: a web view that never answers must not hold up the checkpoint.
    // The layout is then simply the one from before, which is worse than fresh
    // and far better than no save.
    dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t) (5 * NSEC_PER_SEC)));
}
