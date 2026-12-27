//
//  WorkspaceViewController+Windows.m
//  AOK-Workstation
//
//  Windows on the Workspace desktop: each tool's sizes and title, making a
//  tool's view controller, creating, placing, clamping, resizing and focusing
//  windows, and finding one.
//

#import "AboutViewController.h"
#import "DisplayViewController.h"
#import "Roots.h"
#import "UIViewController+Extras.h"
#import "WorkspaceInternal.h"
#import "WorkspaceFileManager.h"
#import "WorkspaceImageViewer.h"
#import "WorkspaceMarkdownViewer.h"
#import "WorkspaceNotifications.h"
#import "WorkspaceSound.h"
#import "WorkspaceTranscoder.h"
#import "WorkspaceVideoPlayer.h"

NSString *const ISHWorkspaceWindowDidComeToFrontNotification = @"ISHWorkspaceWindowDidComeToFront";

UINavigationController *ISHCreateWorkspaceNavigationController(void) {
    return ISHCreateWorkspaceNavigationControllerForTool(nil);
}

UINavigationController *ISHCreateWorkspaceNavigationControllerForTool(NSString *toolIdentifier) {
    WorkspaceViewController *workspaceViewController = [WorkspaceViewController new];
    workspaceViewController.initialToolIdentifier = toolIdentifier;
    UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:workspaceViewController];
    navigationController.navigationBarHidden = YES;
    return navigationController;
}

// Only the Workspace calls this, so the navigation controller is the
// Workspace's own class, which carries the window's text size to the pages.
static UINavigationController *ISHCreateRootsNavigationController(void) {
    UIViewController *rootsViewController = [[UIStoryboard storyboardWithName:@"Roots" bundle:nil] instantiateInitialViewController];
    return [[WorkspaceToolNavigationController alloc] initWithRootViewController:rootsViewController];
}

// The Launcher applet sizes itself to its item count: an optional "‹ Back" row, the item list
// (a real UITableView since the native-reorder rewrite), and the Add/Edit footer row, with
// insets — each of those three pieces has its own height, so they're tracked separately rather
// than folded into one "row count" the way the old custom-button stack view allowed (that's
// what let this go stale and clip the footer off-window after the table-view rewrite: the old
// formula's per-row height and its single "Edit Shortcuts" button height no longer matched the
// table's actual row height or the new two-button footer). Used both as the preferred open size
// (root level, no back row) and by -autosizeLauncherWindowForItemCount:showsBackRow: (current
// level) when shortcuts are added/removed/drilled into.
//
// The row heights follow the applet's text scale (WorkspaceTextScalable), and the
// applet takes them from the same two functions, so a scaled list and the window
// sized for it cannot disagree. The compaction pass asks the Launcher for this size
// (-launcherContentSizeForDisplayedLevel) rather than taking the root level at 1.0
// from the preferred size. The Add/Edit footer does not scale, and the width
// only grows: narrower than the default, those fixed-size pills would clip.
CGSize ISHWorkspaceLauncherContentSizeAtTextScale(NSUInteger itemRowCount, BOOL showsBackRow, CGFloat textScale) {
    BOOL phone = ISHWorkspaceUsesPhoneLayout();
    CGFloat inset = phone ? 12.0 : 16.0;
    CGFloat spacing = 8.0;
    CGFloat defaultWidth = phone ? 168.0 : 200.0;
    CGFloat width = MAX(defaultWidth, ceil(defaultWidth * textScale));
    CGFloat tableRowHeight = ISHWorkspaceLauncherRowHeight(textScale);      // matches _tableView.rowHeight
    CGFloat backRowHeight = ISHWorkspaceLauncherBackRowHeight(textScale);   // matches launcherBackButton's minimum height
    CGFloat footerRowHeight = (phone ? 26.0 : 28.0) + 8.0;      // Add/Edit pill height + its 4pt top/bottom margins

    CGFloat itemsHeight = itemRowCount > 0 ? (itemRowCount * tableRowHeight) : ceil((phone ? 28.0 : 32.0) * textScale);
    CGFloat height = inset + itemsHeight + spacing + footerRowHeight + inset;
    if (showsBackRow)
        height += backRowHeight + spacing;
    return CGSizeMake(width, height);
}

static CGSize ISHWorkspaceLauncherContentSize(NSUInteger itemRowCount, BOOL showsBackRow) {
    return ISHWorkspaceLauncherContentSizeAtTextScale(itemRowCount, showsBackRow, 1.0);
}

// The Desktops applet sizes itself to the Desktop count: a vertical list of "Desktop N" rows
// plus the "New Desktop" button and the Save/Restore row. Used as its preferred/fallback size
// and by -autosizeWorkspacesWindow when Desktops are added/removed.
CGSize ISHWorkspaceWorkspacesContentSize(NSUInteger count) {
    BOOL phone = ISHWorkspaceUsesPhoneLayout();
    NSUInteger n = MAX(count, (NSUInteger)1);
    CGFloat rowHeight = phone ? 30.0 : 38.0;
    CGFloat newDesktopHeight = phone ? 30.0 : 40.0;
    CGFloat spacing = phone ? 5.0 : 6.0;
    CGFloat cardPadding = phone ? 12.0 : 16.0;
    // Above the list: a row of icons, and in the classic style the "New
    // Workspace" and "Close Hidden Windows" buttons over it, as
    // WorkspaceWorkspacesToolViewController's viewDidLoad stacks them.
    CGFloat actionsHeight = phone ? 36.0 : 40.0;
    if (!ISHWorkspaceUsesModernStyle())
        actionsHeight += 2 * (phone ? 30.0 : 40.0);
    // The title bar, the margins, and room for the resize grip under the list.
    CGFloat chrome = 24.0 + 12.0 + 16.0;
    CGFloat width = phone ? 214.0 : 254.0;
    CGFloat rowsHeight = n * rowHeight + n * spacing + newDesktopHeight;
    CGFloat height = rowsHeight + cardPadding + actionsHeight + chrome;
    return CGSizeMake(width, height);
}

static CGSize ISHWorkspaceMonitorContentSize(void);

static CGFloat ISHWorkspaceAudioWindowWidth(void) {
    return ISHWorkspaceAudioDeviceWidth() + 12.0;  // 6pt margin each side
}

// Each size is the WINDOW frame, the 24pt title bar included, and is meant to
// show the applet's default display without clipping (measured 2026-09-13 by
// opening every applet at its default on an iPhone 17 Pro and an iPad Pro 13"
// simulator). Scroll-view applets may be shorter than their content; nothing
// else may be. Placement clamps a default to the usable area, so a width that
// is too wide for a smaller phone simply shrinks to fit.
CGSize ISHWorkspacePreferredToolContentSize(NSString *toolIdentifier) {
    if (ISHWorkspaceUsesPhoneLayout()) {
        // Time, the full date and the zone line. At 144x74 the date wrapped to
        // two lines, the title bar covered the top of the time and the zone
        // line was cut off.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
            return CGSizeMake(220, 140);
        // Wide enough that "Unavailable" and "478.42 GB free" stop breaking
        // mid-word, tall enough for the Root/Startup row under them.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
            return CGSizeMake(368, 176);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
            return ISHWorkspaceMonitorContentSize();
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
            return CGSizeMake(328, 188);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
            return CGSizeMake(340, 248);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
            return ISHWorkspaceWorkspacesContentSize(1);
        // All four cards; at 238 the Live terminals card was entirely hidden.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
            return CGSizeMake(332, 372);
        // A list to read down: room for the summary and six rows.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
            return CGSizeMake(336, 420);
        // All five rows of actions; at 184 three of them were below the edge.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
            return CGSizeMake(312, 364);
        // At 248 the toolbar left a 108pt-tall page.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
            return CGSizeMake(352, 520);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
            return CGSizeMake(360, 620);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolDiagnosticsIdentifier])
            return CGSizeMake(352, 620);
        // These two scroll vertically, but at 352 their row subtitles and
        // switch labels were truncated sideways, which scrolling cannot reveal.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolFilesystemsIdentifier])
            return CGSizeMake(376, 620);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier])
            return CGSizeMake(376, 620);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
            return CGSizeMake(352, 560);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
            return ISHWorkspaceLauncherContentSize(ISHWorkspaceLauncherShortcuts().count, NO);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
            return CGSizeMake(460, 300);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
            return CGSizeMake(340, 430);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
            return CGSizeMake(340, 460);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
            return CGSizeMake(ISHWorkspaceAudioWindowWidth(), 510);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
            return CGSizeMake(340, 460);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
            return CGSizeMake(340, 460);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
            return CGSizeMake(340, 460);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
            return CGSizeMake(340, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
            return CGSizeMake(340, 260);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
            return CGSizeMake(340, 520);
        // Room for the status text beside its three buttons, and a 16:9
        // display under the toolbar.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
            return CGSizeMake(364, 268);
        return CGSizeMake(344, 580);
    }
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
        return CGSizeMake(240, 148);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
        return CGSizeMake(380, 196);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
        return ISHWorkspaceMonitorContentSize();
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
        return CGSizeMake(360, 206);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
        return CGSizeMake(460, 300);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
        return ISHWorkspaceWorkspacesContentSize(1);
    // The Live terminals card sat wholly below the edge, so nothing even looked cut.
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
        return CGSizeMake(460, 384);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
        return CGSizeMake(520, 500);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
        return CGSizeMake(400, 396);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
        return CGSizeMake(620, 420);
    // Its longest line ends near 600pt; at 820 about a fifth of the window was
    // empty to the right of it.
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
        return CGSizeMake(640, 760);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDiagnosticsIdentifier])
        return CGSizeMake(760, 700);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFilesystemsIdentifier])
        return CGSizeMake(760, 720);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier])
        return CGSizeMake(760, 760);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
        return CGSizeMake(560, 620);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
        return ISHWorkspaceLauncherContentSize(ISHWorkspaceLauncherShortcuts().count, NO);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
        return CGSizeMake(460, 300);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
        return CGSizeMake(400, 430);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
        return CGSizeMake(400, 480);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
        return CGSizeMake(ISHWorkspaceAudioWindowWidth(), 470);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
        return CGSizeMake(620, 560);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
        return CGSizeMake(720, 480);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
        return CGSizeMake(620, 640);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
        return CGSizeMake(620, 520);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
        return CGSizeMake(720, 460);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
        return CGSizeMake(440, 620);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
        return CGSizeMake(680, 480);
    return CGSizeMake(720, 640);
}

static CGSize ISHWorkspaceMinimumToolContentSize(NSString *toolIdentifier) {
    if (ISHWorkspaceUsesPhoneLayout()) {
        // Below this the date and zone lines overflow the card whatever the
        // font scaling does; it is the smallest size that shows the whole face.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
            return CGSizeMake(180, 124);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
            return CGSizeMake(232, 132);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
            return CGSizeMake(280, 144);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
            return CGSizeMake(280, 150);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
            return CGSizeMake(300, 220);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
            return CGSizeMake(110, 108);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
            return CGSizeMake(280, 176);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
            return CGSizeMake(288, 188);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
            return CGSizeMake(260, 148);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
            return CGSizeMake(300, 184);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
            return CGSizeMake(320, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolDiagnosticsIdentifier])
            return CGSizeMake(320, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolFilesystemsIdentifier])
            return CGSizeMake(320, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier])
            return CGSizeMake(320, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
            return CGSizeMake(300, 360);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
            return CGSizeMake(200, 80);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
            return CGSizeMake(340, 240);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
            return CGSizeMake(280, 240);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
            return CGSizeMake(280, 240);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
            return CGSizeMake(ISHWorkspaceAudioWindowWidth(), 390);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
            return CGSizeMake(280, 300);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
            return CGSizeMake(280, 300);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
            return CGSizeMake(260, 260);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
            return CGSizeMake(240, 240);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
            return CGSizeMake(240, 180);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
            return CGSizeMake(300, 420);
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
            return CGSizeMake(280, 220);
        return CGSizeMake(300, 220);
    }

    if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
        return CGSizeMake(180, 124);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
        return CGSizeMake(260, 144);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
        return CGSizeMake(300, 150);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
        return CGSizeMake(300, 156);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
        return CGSizeMake(360, 220);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
        return CGSizeMake(124, 116);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
        return CGSizeMake(340, 208);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
        return CGSizeMake(360, 220);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
        return CGSizeMake(300, 164);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
        return CGSizeMake(360, 240);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
        return CGSizeMake(520, 560);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
        return CGSizeMake(420, 420);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
        return CGSizeMake(220, 96);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
        return CGSizeMake(340, 240);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
        return CGSizeMake(300, 260);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
        return CGSizeMake(300, 260);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
        return CGSizeMake(ISHWorkspaceAudioWindowWidth(), 360);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
        return CGSizeMake(360, 300);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
        return CGSizeMake(420, 320);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
        return CGSizeMake(360, 320);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
        return CGSizeMake(320, 280);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
        return CGSizeMake(320, 220);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
        return CGSizeMake(320, 460);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
        return CGSizeMake(400, 300);
    return CGSizeZero;
}

// Per-tool maximum content size. Width > 0 locks the window's width; height 0
// leaves vertical resize unbounded. Only the Music player uses it (fixed width).
static CGSize ISHWorkspaceMaximumToolContentSize(NSString *toolIdentifier) {
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
        return CGSizeMake(ISHWorkspaceAudioWindowWidth(), 0);
    return CGSizeZero;
}

static NSString *ISHWorkspaceToolTitle(NSString *toolIdentifier) {
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
        return NSLocalizedString(@"Clock", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
        return NSLocalizedString(@"Info", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
        return NSLocalizedString(@"Monitor", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
        return NSLocalizedString(@"Networks", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
        return NSLocalizedString(@"Logs", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
        return NSLocalizedString(@"Desktops", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
        return NSLocalizedString(@"Sessions", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
        return NSLocalizedString(@"Storage", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
        return NSLocalizedString(@"Quick Actions", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
        return NSLocalizedString(@"Browser", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
        return NSLocalizedString(@"Themes", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDiagnosticsIdentifier])
        return NSLocalizedString(@"Diagnostics", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFilesystemsIdentifier])
        return NSLocalizedString(@"Boot Images", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier])
        return NSLocalizedString(@"Settings", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
        return NSLocalizedString(@"LLM Chat", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
        return NSLocalizedString(@"Launcher", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
        return NSLocalizedString(@"Music", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
        return NSLocalizedString(@"Equalizer", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
        return NSLocalizedString(@"Sound", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
        return NSLocalizedString(@"Notifications", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
        return @"MotePad";
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
        return NSLocalizedString(@"File Manager", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
        return @"Markdown";
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
        return NSLocalizedString(@"Image Viewer", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
        return NSLocalizedString(@"Video Player", @"tool window title");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
        return NSLocalizedString(@"Media Converter", @"Window title, menu item and tool name of the media converter applet");
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
        return @"Wayland";
    return NSLocalizedString(@"Window", @"generic window title");
}

// The Monitor applet stacks two gauge rows (CPU/Memory, Battery/Storage) over a details card. Ring
// gauges are much taller than bars, so size the window to the ACTIVE gauge style — a window sized
// for bars clips the bottom row of dials when rings are selected (the reported bug), and one sized
// for rings would leave dead space under bars. Returns the window frame height (incl. title bar).
static CGSize ISHWorkspaceMonitorContentSize(void) {
    BOOL phone = ISHWorkspaceUsesPhoneLayout();
    BOOL rings = ISHWorkspaceUsesRingGauges();
    CGFloat width = phone ? 328.0 : 360.0;
    CGFloat gaugeHeight = rings ? (phone ? 42.0 : 54.0) : (phone ? 20.0 : 28.0);
    CGFloat tileInset = phone ? 5.0 : 7.0;
    // tile = vertical inset×2 + header row + stack spacing + gauge; floored at the card min height.
    CGFloat tileHeight = MAX(phone ? 50.0 : 64.0, tileInset * 2.0 + 20.0 + 5.0 + gaugeHeight);
    CGFloat detailsCardHeight = phone ? 112.0 : 124.0;
    // contentStack: 6pt top/bottom inset, 8pt between its three children (2 gauge rows + card).
    CGFloat contentHeight = 6.0 * 2.0 + tileHeight * 2.0 + 8.0 * 2.0 + detailsCardHeight;
    return CGSizeMake(width, contentHeight + ISHWorkspaceWindowTitleBarHeight);
}

// ---- Info and Monitor at a text scale (WorkspaceTextScalable) ----------------
//
// Both windows are sized to fit their tiles, so bigger text needs a bigger window, not a scroll.
// Only the readings scale (a tile's subtitle, Info's Root and Startup values, Monitor's detail
// rows), so only their rows add height. Across, the text widens by the scale and the insets,
// icons and gaps beside it do not. Widening the window by exactly that keeps every value at the
// fit it had at 1.0; left at the 1.0 width, adjustsFontSizeToFitWidth shrank the larger text
// straight back. Neither window goes below its 1.0 size: smaller text only leaves room.

// A line of text at `pointSize` times `textScale` (rounded as -workspaceScaledFontSize: rounds),
// as tall as a label lays it out.
static CGFloat ISHWorkspaceScaledLineHeight(CGFloat pointSize, CGFloat textScale, UIFontWeight weight) {
    CGFloat scaledSize = round(pointSize * textScale * 2.0) / 2.0;
    return ceil([UIFont systemFontOfSize:scaledSize weight:weight].lineHeight);
}

// `width` with all but its `chromeWidth` scaled.
static CGFloat ISHWorkspaceScaledWindowWidth(CGFloat width, CGFloat chromeWidth, CGFloat textScale) {
    return MAX(width, ceil(chromeWidth + (width - chromeWidth) * textScale));
}

CGSize ISHWorkspaceMonitorContentSizeForTextScale(CGFloat textScale) {
    CGSize size = ISHWorkspaceMonitorContentSize();
    // The five detail rows are as tall as their 16pt icons until the 12pt text outgrows them. The
    // card allowance above has slack past that; the growth goes on top of it.
    CGFloat rowGrowth = MAX(16.0, ISHWorkspaceScaledLineHeight(12.0, textScale, UIFontWeightSemibold)) -
                        MAX(16.0, ISHWorkspaceScaledLineHeight(12.0, 1.0, UIFontWeightSemibold));
    // The 20pt header allowance in each of the two gauge rows, which the 12pt subtitle outgrows.
    CGFloat headerGrowth = MAX(20.0, ISHWorkspaceScaledLineHeight(12.0, textScale, UIFontWeightRegular)) -
                           MAX(20.0, ISHWorkspaceScaledLineHeight(12.0, 1.0, UIFontWeightRegular));
    size.height += 5.0 * MAX(0.0, rowGrowth) + 2.0 * MAX(0.0, headerGrowth);
    // A detail row's fixed part: the content stack's and the card's insets, the 18pt icon and the
    // 10pt gaps either side of the title.
    size.width = ISHWorkspaceScaledWindowWidth(size.width, 6.0 * 2.0 + 12.0 * 2.0 + 18.0 + 10.0 * 2.0, textScale);
    return size;
}

CGSize ISHWorkspaceInfoContentSizeForTextScale(CGFloat textScale) {
    CGSize size = ISHWorkspacePreferredToolContentSize(ISHWorkspaceToolInfoIdentifier);
    // The gauge row's header is as tall as its 16pt icon until the 12pt subtitle outgrows it.
    CGFloat headerGrowth = MAX(16.0, ISHWorkspaceScaledLineHeight(12.0, textScale, UIFontWeightRegular)) -
                           MAX(16.0, ISHWorkspaceScaledLineHeight(12.0, 1.0, UIFontWeightRegular));
    // The stat row's value (-workspaceStatTileWithIcon:caption:valueLabel:).
    CGFloat valuePointSize = ISHWorkspaceUsesPhoneLayout() ? 15.0 : 17.0;
    CGFloat valueGrowth = ISHWorkspaceScaledLineHeight(valuePointSize, textScale, UIFontWeightSemibold) -
                          ISHWorkspaceScaledLineHeight(valuePointSize, 1.0, UIFontWeightSemibold);
    size.height += MAX(0.0, headerGrowth) + MAX(0.0, valueGrowth);
    // Fixed across a row: the content stack's insets, the gap between the two tiles and each
    // tile's insets.
    size.width = ISHWorkspaceScaledWindowWidth(size.width, 6.0 * 2.0 + 8.0 + 12.0 * 2.0 * 2.0, textScale);
    return size;
}

// ---- first responder, and per-window text size ------------------------------
//
// The first responder itself is found by -[WorkspaceViewController
// workspaceFirstResponder].

// The workspace window a responder lives in -- a view inside it, or a view
// controller whose view is -- or nil.
ISHWorkspaceContainedWindowView *ISHWorkspaceWindowContainingResponder(UIResponder *responder) {
    UIView *view = nil;
    if ([responder isKindOfClass:UIView.class])
        view = (UIView *) responder;
    else if ([responder isKindOfClass:UIViewController.class] && ((UIViewController *) responder).isViewLoaded)
        view = ((UIViewController *) responder).view;
    for (; view != nil; view = view.superview) {
        if ([view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            return (ISHWorkspaceContainedWindowView *) view;
    }
    return nil;
}

static UIViewController *ISHCreateWorkspaceToolViewController(NSString *toolIdentifier) {
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLLMIdentifier])
        return ISHCreateLLMClientViewController();
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolClockIdentifier])
        return [WorkspaceClockToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
        return [WorkspaceInfoToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
        return [WorkspaceMonitorToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNetworksIdentifier])
        return [WorkspaceNetworksToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStatusIdentifier])
        return [WorkspaceStatusToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
        return [WorkspaceWorkspacesToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSessionsIdentifier])
        return [WorkspaceSessionsToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolStorageIdentifier])
        return [WorkspaceStorageToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolShortcutsIdentifier])
        return [WorkspaceShortcutsToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier])
        return [WorkspaceBrowserToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
        return [WorkspaceThemesToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFilesystemsIdentifier])
        // Wrapped in its own navigation controller, not the bare view
        // controller. Tapping a filesystem fires a "show" segue to the detail
        // screen; with no navigation stack to push onto, UIKit falls back to
        // presenting it modally, and a modally presented push destination has
        // no back button -- so the only ways out of the detail screen were
        // deleting the filesystem or exporting it. (The bare storyboard
        // controller is what the rest of the app already avoids: SceneDelegate
        // wraps this same storyboard in a navigation controller too.)
        return ISHCreateRootsNavigationController();
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier]) {
        // Embed the whole navigation controller (like Filesystems/Roots above), not just its
        // top view controller. AboutViewController drills into sub-pages with
        // "if (self.navigationController) push; else present fullscreen;" — stripping the nav
        // controller forced the fullscreen-modal branch, which had no way back to the workspace.
        //
        // The pages move out of the storyboard's navigation controller into a
        // Workspace-only subclass of its class. The Workspace looks for the
        // text-size protocol (Cmd+= / Cmd+-) on this object, and the storyboard's
        // class could not adopt it without Settings adopting it everywhere else
        // too. A subclass rather than a plain UINavigationController, because
        // AboutNavigationController is what makes Settings follow the Light/Dark
        // setting, and nothing else in the Workspace does.
        UINavigationController *storyboardNavigationController = ISHCreateAboutNavigationController(NO, NO);
        NSArray<UIViewController *> *pages = storyboardNavigationController.viewControllers;
        storyboardNavigationController.viewControllers = @[];
        WorkspaceSettingsNavigationController *navigationController = [WorkspaceSettingsNavigationController new];
        navigationController.viewControllers = pages;
        return navigationController;
    }
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDiagnosticsIdentifier])
        // Wrapped, like Filesystems and Settings above and for the same reason:
        // a bare view controller's bar button items have nowhere to render, so
        // this window had no Share button and no way to export the report.
        return ISHCreateDiagnosticsNavigationController();
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier])
        return [WorkspaceLauncherToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier])
        return [WorkspaceAudioPlayerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier])
        return [WorkspaceEqualizerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier])
        return [WorkspaceSoundToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier])
        return [WorkspaceNotificationsToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMotePadIdentifier])
        return [WorkspaceMotePadToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolFileManagerIdentifier])
        return [WorkspaceFileManagerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMarkdownViewerIdentifier])
        return [WorkspaceMarkdownViewerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolImageViewerIdentifier])
        return [WorkspaceImageViewerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolVideoPlayerIdentifier])
        return [WorkspaceVideoPlayerToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolTranscodeIdentifier])
        return [WorkspaceTranscoderToolViewController new];
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier])
        return [DisplayViewController new];
    return nil;
}

WorkspaceViewController *ISHWorkspaceViewControllerForViewController(UIViewController *viewController) {
    UIViewController *candidate = viewController;
    if ([candidate isKindOfClass:UINavigationController.class])
        candidate = ((UINavigationController *) candidate).topViewController ?: candidate;
    if ([candidate isKindOfClass:WorkspaceViewController.class])
        return (WorkspaceViewController *) candidate;
    return nil;
}

NSString *ISHWorkspaceToolIdentifierForViewController(UIViewController *viewController) {
    if ([viewController isKindOfClass:NSClassFromString(@"LLMClientViewController")])
        return ISHWorkspaceToolLLMIdentifier;
    if ([viewController isKindOfClass:WorkspaceClockToolViewController.class])
        return ISHWorkspaceToolClockIdentifier;
    if ([viewController isKindOfClass:WorkspaceInfoToolViewController.class])
        return ISHWorkspaceToolInfoIdentifier;
    if ([viewController isKindOfClass:WorkspaceMonitorToolViewController.class])
        return ISHWorkspaceToolMonitorIdentifier;
    if ([viewController isKindOfClass:WorkspaceNetworksToolViewController.class])
        return ISHWorkspaceToolNetworksIdentifier;
    if ([viewController isKindOfClass:WorkspaceStatusToolViewController.class])
        return ISHWorkspaceToolStatusIdentifier;
    if ([viewController isKindOfClass:WorkspaceWorkspacesToolViewController.class])
        return ISHWorkspaceToolWorkspacesIdentifier;
    if ([viewController isKindOfClass:WorkspaceSessionsToolViewController.class])
        return ISHWorkspaceToolSessionsIdentifier;
    if ([viewController isKindOfClass:WorkspaceStorageToolViewController.class])
        return ISHWorkspaceToolStorageIdentifier;
    if ([viewController isKindOfClass:WorkspaceShortcutsToolViewController.class])
        return ISHWorkspaceToolShortcutsIdentifier;
    if ([viewController isKindOfClass:WorkspaceLauncherToolViewController.class])
        return ISHWorkspaceToolLauncherIdentifier;
    if ([viewController isKindOfClass:WorkspaceBrowserToolViewController.class])
        return ISHWorkspaceToolBrowserIdentifier;
    if ([viewController isKindOfClass:WorkspaceThemesToolViewController.class])
        return ISHWorkspaceToolThemesIdentifier;
    if ([viewController isKindOfClass:NSClassFromString(@"DiagnosticsViewController")])
        return ISHWorkspaceToolDiagnosticsIdentifier;
    if ([viewController isKindOfClass:NSClassFromString(@"AboutViewController")])
        return ISHWorkspaceToolSettingsIdentifier;
    if ([viewController isKindOfClass:NSClassFromString(@"RootsTableViewController")])
        return ISHWorkspaceToolFilesystemsIdentifier;
    if ([viewController isKindOfClass:WorkspaceAudioPlayerToolViewController.class])
        return ISHWorkspaceToolAudioIdentifier;
    if ([viewController isKindOfClass:WorkspaceEqualizerToolViewController.class])
        return ISHWorkspaceToolEqualizerIdentifier;
    if ([viewController isKindOfClass:WorkspaceSoundToolViewController.class])
        return ISHWorkspaceToolSoundIdentifier;
    if ([viewController isKindOfClass:WorkspaceNotificationsToolViewController.class])
        return ISHWorkspaceToolNotificationsIdentifier;
    if ([viewController isKindOfClass:WorkspaceMotePadToolViewController.class])
        return ISHWorkspaceToolMotePadIdentifier;
    if ([viewController isKindOfClass:WorkspaceFileManagerToolViewController.class])
        return ISHWorkspaceToolFileManagerIdentifier;
    if ([viewController isKindOfClass:WorkspaceMarkdownViewerToolViewController.class])
        return ISHWorkspaceToolMarkdownViewerIdentifier;
    if ([viewController isKindOfClass:WorkspaceImageViewerToolViewController.class])
        return ISHWorkspaceToolImageViewerIdentifier;
    if ([viewController isKindOfClass:WorkspaceVideoPlayerToolViewController.class])
        return ISHWorkspaceToolVideoPlayerIdentifier;
    if ([viewController isKindOfClass:WorkspaceTranscoderToolViewController.class])
        return ISHWorkspaceToolTranscodeIdentifier;
    if ([viewController isKindOfClass:DisplayViewController.class])
        return ISHWorkspaceToolDisplayIdentifier;
    return nil;
}

@implementation WorkspaceViewController (Windows)

- (CGRect)desktopUsableBounds {
    UIEdgeInsets insets = self.view.safeAreaInsets;
    // In an iPadOS 26 window the system's close/minimize/zoom controls cover the
    // desktop's top-leading corner, well below the 10pt top safe area a window
    // reports, so a window placed at the top of the desktop sat with its title bar,
    // close button included, under them (#580). In full screen this is 0, so
    // nothing moves there.
    insets.top = MAX(insets.top, ISHWindowingControlsTopInset(self.view));
    CGRect bounds = self.desktopSurfaceView.bounds;
    if (ISHWorkspaceUsesPhoneLayout()) {
        return UIEdgeInsetsInsetRect(bounds, UIEdgeInsetsMake(insets.top, insets.left, insets.bottom, insets.right));
    }
    return UIEdgeInsetsInsetRect(bounds, UIEdgeInsetsMake(insets.top, 0, 0, 0));
}

// Where a window is ALLOWED TO BE, as opposed to where a new one is PUT.
//
// desktopUsableBounds keeps clear of the status bar and the home indicator,
// which is right for placing a window nobody has positioned yet -- one should
// not be born under the notch. It is wrong as a limit on a window the person
// has dragged somewhere on purpose: they moved it to the top edge because they
// wanted it at the top edge, and clamping it back is the app overruling them.
//
// The symptom that named this: a window WOULD sit at the very top, and then
// any re-layout -- a rotation, a tool opening, the portrait-sized pass iOS
// runs while the app is backgrounded -- put it back below the status bar. It
// looked like the window drifting on its own.
//
// The grab strip is what keeps this safe rather than the insets:
// clampedDesktopFrame always leaves a title bar's height and 140pt of width
// inside these bounds, so a window can reach any edge and still be draggable
// back.
- (CGRect)desktopWindowClampBounds {
    return self.desktopSurfaceView.bounds;
}

- (CGRect)desktopFrameForWindowWithPreferredSize:(CGSize)preferredSize {
    CGRect usableBounds = [self desktopUsableBounds];
    CGFloat width = MIN(preferredSize.width, CGRectGetWidth(usableBounds));
    CGFloat height = MIN(preferredSize.height, CGRectGetHeight(usableBounds));
    CGFloat cascadeStep = ISHWorkspaceUsesPhoneLayout() ? 14.0 : 28.0;
    NSUInteger cascadeCount = ISHWorkspaceUsesPhoneLayout() ? 4 : 6;
    CGFloat verticalOffsetFactor = ISHWorkspaceUsesPhoneLayout() ? 0.08 : 0.16;
    CGFloat offset = (CGFloat) (self.desktopWindowCascadeIndex % cascadeCount) * cascadeStep;
    CGFloat originX = CGRectGetMinX(usableBounds) + MAX(0, (CGRectGetWidth(usableBounds) - width) * 0.5) + offset;
    CGFloat originY = CGRectGetMinY(usableBounds) + MAX(0, (CGRectGetHeight(usableBounds) - height) * verticalOffsetFactor) + offset;
    originX = MIN(originX, CGRectGetMaxX(usableBounds) - width);
    originY = MIN(originY, CGRectGetMaxY(usableBounds) - height);
    self.desktopWindowCascadeIndex += 1;
    return CGRectIntegral(CGRectMake(originX, originY, width, height));
}

- (CGRect)clampedDesktopFrame:(CGRect)frame forWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView.fillsDesktop) {
        CGRect surface = self.desktopSurfaceView.bounds;
        return CGRectIsEmpty(surface) ? frame : surface;
    }
    // Enforce the window's own min/max content size first (e.g. the Music player
    // locks its width); a no-op for windows that leave these at 0.
    CGSize minSize = windowView.minimumSize;
    CGSize maxSize = windowView.maximumSize;
    if (minSize.width > 0) frame.size.width = MAX(frame.size.width, minSize.width);
    if (minSize.height > 0) frame.size.height = MAX(frame.size.height, minSize.height);
    if (maxSize.width > 0) frame.size.width = MIN(frame.size.width, maxSize.width);
    if (maxSize.height > 0) frame.size.height = MIN(frame.size.height, maxSize.height);

    // Before the desktop surface has been laid out its usable bounds are 0x0; clamping
    // against them collapses the window to zero size and Auto Layout breaks the chrome
    // constraints. Skip the surface clamp until real bounds exist — placement is
    // re-applied from viewDidLayoutSubviews once the surface has a size.
    CGRect usableBounds = [self desktopUsableBounds];
    if (CGRectGetWidth(usableBounds) <= 0 || CGRectGetHeight(usableBounds) <= 0)
        return ISHWorkspaceRectWithRoundedOriginPreservingSize(frame);
    CGRect clampBounds = [self desktopWindowClampBounds];

    // The SIZE is limited by the whole surface on an iPad, the same bounds the
    // POSITION is limited by below, so a window can sit against any edge of the
    // screen and also reach the opposite one. It used to be limited by the
    // usable bounds, which leave out a band at the top: the status bar in full
    // screen, and the window controls' ~53pt in an iPadOS window (#580). A
    // window dragged up to the top edge could then never be resized down to the
    // bottom one -- it stopped exactly that band short, and every re-layout
    // pulled a taller one back. New windows are still PLACED inside the usable
    // bounds (desktopFrameForWindowWithPreferredSize). The phone layout keeps
    // the usable bounds: there the insets are the notch and home indicator on
    // every side.
    CGRect sizeBounds = ISHWorkspaceUsesPhoneLayout() ? usableBounds : clampBounds;
    if (CGRectGetWidth(frame) > CGRectGetWidth(sizeBounds))
        frame.size.width = CGRectGetWidth(sizeBounds);
    if (CGRectGetHeight(frame) > CGRectGetHeight(sizeBounds))
        frame.size.height = CGRectGetHeight(sizeBounds);

    CGFloat visibleWidth = MIN(CGRectGetWidth(frame), 140.0);
    CGFloat minX = CGRectGetMinX(clampBounds) - (CGRectGetWidth(frame) - visibleWidth);
    CGFloat maxX = CGRectGetMaxX(clampBounds) - visibleWidth;
    CGFloat visibleHeight = MIN(CGRectGetHeight(frame), ISHWorkspaceWindowTitleBarHeight);
    CGFloat minY = CGRectGetMinY(clampBounds);
    CGFloat maxY = CGRectGetMaxY(clampBounds) - visibleHeight;

    if (maxX < minX)
        maxX = minX;
    if (maxY < minY)
        maxY = minY;

    frame.origin.x = MIN(MAX(frame.origin.x, minX), maxX);
    frame.origin.y = MIN(MAX(frame.origin.y, minY), maxY);
    return ISHWorkspaceRectWithRoundedOriginPreservingSize(frame);
}

- (void)clampDesktopWindowToVisibleBounds:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView.superview == nil || CGRectIsEmpty(windowView.bounds))
        return;
    if (windowView.fillsDesktop) {
        // Its Desktop's size, whatever that becomes; never a frame to go back to.
        windowView.frame = [self clampedDesktopFrame:windowView.frame forWindow:windowView];
        windowView.frameBeforeBoundsClamp = CGRectNull;
        windowView.didApplyInitialFrame = YES;
        return;
    }

    // If a previous pass shrank/moved this window for a smaller surface (rotation to
    // portrait, or the portrait-sized snapshot layout iOS runs while the app is
    // backgrounded -- the source of "my full-width window came back at 75%"), try the
    // remembered frame first so the window pops back the moment the surface fits it.
    CGRect remembered = windowView.frameBeforeBoundsClamp;
    if (!CGRectIsNull(remembered)) {
        CGRect restored = [self clampedDesktopFrame:remembered forWindow:windowView];
        if (CGRectEqualToRect(restored, remembered)) {
            windowView.frame = remembered;
            windowView.frameBeforeBoundsClamp = CGRectNull;
        } else {
            // Surface still too small: show the clamped version of the REMEMBERED frame
            // (not of the current one) so repeated passes can't ratchet the window down,
            // and keep the memory for when the surface grows back.
            windowView.frame = restored;
        }
        return;
    }

    CGRect frame = windowView.frame;
    CGRect clamped = [self clampedDesktopFrame:frame forWindow:windowView];
    if (!CGRectEqualToRect(clamped, frame))
        windowView.frameBeforeBoundsClamp = frame;
    windowView.frame = clamped;
}

- (void)pinDesktopWindowToBottomCenter:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil || windowView.superview == nil)
        return;
    CGRect usableBounds = [self desktopUsableBounds];
    CGRect frame = windowView.frame;
    frame.origin.x = CGRectGetMinX(usableBounds) + (CGRectGetWidth(usableBounds) - CGRectGetWidth(frame)) * 0.5;
    frame.origin.y = CGRectGetMaxY(usableBounds) - CGRectGetHeight(frame);
    windowView.frame = ISHWorkspaceRectWithRoundedOriginPreservingSize(frame);
}

- (void)positionDesktopWindowAtTopRight:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil || windowView.superview == nil)
        return;
    CGRect usableBounds = [self desktopUsableBounds];
    CGRect frame = windowView.frame;
    CGFloat inset = ISHWorkspaceUsesPhoneLayout() ? 8.0 : 12.0;
    frame.origin.x = CGRectGetMaxX(usableBounds) - CGRectGetWidth(frame) - inset;
    frame.origin.y = CGRectGetMinY(usableBounds) + inset;
    windowView.frame = [self clampedDesktopFrame:frame forWindow:windowView];
}

- (void)resizeDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView
                     toSize:(CGSize)size
                   animated:(BOOL)animated {
    if (windowView == nil || windowView.superview == nil)
        return;

    CGRect usableBounds = [self desktopUsableBounds];
    CGSize minimumSize = windowView.minimumSize;
    CGFloat width = MAX(minimumSize.width, size.width);
    CGFloat height = MAX(minimumSize.height, size.height);
    if (windowView.maximumSize.width > 0) {
        width = MIN(width, windowView.maximumSize.width);
    }
    if (windowView.maximumSize.height > 0) {
        height = MIN(height, windowView.maximumSize.height);
    }
    // Same zero-bounds hazard as clampedDesktopFrame: — don't clamp to an unlaid-out surface.
    if (CGRectGetWidth(usableBounds) > 0 && CGRectGetHeight(usableBounds) > 0) {
        width = MIN(width, CGRectGetWidth(usableBounds));
        height = MIN(height, CGRectGetHeight(usableBounds));
    }

    CGRect frame = windowView.frame;
    frame.size = CGSizeMake(width, height);
    frame = [self clampedDesktopFrame:frame forWindow:windowView];
    windowView.preferredSize = frame.size;
    if (windowView.pinnedToBottomCenter) {
        frame.origin.x = CGRectGetMinX(usableBounds) + (CGRectGetWidth(usableBounds) - CGRectGetWidth(frame)) * 0.5;
        frame.origin.y = CGRectGetMaxY(usableBounds) - CGRectGetHeight(frame);
        frame = ISHWorkspaceRectWithRoundedOriginPreservingSize(frame);
    }
    void (^changes)(void) = ^{
        windowView.frame = frame;
    };
    if (animated) {
        [UIView animateWithDuration:0.22 animations:changes];
    } else {
        changes();
    }
}

- (NSDictionary<NSString *, NSNumber *> *)normalizedFrameDescriptorForFrame:(CGRect)frame {
    CGRect usableBounds = [self desktopUsableBounds];
    CGFloat usableWidth = CGRectGetWidth(usableBounds);
    CGFloat usableHeight = CGRectGetHeight(usableBounds);
    if (usableWidth <= 0 || usableHeight <= 0)
        return nil;

    return @{
        @"x": @((CGRectGetMinX(frame) - CGRectGetMinX(usableBounds)) / usableWidth),
        @"y": @((CGRectGetMinY(frame) - CGRectGetMinY(usableBounds)) / usableHeight),
        @"width": @(CGRectGetWidth(frame) / usableWidth),
        @"height": @(CGRectGetHeight(frame) / usableHeight),
    };
}

- (CGRect)frameFromNormalizedDescriptor:(NSDictionary<NSString *, id> *)descriptor
                           fallbackSize:(CGSize)fallbackSize {
    CGRect usableBounds = [self desktopUsableBounds];
    CGFloat usableWidth = CGRectGetWidth(usableBounds);
    CGFloat usableHeight = CGRectGetHeight(usableBounds);
    if (usableWidth <= 0 || usableHeight <= 0)
        return CGRectMake(0, 0, MAX(1, fallbackSize.width), MAX(1, fallbackSize.height));

    CGFloat normalizedWidth = [descriptor[@"width"] doubleValue];
    CGFloat normalizedHeight = [descriptor[@"height"] doubleValue];
    CGFloat width = normalizedWidth > 0 ? normalizedWidth * usableWidth : fallbackSize.width;
    CGFloat height = normalizedHeight > 0 ? normalizedHeight * usableHeight : fallbackSize.height;
    width = MIN(MAX(width, 1), usableWidth);
    height = MIN(MAX(height, 1), usableHeight);

    CGFloat normalizedX = [descriptor[@"x"] doubleValue];
    CGFloat normalizedY = [descriptor[@"y"] doubleValue];
    CGFloat originX = CGRectGetMinX(usableBounds) + normalizedX * usableWidth;
    CGFloat originY = CGRectGetMinY(usableBounds) + normalizedY * usableHeight;
    originX = MIN(MAX(originX, CGRectGetMinX(usableBounds)), CGRectGetMaxX(usableBounds) - width);
    originY = MIN(MAX(originY, CGRectGetMinY(usableBounds)), CGRectGetMaxY(usableBounds) - height);
    return CGRectIntegral(CGRectMake(originX, originY, width, height));
}

- (void)applySavedFrameDescriptor:(NSDictionary<NSString *, id> *)descriptor
                         toWindow:(ISHWorkspaceContainedWindowView *)windowView
                     fallbackSize:(CGSize)fallbackSize {
    if (![descriptor isKindOfClass:NSDictionary.class] || windowView == nil)
        return;
    CGRect frame = [self frameFromNormalizedDescriptor:descriptor fallbackSize:fallbackSize];
    windowView.frame = frame;
    windowView.preferredSize = frame.size;
    windowView.didApplyInitialFrame = YES;
    [self clampDesktopWindowToVisibleBounds:windowView];
}

- (NSDictionary<NSString *, NSNumber *> *)absoluteFrameDescriptorForFrame:(CGRect)frame {
    if (CGRectIsEmpty(frame))
        return nil;
    return @{
        @"originX": @(CGRectGetMinX(frame)),
        @"originY": @(CGRectGetMinY(frame)),
        @"width": @(CGRectGetWidth(frame)),
        @"height": @(CGRectGetHeight(frame)),
    };
}

- (void)applyAbsoluteFrameDescriptor:(NSDictionary<NSString *, id> *)descriptor toWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (![descriptor isKindOfClass:NSDictionary.class] || windowView == nil)
        return;
    CGRect frame = CGRectMake([descriptor[@"originX"] doubleValue],
                              [descriptor[@"originY"] doubleValue],
                              [descriptor[@"width"] doubleValue],
                              [descriptor[@"height"] doubleValue]);
    if (CGRectGetWidth(frame) <= 0 || CGRectGetHeight(frame) <= 0)
        return;
    windowView.frame = frame;
    windowView.preferredSize = frame.size;
    windowView.didApplyInitialFrame = YES;
    [self clampDesktopWindowToVisibleBounds:windowView];
}

- (void)applyInitialFrameIfNeededToDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView.didApplyInitialFrame || self.desktopSurfaceView.bounds.size.width <= 0 || self.desktopSurfaceView.bounds.size.height <= 0)
        return;
    windowView.frame = [self desktopFrameForWindowWithPreferredSize:windowView.preferredSize];
    windowView.didApplyInitialFrame = YES;
}

- (ISHWorkspaceContainedWindowView *)createDesktopWindowWithTitle:(NSString *)title
                                                    preferredSize:(CGSize)preferredSize
                                                 showsCloseButton:(BOOL)showsCloseButton {
    return [self createDesktopWindowWithTitle:title
                                preferredSize:preferredSize
                             showsCloseButton:showsCloseButton
                       appliesInitialPlacement:YES];
}

- (ISHWorkspaceContainedWindowView *)createDesktopWindowWithTitle:(NSString *)title
                                                    preferredSize:(CGSize)preferredSize
                                                 showsCloseButton:(BOOL)showsCloseButton
                                           appliesInitialPlacement:(BOOL)appliesInitialPlacement {
    // The Wayland Desktop holds no other window: one opened there (from its menu,
    // or by a program running in it) opens on the Desktop it was reached from.
    [self leaveWaylandDesktop];
    ISHWorkspaceContainedWindowView *windowView = [[ISHWorkspaceContainedWindowView alloc] initWithTitle:title
                                                                                         showsCloseButton:showsCloseButton];
    windowView.preferredSize = preferredSize;
    windowView.frame = CGRectIntegral(CGRectMake(0, 0,
                                                 MAX(1, preferredSize.width),
                                                 MAX(1, preferredSize.height)));
    [self.desktopSurfaceView addSubview:windowView];
    [self.desktopWindows addObject:windowView];
    windowView.workspaceDesktopIndex = self.activeDesktopIndex;
    // Opening a window changes the arrangement, so the Desktops applet's
    // saved/unsaved indicator has to hear about it. Only Desktop-level events
    // posted this before, which is why opening an applet left the Save icon
    // sitting on green.
    //
    // On the NEXT runloop turn, not now: this runs inside
    // createDesktopWindowWithTitle:, and every caller sets the thing that gives
    // the window its identity -- workspaceToolIdentifier, or the hosted terminal
    // -- only after that returns. Posting synchronously therefore describes a
    // window with no identity, the arrangement signature comes out unchanged,
    // and the icon stayed green anyway. That was the first version of this fix,
    // and it is why the Save icon still read "saved" after opening a Clock.
    __weak typeof(self) weakSelfForIndicator = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        [weakSelfForIndicator postDesktopsDidChange];
    });
    if (appliesInitialPlacement) {
        [self applyInitialFrameIfNeededToDesktopWindow:windowView];
        [self.desktopSurfaceView bringSubviewToFront:windowView];
    }
    __weak typeof(self) weakSelf = self;
    __weak typeof(windowView) weakWindowView = windowView;
    windowView.didBecomeFrontmostHandler = ^{
        typeof(self) strongSelf = weakSelf;
        typeof(windowView) strongWindowView = weakWindowView;
        if (strongSelf == nil || strongWindowView == nil)
            return;
        if (strongWindowView.hostedTerminalViewController != nil) {
            [strongWindowView.hostedTerminalViewController focusTerminal];
        } else {
            // Non-terminal applets (MotePad, ...) don't have a
            // hostedTerminalViewController to focus -- ask the window's own
            // content view controller instead, if it opts in. Without this,
            // cycling back to e.g. a MotePad window (via tap, Ctrl+Tab, or
            // Cmd+Arrow Desktop switching) left no first responder: no
            // cursor, no typing, until the user tapped inside it again.
            UIViewController *contentViewController = [strongSelf contentViewControllerForDesktopWindow:strongWindowView];
            if ([contentViewController conformsToProtocol:@protocol(WorkspaceFocusable)])
                [(id<WorkspaceFocusable>) contentViewController workspaceToolDidBecomeFrontmost];
            [strongSelf claimKeyboardFocusForTextScalableWindow:strongWindowView];
        }
        // A connected external display shows whatever window is frontmost, so
        // bringing a different capable window forward should move it there --
        // otherwise the display keeps showing a window the user has moved on
        // from, and merely focusing an already-open window (as opposed to
        // opening a new one) would never hand it over at all.
        [NSNotificationCenter.defaultCenter postNotificationName:ISHExternalDisplayContentDidBecomeAvailableNotification
                                                          object:strongWindowView];
        [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceWindowDidComeToFrontNotification
                                                          object:strongWindowView];
        [strongSelf refreshDockButtons];
    };
    return windowView;
}

// Depth-first search for the view that currently holds first-responder status
// inside a (sub)tree — used by the shared close path to hand keyboard focus back
// to the workspace before a window containing the responder is torn down.
UIView *ISHWorkspaceFindFirstResponder(UIView *view) {
    if (view.isFirstResponder)
        return view;
    for (UIView *subview in view.subviews) {
        UIView *responder = ISHWorkspaceFindFirstResponder(subview);
        if (responder != nil)
            return responder;
    }
    return nil;
}

- (void)attachViewController:(UIViewController *)viewController toDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if ([viewController isKindOfClass:WorkspaceThemedToolViewController.class]) {
        ((WorkspaceThemedToolViewController *) viewController).workspaceHostViewController = self;
    }
    // Once a controller is embedded inside a workspace window, the contained window's frame is the
    // authoritative size. Clearing preferredContentSize avoids UIKit reusing the child's standalone
    // preferred size for the outer app window when the contained window is restored from fullscreen.
    viewController.preferredContentSize = CGSizeZero;
    [self addChildViewController:viewController];
    viewController.view.translatesAutoresizingMaskIntoConstraints = NO;
    [windowView.contentContainerView addSubview:viewController.view];
    [NSLayoutConstraint activateConstraints:@[
        [viewController.view.topAnchor constraintEqualToAnchor:windowView.contentContainerView.topAnchor],
        [viewController.view.leadingAnchor constraintEqualToAnchor:windowView.contentContainerView.leadingAnchor],
        [viewController.view.trailingAnchor constraintEqualToAnchor:windowView.contentContainerView.trailingAnchor],
        [viewController.view.bottomAnchor constraintEqualToAnchor:windowView.contentContainerView.bottomAnchor],
    ]];
    [viewController didMoveToParentViewController:self];

    __weak typeof(self) weakSelf = self;
    __weak typeof(viewController) weakViewController = viewController;
    __weak typeof(windowView) weakWindowView = windowView;
    windowView.closeHandler = ^{
        typeof(self) strongSelf = weakSelf;
        UIViewController *strongViewController = weakViewController;
        ISHWorkspaceContainedWindowView *strongWindowView = weakWindowView;
        if (strongSelf == nil || strongViewController == nil || strongWindowView == nil)
            return;
        // First-responder handoff: tearing down a window while one of its views (e.g.
        // MotePad's text view — the workspace's first text-input applet) is first
        // responder leaves the workspace with no responder, wedging keyboard input
        // until the user taps a terminal. Resign it before the teardown and afterwards
        // revive input the same way the tap-to-focus path does (focusTerminal on the
        // frontmost terminal window). Done here in the shared tool close path — every
        // close route (chrome ×, ⌘W, menu Quit) funnels through this handler, and any
        // future text-input applet gets the same protection for free.
        UIView *closingFirstResponder = ISHWorkspaceFindFirstResponder(strongWindowView);
        if (closingFirstResponder != nil)
            [closingFirstResponder resignFirstResponder];
        // A closed Wayland window ends its desktop now, not whenever its view
        // controller happens to be freed. (One handed to the full-screen view
        // was parked first, and has no session left to end.)
        if ([strongViewController isKindOfClass:DisplayViewController.class])
            [(DisplayViewController *) strongViewController endSession];
        [strongViewController willMoveToParentViewController:nil];
        [strongViewController.view removeFromSuperview];
        [strongViewController removeFromParentViewController];
        [strongSelf.desktopWindows removeObject:strongWindowView];
        [strongWindowView removeFromSuperview];
        [strongSelf refreshDockButtons];
        [strongSelf postDesktopsDidChange];   // closing one changes it too
        if (closingFirstResponder != nil)
            [[strongSelf frontmostDesktopTerminalWindow].hostedTerminalViewController focusTerminal];
    };
}

- (NSUUID *)persistentTerminalUUIDForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
    if (terminalViewController == nil)
        return nil;
    NSUUID *sessionUUID = terminalViewController.sessionTerminalUUID;
    if (sessionUUID != nil)
        return sessionUUID;
    return terminalViewController.terminal.uuid;
}

- (NSUUID *)displayedTerminalUUIDForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
    if (terminalViewController == nil)
        return nil;
    return terminalViewController.terminal.uuid;
}

- (NSString *)persistentTerminalRoleForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView.workspaceTerminalRole.length > 0)
        return windowView.workspaceTerminalRole;
    TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
    if (terminalViewController == nil)
        return nil;
    return ISHWorkspaceTerminalRoleForTerminal(terminalViewController.terminal);
}

- (ISHWorkspaceContainedWindowView *)openWorkspaceToolWindowWithIdentifier:(NSString *)toolIdentifier {
    // A second Wayland window would only be refused a session.
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier] && [self waylandDesktopWindow] != nil)
        return [self waylandDesktopWindow];
    // Global tools (Desktops/Launcher) are singletons shared by every Desktop — reuse the one
    // window instead of creating a second with its own separate state.
    if ([self isGlobalToolIdentifier:toolIdentifier]) {
        ISHWorkspaceContainedWindowView *existing = [self desktopWindowForToolIdentifier:toolIdentifier];
        if (existing != nil)
            return existing;
    }
    // The Music player is a window onto one shared playback engine (ISHAudioPlayerEngine.sharedEngine),
    // not independent state -- a second window wouldn't be a second player, just a second remote that
    // mirrors the first. Reuse whichever Music window is already open instead of spawning a duplicate
    // when another song is opened, summoning it to the current Desktop if it was hidden on another one
    // (same reveal behavior as openOrFocusWorkspaceToolIdentifier:).
    // The Browser likewise: a page opened from the File Manager or ws-browser
    // becomes a tab in the Browser already open. The Equalizer has one set of
    // settings to show, and so do Sound and Notifications.
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolAudioIdentifier] ||
            [toolIdentifier isEqualToString:ISHWorkspaceToolBrowserIdentifier] ||
            [toolIdentifier isEqualToString:ISHWorkspaceToolEqualizerIdentifier] ||
            [toolIdentifier isEqualToString:ISHWorkspaceToolSoundIdentifier] ||
            [toolIdentifier isEqualToString:ISHWorkspaceToolNotificationsIdentifier]) {
        ISHWorkspaceContainedWindowView *existing = [self desktopWindowForToolIdentifier:toolIdentifier];
        if (existing != nil) {
            existing.workspaceDesktopIndex = self.activeDesktopIndex;
            existing.hidden = NO;
            [self postDesktopsDidChange];   // same reason as openOrFocus
            return existing;
        }
    }
    UIViewController *viewController = ISHCreateWorkspaceToolViewController(toolIdentifier);
    if (viewController == nil)
        return nil;
    CGSize preferredSize = ISHWorkspacePreferredToolContentSize(toolIdentifier);
    viewController.preferredContentSize = preferredSize;
    BOOL workspacesTool = [toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier];
    // On iPad the Desktops applet is a pinned utility with its own persisted top-right placement.
    // On a phone that placement misbehaves (and the persist key is shared across idioms), so there
    // the Desktops applet opens like any other tool — normal cascade placement, same as Launcher.
    BOOL pinnedWorkspaces = workspacesTool && !ISHWorkspaceUsesPhoneLayout();
    // The Launcher (a global tool) persists its own frame like the dock, so it returns to exactly
    // where the user left it after a foreground transition instead of drifting to its open spot.
    BOOL launcherTool = [toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier];
    // Settings embeds its own navigation bar and gets a "Done" item there instead (see below),
    // so suppress the redundant chrome × that would otherwise sit right above that bar.
    BOOL settingsTool = [toolIdentifier isEqualToString:ISHWorkspaceToolSettingsIdentifier];
    ISHWorkspaceContainedWindowView *windowView =
        [self createDesktopWindowWithTitle:ISHWorkspaceToolTitle(toolIdentifier)
                             preferredSize:preferredSize
                          showsCloseButton:!settingsTool
                    appliesInitialPlacement:!pinnedWorkspaces];
    windowView.workspaceToolIdentifier = toolIdentifier;
    // Same double-tap-to-maximize convenience Terminal windows get (see
    // openDesktopTerminalWindowWithTitle:terminalViewController:), now on every tool
    // window. Safe even for the pinned Launcher/Desktops utilities: handleTitleBarDoubleTap:
    // only invokes frameDidChangeHandler (their autosave) when restoring back down, never
    // while zoomed, so their persisted "normal" position can't get clobbered by a zoom.
    windowView.titleBarDoubleTapZoomEnabled = YES;
    if ([self isGlobalToolIdentifier:toolIdentifier])
        windowView.workspaceDesktopIndex = 0;  // global singletons live on the first Desktop
    CGSize minimumSize = ISHWorkspaceMinimumToolContentSize(toolIdentifier);
    if (!CGSizeEqualToSize(minimumSize, CGSizeZero)) {
        windowView.resizable = YES;
        windowView.minimumSize = minimumSize;
    }
    windowView.maximumSize = ISHWorkspaceMaximumToolContentSize(toolIdentifier);
    if (pinnedWorkspaces) {
        __weak typeof(self) weakSelf = self;
        windowView.frameDidChangeHandler = ^{
            [weakSelf persistDefaultWorkspaceUtilityFrames];
        };
    }
    if (launcherTool) {
        __weak typeof(self) weakSelf = self;
        windowView.frameDidChangeHandler = ^{
            [weakSelf persistLauncherWindowFrame];
        };
    }
    [self attachViewController:viewController toDesktopWindow:windowView];
    if (settingsTool && [viewController isKindOfClass:UINavigationController.class]) {
        // Give the embedded Settings screen a real, labelled dismiss control in its own
        // navigation bar. AboutViewController's own buttons ("Workspace"/"Done") assume it was
        // presented modally or owns a scene, so they don't close a tool window; this routes
        // through the same teardown the chrome × uses.
        UIViewController *settingsRoot = ((UINavigationController *) viewController).viewControllers.firstObject;
        settingsRoot.navigationItem.leftBarButtonItem =
            [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                          target:self
                                                          action:@selector(dismissSettingsToolWindow:)];
        settingsRoot.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the settings window.", @"Accessibility hint for the Done button");
    }
    if (pinnedWorkspaces)
        [self applyInitialPlacementToWorkspacesWindow:windowView];
    if (launcherTool)
        [self applyInitialPlacementToLauncherWindow:windowView];
    if (workspacesTool)
        [self.desktopSurfaceView bringSubviewToFront:windowView];
    [self refreshDockButtons];
    return windowView;
}

// The content view controller isn't stored anywhere new -- it's already a
// child view controller of self (see attachViewController:toDesktopWindow:),
// so it's found the same way UIKit finds any child: by whose view lives
// inside the window's contentContainerView.
- (nullable UIViewController *)contentViewControllerForDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    for (UIViewController *child in self.childViewControllers) {
        if (child.view.superview == windowView.contentContainerView)
            return child;
    }
    return nil;
}

- (void)dismissSettingsToolWindow:(id)sender {
    (void) sender;
    ISHWorkspaceContainedWindowView *windowView =
        [self desktopWindowForToolIdentifier:ISHWorkspaceToolSettingsIdentifier];
    if (windowView.closeHandler != nil)
        windowView.closeHandler();
}

- (void)openDashboardWindow:(id)sender {
    if (self.dashboardWindow != nil) {
        [self leaveWaylandDesktop];
        self.dashboardWindow.hidden = NO;
        [self focusDesktopWindow:self.dashboardWindow];
    }
}

- (ISHWorkspaceContainedWindowView *)desktopWindowDisplayingTerminalUUID:(NSUUID *)terminalUUID {
    if (terminalUUID == nil)
        return nil;

    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        // Any tab; a match in a background tab is brought forward.
        ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
        if (tabs != nil) {
            if ([tabs selectTabShowingTerminalUUID:terminalUUID orSessionUUID:NO])
                return windowView;
            continue;
        }
        TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
        if (terminalViewController == nil)
            continue;
        if ([terminalViewController.terminal.uuid isEqual:terminalUUID])
            return windowView;
    }
    return nil;
}

- (ISHWorkspaceContainedWindowView *)desktopWindowForTerminalRole:(NSString *)terminalRole {
    if (terminalRole.length == 0)
        return nil;

    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView.hostedTerminalViewController == nil)
            continue;
        NSString *windowRole = [self persistentTerminalRoleForWindow:windowView];
        if ([windowRole isEqualToString:terminalRole])
            return windowView;
    }
    return nil;
}

- (ISHWorkspaceContainedWindowView *)frontmostDesktopTerminalWindow {
    for (UIView *view in [self.desktopSurfaceView.subviews reverseObjectEnumerator]) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView.hidden || windowView.hostedTerminalViewController == nil)
            continue;
        return windowView;
    }
    return nil;
}

- (ISHWorkspaceContainedWindowView *)desktopWindowForToolIdentifier:(NSString *)toolIdentifier {
    if (toolIdentifier.length == 0)
        return nil;

    for (UIView *view in [self.desktopSurfaceView.subviews reverseObjectEnumerator]) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        // Don't skip hidden windows: in the Desktop model a tool on another Desktop is hidden,
        // not closed, and is still "open" — skipping it makes openOrFocus spawn a duplicate.
        if ([windowView.workspaceToolIdentifier isEqualToString:toolIdentifier])
            return windowView;
    }
    return nil;
}

- (ISHWorkspaceContainedWindowView *)frontmostDesktopWindowExcludingDock {
    for (UIView *view in [self.desktopSurfaceView.subviews reverseObjectEnumerator]) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView.hidden)
            continue;
        return windowView;
    }
    return nil;
}

- (void)focusDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil)
        return;
    if (windowView.fillsDesktop)
        [self switchToDesktopIndex:windowView.workspaceDesktopIndex];
    else
        [self leaveWaylandDesktop];
    [self.desktopSurfaceView bringSubviewToFront:windowView];
    if (windowView.hostedTerminalViewController != nil)
        [windowView.hostedTerminalViewController focusTerminal];
    else
        [self claimKeyboardFocusForTextScalableWindow:windowView];
    // Not the frontmost handler, which would also hand a connected external
    // display over and take the keyboard for MotePad; just the news that this
    // window is in front now (a failed Wayland window retries on it).
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceWindowDidComeToFrontNotification
                                                      object:windowView];
    [self refreshDockButtons];
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer shouldReceiveTouch:(UITouch *)touch {
    // The desktop root menu only fires on the bare desktop, never on a window.
    if (gestureRecognizer.view == self.desktopSurfaceView)
        return touch.view == self.desktopSurfaceView || touch.view == self.desktopWallpaperView;
    return YES;
}

- (void)handleDesktopTap:(UITapGestureRecognizer *)recognizer {
    if (recognizer.state == UIGestureRecognizerStateEnded)
        [self becomeFirstResponder];
}

- (void)handleDesktopLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    // Modern-only: the root menu is part of the ctwm-style experience; Classic stays bare.
    if (!ISHWorkspaceUsesModernStyle())
        return;
    CGPoint point = [recognizer locationInView:self.desktopSurfaceView];
    [self presentDesktopRootMenuFromView:self.desktopSurfaceView sourceRect:CGRectMake(point.x, point.y, 1.0, 1.0)];
}

- (void)handleDesktopTwoFingerLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    if (!ISHWorkspaceUsesModernStyle())
        return;
    // Two fingers work anywhere, including on top of a window, so the menu is always
    // reachable even when windows cover the whole desktop.
    CGPoint point = [recognizer locationInView:self.desktopSurfaceView];
    [self presentDesktopRootMenuFromView:self.desktopSurfaceView sourceRect:CGRectMake(point.x, point.y, 1.0, 1.0)];
}

@end
