//
//  DiagnosticsViewController.m
//  AOK-Workstation
//
//  The Diagnostics page: the launch and crash report, with Share and
//  Refresh, standalone or in a Workspace tool window.
//

#import "AboutViewController.h"
#import "AppDelegate.h"
#import "CurrentRoot.h"
#import "AppGroup.h"
#import "Diagnostics.h"
#import "UserPreferences.h"
#import "iOSFS.h"
#import "UIApplication+OpenURL.h"
#import "NSObject+SaneKVO.h"
#import "SceneDelegate.h"
#import "Terminal.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "MarkdownRenderer.h"
#import "LLMChatInternal.h"
#import "LicencesViewController.h"
#import "TipJarViewController.h"
#if __has_include("libiSH_AOKApp-Swift.h")
#import "libiSH_AOKApp-Swift.h" // AOKFoundationModelsBridge (Swift, iOS 26+ FoundationModels wrapper)
#endif
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <copyfile.h>
#include <fts.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <errno.h>
#include "kernel/init.h" // run_guest_command_capture (guest-shell tool)
#import "AboutPages.h"

NSString *const kPreferenceOpenDiagnosticsOnLaunchKey = @"openDiagnosticsOnLaunch";

// The report's point size at text scale 1.0. In a Workspace window it follows
// the window's text size (Cmd+= / Cmd+-).
static const CGFloat kDiagnosticsFontSize = 12;

// How close to the end counts as "at the end", for deciding whether to follow
// the tail. One line of the monospaced 12pt font, near enough; it grows with
// the font.
static const CGFloat kDiagnosticsBottomSlack = 16;

@interface DiagnosticsViewController () <WorkspaceTextScaledPage>
// Set when the workspace embeds this in its own window, which already draws a
// title bar saying "Diagnostics". Without it the pane shows that word twice,
// stacked.
@property (nonatomic) BOOL embeddedInWorkspaceWindow;
@end

@implementation DiagnosticsViewController {
    UITextView *_textView;
    BOOL _everLoaded;         // the first load starts at the top; later ones do not
    CGFloat _reportFontSize;  // kDiagnosticsFontSize at the window's text scale
}

- (void)viewDidLoad {
    [super viewDidLoad];
    if (!self.embeddedInWorkspaceWindow)
        self.title = NSLocalizedString(@"Diagnostics", @"Diagnostics screen title");
    if (@available(iOS 13.0, *)) {
        self.view.backgroundColor = UIColor.systemBackgroundColor;
    } else {
        self.view.backgroundColor = UIColor.whiteColor;
    }

    _textView = [[UITextView alloc] initWithFrame:self.view.bounds];
    _textView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _textView.editable = NO;
    _textView.alwaysBounceVertical = YES;
    if (@available(iOS 13.0, *)) {
        _textView.backgroundColor = UIColor.systemBackgroundColor;
        _textView.textColor = UIColor.labelColor;
    } else {
        _textView.backgroundColor = UIColor.whiteColor;
        _textView.textColor = UIColor.blackColor;
    }
    [self applyReportFont];
    [self.view addSubview:_textView];

    UIBarButtonItem *exportButton = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemAction
                                                                                  target:self
                                                                                  action:@selector(exportDiagnostics:)];
    exportButton.accessibilityLabel = NSLocalizedString(@"Export", @"Accessibility label for the export diagnostics button");
    exportButton.accessibilityHint = NSLocalizedString(@"Shares the diagnostics report.", @"Accessibility hint for the export diagnostics button");
    UIBarButtonItem *refreshButton = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh
                                                                                   target:self
                                                                                   action:@selector(refreshDiagnostics:)];
    refreshButton.accessibilityLabel = NSLocalizedString(@"Refresh", @"Accessibility label for the refresh diagnostics button");
    refreshButton.accessibilityHint = NSLocalizedString(@"Reloads the diagnostics report.", @"Accessibility hint for the refresh diagnostics button");
    self.navigationItem.rightBarButtonItems = @[exportButton, refreshButton];

    // DELIBERATELY NOT observing ISHDiagnosticsStoreDidUpdateNotification.
    //
    // The store posts it for every breadcrumb, so an open pane would rebuild
    // itself while it is being read -- and reassigning a text view's `.text`
    // drops any selection the reader has made. Someone highlighting a few lines
    // to copy them lost the highlight to the next guest process exit, which for
    // a screen whose whole purpose is getting the log to somebody else is worse
    // than showing figures a minute old. Refreshing is the Refresh button's job
    // and nothing else's; the report is a snapshot, and it says when it was
    // taken. See rebuildReport.
    [self refreshDiagnostics:nil];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    // No refresh here either. viewDidLoad has already taken the snapshot, and
    // this controller is created fresh every time the screen is opened -- from
    // the Settings row, from the workspace tool, from the launch-diagnostics
    // preference -- so there is no path where a reappearance is showing an
    // empty pane. What it CAN be is a reappearance while the pane is open and
    // selected, and replacing the text there would drop the selection for no
    // new information.
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    // Cleared once it has done its job, and that is deliberate.
    //
    // This is a one-shot: "open Diagnostics on the NEXT launch", not "always
    // open Diagnostics". Without the disarm it is a trap, because the launch
    // override wins over every other root controller -- so if it cannot be
    // cleared from inside the app, the app opens into Diagnostics forever and
    // the only way out is the Settings app successfully writing the key.
    // That happened: it was switched off in Settings and the preference on disk
    // stayed true, so every launch still landed here.
    //
    // I removed this once, reasoning that a Settings SWITCH should stay where
    // it is put. The reasoning was fine; the premise was wrong. The report that
    // prompted it -- "I set it and got the shell" -- was the app CRASHING in
    // willFinishLaunching, which runs before the scene connects, so Diagnostics
    // never got its turn and the disarm was never involved. The Settings title
    // now says "Next Launch", so the one-shot is stated rather than surprising.
    if ([NSUserDefaults.standardUserDefaults boolForKey:kPreferenceOpenDiagnosticsOnLaunchKey]) {
        [NSUserDefaults.standardUserDefaults setBool:NO forKey:kPreferenceOpenDiagnosticsOnLaunchKey];
        // Straight to disk. The Settings app and AOK-Workstation are different
        // processes sharing this domain, and the stuck state above is what a
        // lost write looks like from the outside.
        [NSUserDefaults.standardUserDefaults synchronize];
    }
}

// The Refresh button. The ONLY thing that replaces the text after the first
// load; see the comment in viewDidLoad for why nothing else may.
- (void)refreshDiagnostics:(id)sender {
    [self rebuildReport];
}

// Whether the reader is looking at the end of the report, which is where the
// interesting part is: the sections are ordered summary-first and Recent
// Breadcrumbs last.
- (BOOL)textViewIsAtBottom {
    CGFloat insetBottom = 0;
    if (@available(iOS 11.0, *))
        insetBottom = _textView.adjustedContentInset.bottom;
    else
        insetBottom = _textView.contentInset.bottom;
    CGFloat maxOffset = _textView.contentSize.height - _textView.bounds.size.height + insetBottom;
    if (maxOffset <= 0)
        return YES;   // it all fits; there is nowhere else to be
    return _textView.contentOffset.y >= maxOffset - kDiagnosticsBottomSlack * _reportFontSize / kDiagnosticsFontSize;
}

// Take a snapshot of the report and show it, without moving the reader.
//
// Only ever called for the initial load and for the Refresh button. It used to
// run on every store update -- one per breadcrumb, i.e. per guest process exit
// and per keystroke -- and did `setContentOffset:CGPointZero` afterwards, so the
// pane snapped to the top faster than a finger could drag it. Reported from
// Discord twice over: first that it could not be scrolled down at all, then that
// the periodic rebuild was dropping copy/paste selections mid-copy. Both are the
// same root cause, replacing the text under someone who is reading it, and the
// answer to both is to do it only when asked.
//
// The offset is still preserved rather than reset, because a manual Refresh
// means "show me the latest", not "take me back to the top".
- (void)rebuildReport {
    NSString *report = [ISHDiagnosticsStore diagnosticsReport] ?: @"";
    if (_everLoaded && [report isEqualToString:_textView.text]) {
        // Identical: re-laying it out would cost a relayout and, on a text view
        // being read, a visible flicker, for no new information.
        return;
    }

    BOOL follow = _everLoaded && [self textViewIsAtBottom];
    CGPoint offset = _textView.contentOffset;

    _textView.text = report;
    [_textView layoutIfNeeded];   // so contentSize below describes the NEW text

    CGFloat insetBottom = 0;
    if (@available(iOS 11.0, *))
        insetBottom = _textView.adjustedContentInset.bottom;
    else
        insetBottom = _textView.contentInset.bottom;
    CGFloat maxOffset = _textView.contentSize.height - _textView.bounds.size.height + insetBottom;
    if (maxOffset < 0)
        maxOffset = 0;

    if (!_everLoaded) {
        // The first look starts at the summary, which names the app, the device
        // and the OS -- the part someone reporting a problem is asked for.
        offset = CGPointZero;
        if (@available(iOS 11.0, *))
            offset.y = -_textView.adjustedContentInset.top;
    } else if (follow) {
        // Reading the end when Refresh was pressed: stay on the end, which has
        // grown. Anchoring to the old offset instead would silently slide the
        // newest lines out from under someone who pressed Refresh precisely to
        // see them.
        offset.y = maxOffset;
    } else if (offset.y > maxOffset) {
        // The report shrank under them (the breadcrumb ring wraps at 200, the
        // exits ring at 32), so the old offset is past the end now.
        offset.y = maxOffset;
    }
    [_textView setContentOffset:offset animated:NO];
    _everLoaded = YES;
}

// The report's font, at the text size of the Workspace window showing it.
- (void)applyReportFont {
    _reportFontSize = ISHWorkspaceScaledPointSize(kDiagnosticsFontSize, ISHWorkspaceTextScaleForViewController(self));
    if (@available(iOS 13.0, *)) {
        _textView.font = [UIFont monospacedSystemFontOfSize:_reportFontSize weight:UIFontWeightRegular];
    } else {
        _textView.font = [UIFont fontWithName:@"Menlo-Regular" size:_reportFontSize] ?: [UIFont systemFontOfSize:_reportFontSize];
    }
}

// Cmd+= / Cmd+- in a Workspace window. Only the font changes; the text is not
// replaced, so a selection survives (viewDidLoad says why that matters here).
// The reader stays where they were: on the end if they were following it,
// otherwise on the line that was at the top, which the new size moves.
- (void)workspaceTextScaleDidChange {
    if (!_everLoaded) {
        [self applyReportFont];
        return;
    }
    BOOL follow = [self textViewIsAtBottom];
    CGFloat insetTop = _textView.adjustedContentInset.top;
    UITextPosition *top = [_textView closestPositionToPoint:CGPointMake(_textView.textContainerInset.left + 1,
                                                                        _textView.contentOffset.y + insetTop)];
    NSInteger topIndex = top != nil ? [_textView offsetFromPosition:_textView.beginningOfDocument toPosition:top] : 0;

    [self applyReportFont];
    [_textView layoutIfNeeded];   // so contentSize and the caret below describe the NEW size

    CGFloat maxOffset = _textView.contentSize.height - _textView.bounds.size.height + _textView.adjustedContentInset.bottom;
    CGPoint offset = _textView.contentOffset;
    if (follow) {
        offset.y = maxOffset;
    } else {
        UITextPosition *position = [_textView positionFromPosition:_textView.beginningOfDocument offset:topIndex];
        if (position != nil)
            offset.y = CGRectGetMinY([_textView caretRectForPosition:position]) - _textView.textContainerInset.top - insetTop;
        offset.y = MIN(offset.y, maxOffset);
    }
    offset.y = MAX(offset.y, -insetTop);
    [_textView setContentOffset:offset animated:NO];
}

- (void)exportDiagnostics:(id)sender {
    NSError *error = nil;
    NSURL *bundleURL = [ISHDiagnosticsStore prepareExportBundle:&error];
    if (bundleURL == nil) {
        [self presentError:error title:NSLocalizedString(@"Export failed", @"Diagnostics export error alert title")];
        return;
    }

    UIActivityViewController *activityViewController =
        [[UIActivityViewController alloc] initWithActivityItems:@[bundleURL] applicationActivities:nil];
    UIPopoverPresentationController *popover = activityViewController.popoverPresentationController;
    if (popover != nil) {
        popover.barButtonItem = sender;
    }
    [self presentViewController:activityViewController animated:YES completion:nil];
}

@end

// The same screen for a workspace tool window, wrapped in its own navigation
// controller.
//
// A workspace tool gets a navigation bar only if the factory hands one back --
// the window chrome draws a title bar with a close button and (in Modern) the
// root menu, and nothing else. Diagnostics was returned bare, so its
// navigationItem.rightBarButtonItems -- Share and Refresh -- had nowhere to
// render, and in Workspace mode the screen had no way to export at all.
// Reported from Discord alongside the scrolling: the Share sheet is how people
// get the log off the device to read it.
//
// Filesystems and Settings already solved this the same way, for the same
// reason; see their comments in ISHWorkspaceViewControllerForToolIdentifier.
// The bar's title is suppressed (see embeddedInWorkspaceWindow) because the
// window's own title bar already says "Diagnostics". The navigation controller
// is the Workspace's own class, which carries the window's text size
// (Cmd+= / Cmd+-) to the report.
UIViewController *ISHCreateDiagnosticsNavigationController(void) {
    DiagnosticsViewController *diagnostics = [DiagnosticsViewController new];
    diagnostics.embeddedInWorkspaceWindow = YES;
    return [[WorkspaceToolNavigationController alloc] initWithRootViewController:diagnostics];
}
