//
//  WorkspaceInternal.h
//  AOK-Workstation
//
//  What the Workspace's own files share and nothing else may use: the
//  controller's private interface, the tool identifiers, the window view's
//  interface, the tools' classes, and the helpers they call. Private to the
//  Workspace; WorkspaceViewController.h is the public face.
//

#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import "AboutNavigationController.h"
#import "TerminalViewController.h"
#import "WorkspaceViewController.h"

// These declarations came from WorkspaceViewController.m, where nothing checks
// that a nullability mark on one pointer is matched on the rest. Marking the
// others now would change what they mean; this keeps them as they were.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"

@class ISHWorkspaceContainedWindowView;
@class ISHWorkspaceTerminalTabsViewController;

@interface WorkspaceViewController () <UIGestureRecognizerDelegate>

@property (nonatomic, copy) NSString *initialToolIdentifier;
@property (nonatomic) BOOL didOpenInitialTool;
@property (nonatomic, strong) UIButton *modernMenuPip;
@property (nonatomic) BOOL didEnsureDefaultWorkspaceUtilities;
@property (nonatomic) BOOL didAskSessionResumeChoice;
// The arrangement signature as of the last Save, for the applet's saved/unsaved
// indicator. nil until this launch reads or writes a snapshot.
@property (nonatomic, copy) NSString *savedDesktopsSignature;
@property (nonatomic, strong) UIView *desktopSurfaceView;
@property (nonatomic, strong) UIImageView *desktopWallpaperView;
@property (nonatomic, copy) NSString *appliedWallpaperThemeIdentifier;
@property (nonatomic) CGSize appliedWallpaperImageSize;
@property (nonatomic, strong) NSMutableArray<UIView *> *desktopWindows;
@property (nonatomic) NSInteger activeDesktopIndex;
@property (nonatomic) NSInteger desktopCount;
@property (nonatomic, strong) NSMutableIndexSet *lockedDesktopIndices;
// A name per Desktop index, "" for one without a name of its own. Shifted with the
// Desktops like lockedDesktopIndices; trailing unnamed entries are dropped.
@property (nonatomic, strong) NSMutableArray<NSString *> *desktopNames;
@property (nonatomic, weak) UILabel *desktopIndicatorLabel;
@property (nonatomic) BOOL rootMenuSaveInProgress;
@property (nonatomic) NSInteger desktopWindowCascadeIndex;
@property (nonatomic, weak) ISHWorkspaceContainedWindowView *dashboardWindow;
@property (nonatomic, weak) ISHWorkspaceContainedWindowView *dockWindow;
// The Layout Manager was open when the Wayland Desktop came up, and comes back
// when it is left.
@property (nonatomic) BOOL dashboardHiddenForWaylandDesktop;
// The Desktop last shown other than the Wayland Desktop: where windows opened
// from the Wayland Desktop go. Read it through -windowedDesktopIndex.
@property (nonatomic) NSInteger lastWindowedDesktopIndex;
@property (nonatomic) BOOL didEvaluateStartupMemoryWarning;
@property (nonatomic, strong) UIView *startupMemoryWarningOverlayView;
@property (nonatomic, strong) UISwitch *startupMemoryWarningDisableSwitch;
@property (nonatomic, strong) UIButton *dockUtilsButton;
@property (nonatomic, strong) UIButton *dockTerminalButton;
@property (nonatomic, strong) UIStackView *bodyStack;
@property (nonatomic, strong) UIView *windowCard;
@property (nonatomic, strong) UILabel *layoutManagerWorkspaceLabel;

- (void)removeDesktopAtIndex:(NSInteger)index;
- (NSString *)customNameForDesktopAtIndex:(NSInteger)index;
- (void)setName:(NSString *)name forDesktopAtIndex:(NSInteger)index;
- (void)workspaceActivationDidChange:(NSNotification *)notification;
- (void)workspaceDockFrameDidChange:(NSNotification *)notification;
- (void)workspaceWorkspacesFrameDidChange:(NSNotification *)notification;


// Called by the tools; defined in WorkspaceViewController.m with no declaration
// before they moved out.
- (void)applyWorkspaceWallpaperImage:(UIImage *)image;

- (NSString *)currentWorkspaceDisplayName;
- (NSDictionary<NSString *, id> *)desktopsLayoutDescriptor;
@end

// Defined in WorkspaceViewController+Terminals.m.
@interface WorkspaceViewController (Terminals)
- (nullable ISHWorkspaceContainedWindowView *)openTerminalWindowForArrangementDescriptor:(NSDictionary<NSString *, id> *)descriptor;
- (void)openTerminalHerePreferringConsole:(BOOL)preferConsole;
- (ISHWorkspaceContainedWindowView *)desktopWindowHostingTerminalUUID:(NSUUID *)terminalUUID;
- (TerminalViewController *)createDesktopTerminalViewController;
- (ISHWorkspaceContainedWindowView *)openDesktopTerminalWindowWithTitle:(NSString *)title terminalViewController:(TerminalViewController *)terminalViewController;
- (nullable ISHWorkspaceContainedWindowView *)openDesktopTerminalHerePreferringConsole:(BOOL)preferConsole reuseExisting:(BOOL)reuseExisting trackPrimaryRole:(BOOL)trackPrimaryRole;
- (nullable ISHWorkspaceTerminalTabsViewController *)terminalTabsForWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (NSArray<TerminalViewController *> *)terminalViewControllersInWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)openNewTerminalTabInWindow:(ISHWorkspaceContainedWindowView *)windowView;
@end

// Defined in WorkspaceViewController+Keyboard.m.
@interface WorkspaceViewController (Keyboard)
- (nullable UIResponder *)workspaceFirstResponder;
- (void)claimKeyboardFocusForTextScalableWindow:(ISHWorkspaceContainedWindowView *)windowView;
@end

// Defined in WorkspaceViewController+Desktops.m.
@interface WorkspaceViewController (Desktops)
- (void)handleDesktopSwitchSwipe:(UISwipeGestureRecognizer *)recognizer;
- (void)hotkeyPreviousDesktop:(UIKeyCommand *)command;
- (void)hotkeyNextDesktop:(UIKeyCommand *)command;
- (void)hotkeyCtrlOptPreviousDesktop:(UIKeyCommand *)command;
- (void)hotkeyCtrlOptNextDesktop:(UIKeyCommand *)command;
- (void)hotkeyGoToDesktop:(UIKeyCommand *)command;
- (void)switchToDesktopIndex:(NSInteger)index;
- (void)createNewDesktop;
- (BOOL)isDesktopLockedAtIndex:(NSInteger)index;
- (void)toggleDesktopLockAtIndex:(NSInteger)index;
- (NSString *)nameForDesktopAtIndex:(NSInteger)index;
- (BOOL)isGlobalToolIdentifier:(NSString *)toolIdentifier;
- (void)postDesktopsDidChange;
- (void)applyDesktopVisibility;
- (void)assignRestoredWindow:(ISHWorkspaceContainedWindowView *)windowView toDesktopFromDescriptor:(NSDictionary<NSString *, id> *)descriptor;
// The Wayland Desktop: a Desktop that is one Wayland window and nothing else, no
// frame, Dock or applet over it. At most one, as only one Wayland session runs.
- (nullable ISHWorkspaceContainedWindowView *)waylandDesktopWindow;
- (BOOL)showsWaylandDesktop;
- (NSInteger)windowedDesktopIndex;
- (void)leaveWaylandDesktop;
- (void)openWaylandDesktop;
- (void)moveWaylandDesktopToWindow;
- (nullable ISHWorkspaceContainedWindowView *)waylandWindowFillingDesktop:(BOOL)fillsDesktop atDesktopIndex:(NSInteger)index;
- (void)applyDesktopChromeVisibility;
- (void)hideDesktopToast;
- (void)showDesktopToastWithText:(NSString *)text holdFor:(NSTimeInterval)holdFor;
@end

// Defined in WorkspaceViewController+Windows.m.
@interface WorkspaceViewController (Windows)
- (void)attachViewController:(UIViewController *)viewController toDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)handleDesktopTap:(UITapGestureRecognizer *)recognizer;
- (void)handleDesktopLongPress:(UILongPressGestureRecognizer *)recognizer;
- (void)handleDesktopTwoFingerLongPress:(UILongPressGestureRecognizer *)recognizer;
- (CGRect)desktopUsableBounds;
- (void)clampDesktopWindowToVisibleBounds:(ISHWorkspaceContainedWindowView *)windowView;
- (void)applyInitialFrameIfNeededToDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (ISHWorkspaceContainedWindowView *)createDesktopWindowWithTitle:(NSString *)title preferredSize:(CGSize)preferredSize showsCloseButton:(BOOL)showsCloseButton;
- (NSDictionary<NSString *, NSNumber *> *)absoluteFrameDescriptorForFrame:(CGRect)frame;
- (void)applyAbsoluteFrameDescriptor:(NSDictionary<NSString *, id> *)descriptor toWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)openDashboardWindow:(id)sender;
- (ISHWorkspaceContainedWindowView *)desktopWindowForToolIdentifier:(NSString *)toolIdentifier;
- (void)focusDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)resizeDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView toSize:(CGSize)size animated:(BOOL)animated;
- (nullable UIViewController *)contentViewControllerForDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)pinDesktopWindowToBottomCenter:(ISHWorkspaceContainedWindowView *)windowView;
- (void)positionDesktopWindowAtTopRight:(ISHWorkspaceContainedWindowView *)windowView;
- (void)applySavedFrameDescriptor:(NSDictionary<NSString *, id> *)descriptor toWindow:(ISHWorkspaceContainedWindowView *)windowView fallbackSize:(CGSize)fallbackSize;
- (ISHWorkspaceContainedWindowView *)createDesktopWindowWithTitle:(NSString *)title preferredSize:(CGSize)preferredSize showsCloseButton:(BOOL)showsCloseButton appliesInitialPlacement:(BOOL)appliesInitialPlacement;
- (ISHWorkspaceContainedWindowView *)openWorkspaceToolWindowWithIdentifier:(NSString *)toolIdentifier;
- (ISHWorkspaceContainedWindowView *)desktopWindowForTerminalRole:(NSString *)terminalRole;
- (ISHWorkspaceContainedWindowView *)frontmostDesktopTerminalWindow;
- (ISHWorkspaceContainedWindowView *)frontmostDesktopWindowExcludingDock;
- (NSDictionary<NSString *, NSNumber *> *)normalizedFrameDescriptorForFrame:(CGRect)frame;
- (NSString *)persistentTerminalRoleForWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (ISHWorkspaceContainedWindowView *)desktopWindowDisplayingTerminalUUID:(NSUUID *)terminalUUID;
@end

// Defined in WorkspaceViewController+Menus.m.
@interface WorkspaceViewController (Menus)
- (UIButton *)makeModernMenuPip;
- (void)runLauncherShortcutWithCommand:(NSString *)command title:(NSString *)title;
- (void)presentAddLauncherOptionsFromView:(UIView *)sourceView path:(NSArray<NSNumber *> *)path;
- (void)presentEditLauncherShortcutAtPath:(NSArray<NSNumber *> *)path index:(NSUInteger)index;
- (void)autosizeLauncherWindowForItemCount:(NSUInteger)itemCount showsBackRow:(BOOL)showsBackRow;
- (void)presentDesktopRootMenuFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect;
@end

// Defined in WorkspaceViewController+Layout.m.
@interface WorkspaceViewController (Layout)
- (NSDictionary<NSString *, id> *)savedLayout:(NSArray<NSDictionary<NSString *, id> *> *)savedLayout toolDescriptorForIdentifier:(NSString *)toolIdentifier;
- (void)captureTerminalContentsThen:(dispatch_block_t)completion;
- (NSArray<NSDictionary<NSString *, id> *> *)workspaceSuspendLayoutDescriptors;
- (void)saveWorkspaceLayout:(id)sender;
- (void)restoreWorkspaceLayout:(id)sender;
- (NSArray<NSDictionary<NSString *, id> *> *)savedWorkspaceDesktops;
- (void)applyResumeWorkspaceLayout:(NSArray<NSDictionary<NSString *, id> *> *)layout;
- (NSString *)currentWorkspaceLayoutStorageIdentifier;
- (NSArray<NSDictionary<NSString *, id> *> *)savedWorkspaceLayoutForCurrentScene;
- (BOOL)workspaceDesktopsArrangementIsSaved;
- (void)saveWorkspaceDesktops;
- (void)restoreWorkspaceDesktops;
@end

// Defined in WorkspaceViewController+Dock.m.
@interface WorkspaceViewController (Dock)
- (UILabel *)workspaceLabelWithTextStyle:(UIFontTextStyle)textStyle monospaced:(BOOL)monospaced;
- (UIView *)workspaceCardWithContentStack:(UIStackView **)contentStackOut;
- (ISHWorkspaceContainedWindowView *)createDockWindow;
- (void)refreshWorkspaceStatus;
- (void)applyCompactSizingToOpenWorkspaceToolWindows;
- (void)ensureDefaultWorkspaceUtilitiesOpen;
- (void)ensureDefaultLLMChatWindowOpenIfNeeded;
- (void)persistDefaultWorkspaceUtilityFrames;
- (NSString *)persistentWorkspacesWindowFrameDefaultsKey;
- (void)applyInitialPlacementToWorkspacesWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)applyInitialPlacementToLauncherWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)persistLauncherWindowFrame;
- (void)restoreLauncherWindowPlacement;
- (void)persistDockWindowFrame;
- (NSString *)persistentDockWindowDescriptorDefaultsKey;
- (void)applyInitialPlacementToDockWindow:(ISHWorkspaceContainedWindowView *)windowView;
- (void)autosizeWorkspacesWindow;
- (void)refreshDockButtons;
- (void)presentUtilsDockActionsFromView:(UIView *)sourceView;
- (void)presentWorkspaceStyleChooserFromView:(UIView *)sourceView;
- (void)presentTerminalDockActionsFromView:(UIView *)sourceView;
- (UIButton *)workspaceActionButtonWithTitle:(NSString *)title selector:(SEL)selector;
@end

// Defined in WorkspaceViewController+Scenes.m.
@interface WorkspaceViewController (Scenes)
- (void)showWaylandFullScreen;
- (void)presentSceneActivationError:(NSError *)error;
- (void)openNewWorkspaceWindow:(id)sender;
- (void)closeHiddenWorkspaceWindows:(id)sender;
- (NSArray<UISceneSession *> *)hiddenWorkspaceSceneSessions API_AVAILABLE(ios(13.0));
- (void)openExistingTerminalHereWithUUID:(NSUUID *)terminalUUID;
- (void)focusSceneWithPersistentIdentifier:(NSString *)identifier;
- (void)closeSceneWithPersistentIdentifier:(NSString *)identifier title:(NSString *)title;
- (UISceneSession *)sceneSessionHostingTerminalUUID:(NSUUID *)terminalUUID API_AVAILABLE(ios(13.0));
- (BOOL)focusSceneSession:(UISceneSession *)sceneSession title:(NSString *)title API_AVAILABLE(ios(13.0));
@end

static NSString *const ISHWorkspaceToolClockIdentifier = @"clock";
static NSString *const ISHWorkspaceToolInfoIdentifier = @"info";
static NSString *const ISHWorkspaceToolMonitorIdentifier = @"monitor";
static NSString *const ISHWorkspaceToolNetworksIdentifier = @"networks";
static NSString *const ISHWorkspaceToolStatusIdentifier = @"status";
static NSString *const ISHWorkspaceToolWorkspacesIdentifier = @"workspaces";
static NSString *const ISHWorkspaceToolSessionsIdentifier = @"sessions";
static NSString *const ISHWorkspaceToolStorageIdentifier = @"storage";
static NSString *const ISHWorkspaceToolShortcutsIdentifier = @"shortcuts";
static NSString *const ISHWorkspaceToolBrowserIdentifier = @"browser";
static NSString *const ISHWorkspaceToolThemesIdentifier = @"themes";
static NSString *const ISHWorkspaceToolFilesystemsIdentifier = @"filesystems";
static NSString *const ISHWorkspaceToolSettingsIdentifier = @"settings";
static NSString *const ISHWorkspaceToolDiagnosticsIdentifier = @"diagnostics";
static NSString *const ISHWorkspaceToolLLMIdentifier = @"llm";
static NSString *const ISHWorkspaceToolLauncherIdentifier = @"launcher";
static NSString *const ISHWorkspaceToolAudioIdentifier = @"audio";
static NSString *const ISHWorkspaceToolEqualizerIdentifier = @"equalizer";
static NSString *const ISHWorkspaceToolSoundIdentifier = @"sound";
static NSString *const ISHWorkspaceToolNotificationsIdentifier = @"notifications";
static NSString *const ISHWorkspaceToolMotePadIdentifier = @"motepad";
static NSString *const ISHWorkspaceToolFileManagerIdentifier = @"filemanager";
static NSString *const ISHWorkspaceToolMarkdownViewerIdentifier = @"markdown";
static NSString *const ISHWorkspaceToolImageViewerIdentifier = @"imageviewer";
static NSString *const ISHWorkspaceToolVideoPlayerIdentifier = @"videoplayer";
static NSString *const ISHWorkspaceToolTranscodeIdentifier = @"transcode";
static NSString *const ISHWorkspaceToolDisplayIdentifier = @"display";

@interface ISHWorkspaceContainedWindowView : UIView <UIGestureRecognizerDelegate>

@property (nonatomic) CGSize preferredSize;
// The frame this window had before a layout clamp shrank/moved it to fit a smaller
// desktop surface (rotation to portrait, or the portrait-sized snapshot layout pass iOS
// runs when the app is backgrounded). CGRectNull when no restore is pending. Cleared by
// any deliberate frame change (drag, resize, programmatic placement via preferredSize).
@property (nonatomic) CGRect frameBeforeBoundsClamp;
@property (nonatomic) BOOL didApplyInitialFrame;
@property (nonatomic) BOOL draggable;
@property (nonatomic) BOOL resizable;
@property (nonatomic, strong) UIView *titleBarView;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UIButton *closeButton;
@property (nonatomic, strong) UIButton *utilityButton;
@property (nonatomic, strong) UIView *contentContainerView;
@property (nonatomic, strong) UIView *panelView;
@property (nonatomic, strong) UIView *resizeHandleView;
@property (nonatomic, strong) NSLayoutConstraint *resizeHandleTopConstraint;
@property (nonatomic, strong) NSLayoutConstraint *resizeHandleBottomConstraint;
@property (nonatomic, strong) NSLayoutConstraint *resizeHandleTrailingConstraint;
@property (nonatomic, strong) NSLayoutConstraint *resizeHandleLeadingConstraint;
@property (nonatomic, copy, nullable) dispatch_block_t closeHandler;
@property (nonatomic, copy, nullable) dispatch_block_t utilityHandler;
@property (nonatomic, copy, nullable) dispatch_block_t didBecomeFrontmostHandler;
@property (nonatomic, copy, nullable) dispatch_block_t frameDidChangeHandler;
@property (nonatomic, weak) TerminalViewController *hostedTerminalViewController;
@property (nonatomic) NSInteger workspaceDesktopIndex;
@property (nonatomic, copy) NSString *workspaceToolIdentifier;
@property (nonatomic, copy) NSString *workspaceTerminalRole;
// For /proc/ish/applets: a number no other window this run has had, and when
// the window was made (CACurrentMediaTime, so the age is monotonic).
@property (nonatomic, readonly) NSUInteger workspaceWindowSerial;
@property (nonatomic, readonly) CFTimeInterval workspaceOpenedAt;
@property (nonatomic) BOOL pinnedToBottomCenter;
- (void)bringWindowToFront;
@property (nonatomic) BOOL resizeHandleAtTopRight;
@property (nonatomic) BOOL titleBarDoubleTapZoomEnabled;
@property (nonatomic) BOOL zoomedToFullscreen;
@property (nonatomic) CGRect restoreFrameBeforeZoom;
// The window is its whole Desktop (the Wayland Desktop): the size of the desktop
// surface, with no title bar, border, corners or shadow, and nothing to drag.
@property (nonatomic) BOOL fillsDesktop;
@property (nonatomic, strong) NSLayoutConstraint *titleBarHeightConstraint;
@property (nonatomic) CGSize minimumSize;
@property (nonatomic) CGSize maximumSize;

- (instancetype)initWithTitle:(NSString *)title showsCloseButton:(BOOL)showsCloseButton;
- (void)setUtilityButtonTitle:(nullable NSString *)title handler:(nullable dispatch_block_t)handler;
- (void)applyWorkspaceChromeTheme:(NSDictionary<NSString *, UIColor *> *)theme active:(BOOL)active;
- (void)applyModernWorkspaceChromeTheme:(NSDictionary<NSString *, UIColor *> *)theme active:(BOOL)active;

@end

// WorkspaceThemedToolViewController's @interface now lives in
// WorkspaceViewController.h so applets defined in their own translation unit
// (e.g. WorkspaceFileManager.m) can subclass it.

@interface WorkspaceClockToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceInfoToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceMonitorToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceNetworksToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceStatusToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceWorkspacesToolViewController : WorkspaceThemedToolViewController
@end


@interface WorkspaceSessionsToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceStorageToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceShortcutsToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceLauncherToolViewController : WorkspaceThemedToolViewController <UITableViewDataSource, UITableViewDelegate, UITableViewDragDelegate, UITableViewDropDelegate, UIDropInteractionDelegate, WorkspaceStatefulTool>
- (CGSize)launcherContentSizeForDisplayedLevel;
@end

@interface WorkspaceBrowserToolViewController : WorkspaceThemedToolViewController <UITextFieldDelegate, WKNavigationDelegate, WKUIDelegate, WorkspaceStatefulTool, WorkspaceTextScalable, WorkspaceFileOpenable>
@end

@interface WorkspaceThemesToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceEqualizerToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceAudioPlayerToolViewController : WorkspaceThemedToolViewController
@end

@interface WorkspaceMotePadToolViewController : WorkspaceThemedToolViewController
@end

// Settings in a Workspace window; see its branch in the factory below.
@interface WorkspaceSettingsNavigationController : AboutNavigationController <WorkspaceTextScalable>
@end

// A Workspace Terminal window's content: its terminals as tabs. The window's
// hostedTerminalViewController is always the selected tab, so everything that
// works on "the window's terminal" (focus, text size, Snippets, the dock) works
// on the tab showing. The strip of tab buttons shows only with two or more.
// Tab 0's role is the window's own (workspaceTerminalRole: Session Shell,
// System Console or a plain Terminal); a tab opened later is a plain Terminal.
@interface ISHWorkspaceTerminalTabsViewController : UIViewController
@property (nonatomic, weak) ISHWorkspaceContainedWindowView *windowView;
// Opens a new tab in this window (a new shell).
@property (nonatomic, copy) void (^newTabHandler)(void);
@property (nonatomic, readonly) NSArray<TerminalViewController *> *tabs;
@property (nonatomic, readonly) NSInteger selectedIndex;
- (void)addTab:(TerminalViewController *)tab role:(nullable NSString *)role select:(BOOL)select;
- (void)selectTabAtIndex:(NSInteger)index;
// Ends that tab's shell and removes it; closing the last closes the window.
- (void)closeTab:(TerminalViewController *)tab;
- (void)disposeAllSessions;
// The role a tab is saved and restored with.
- (NSString *)roleForTab:(TerminalViewController *)tab;
// After a restore: the tabs in their saved order, with their roles.
- (void)arrangeTabs:(NSArray<TerminalViewController *> *)tabs roles:(NSArray<NSString *> *)roles selectedIndex:(NSInteger)selectedIndex;
- (BOOL)selectTabShowingTerminalUUID:(NSUUID *)terminalUUID orSessionUUID:(BOOL)orSession;
@end

// A self-contained gauge that draws either a ring (default) or a horizontal bar, switching
// live when the workspace gauge-style preference changes. Used by the status applets.
@interface WorkspaceGaugeView : UIView
@property (nonatomic) double progress;
@property (nonatomic) BOOL compact;
@property (nonatomic, copy, nullable) NSString *valueText;
@property (nonatomic, strong, nullable) UIColor *fillColor;
@property (nonatomic, strong, nullable) UIColor *trackColor;
@property (nonatomic, strong, nullable) UIColor *valueColor;
@end

// Methods of WorkspaceThemedToolViewController that the tools use, defined
// with the rest of the class in WorkspaceToolBase.m.
@interface WorkspaceThemedToolViewController ()
- (UIStackView *)workspaceTileHeaderRowWithIcon:(NSString *)symbolName caption:(NSString *)caption trailingLabel:(UILabel * __strong *)trailingLabel;
- (UIView *)workspaceStatTileWithIcon:(NSString *)symbolName caption:(NSString *)caption valueLabel:(UILabel * __strong *)valueLabel;
- (UIView *)workspaceGaugeTileWithIcon:(NSString *)symbolName caption:(NSString *)caption subtitleLabel:(UILabel * __strong *)subtitleLabel gauge:(WorkspaceGaugeView * __strong *)gauge;
- (void)workspaceThemeDidChange:(NSNotification *)notification;
@end

// What ISHWorkspaceLauncherMutateAtPath runs on one level of the shortcut tree.
typedef void (^ISHWorkspaceLauncherMutationBlock)(NSMutableArray<NSDictionary<NSString *, id> *> *level);

// Helpers the tools call, each defined in one of the Workspace's files. Hidden, so
// a call or an address in another file is reached directly and not
// through the GOT: the same code as when they were static.
#pragma GCC visibility push(hidden)
// The live Workspace, or nil; defined in WorkspaceViewController.m.
extern __weak WorkspaceViewController *ISHWorkspaceActiveController;
BOOL ISHWorkspaceUsesPhoneLayout(void);
NSString *ISHWorkspaceNetworkSummaryText(void);
CGFloat ISHWorkspaceCurrentDensity(void);
NSString *ISHInitialWindowTitle(void);
CGSize ISHWorkspaceMonitorContentSizeForTextScale(CGFloat textScale);
CGSize ISHWorkspacePreferredToolContentSize(NSString *toolIdentifier);
void ISHWorkspaceResizeWindowForTextScale(WorkspaceThemedToolViewController *viewController, CGSize defaultSize,
                                          CGSize previousSize, CGSize size, CGSize *autosizedSize);
ISHWorkspaceContainedWindowView *ISHWorkspaceWindowContainingResponder(UIResponder *responder);
CGSize ISHWorkspaceInfoContentSizeForTextScale(CGFloat textScale);
UIColor *ISHWorkspaceThemeColorAdjustedForContrast(UIColor *color, UIColor *background, CGFloat minimumContrast);
uint64_t ISHWorkspacePhysicalMemoryBytes(void);
CGFloat ISHWorkspaceThemeFontSize(UIFontTextStyle textStyle);
CGFloat ISHWorkspaceThemeRelativeLuminance(UIColor *color);
UIScene *ISHWorkspaceConnectedSceneForSession(UISceneSession *session) API_AVAILABLE(ios(13.0));
BOOL ISHWorkspaceHiddenSessionIsForgotten(UISceneSession *session) API_AVAILABLE(ios(13.0));
NSString *ISHWorkspaceNameForSession(UISceneSession *session) API_AVAILABLE(ios(13.0));
UIViewController *ISHWorkspaceRootViewControllerForScene(UIScene *scene) API_AVAILABLE(ios(13.0));
NSString *ISHWorkspaceSceneRoleDescription(UISceneSession *session) API_AVAILABLE(ios(13.0));
NSArray<UISceneSession *> *ISHWorkspaceSortedSceneSessions(void) API_AVAILABLE(ios(13.0));
NSString *ISHWorkspaceTerminalDisplayName(Terminal *terminal);
void ISHWorkspaceThemeDrawLinearGradient(CGContextRef context,
                                         CGRect rect,
                                         UIColor *startColor,
                                         UIColor *endColor);
UIColor *ISHWorkspaceThemeOnSurfaceColor(UIColor *fill, CGFloat minimumContrast);
UIColor *ISHWorkspaceThemeWashOverColor(UIColor *wash, CGFloat alpha, UIColor *base);
UIViewController *ISHWorkspaceTopViewController(UIViewController *viewController);
BOOL ISHWorkspaceUsesModernStyle(void);
BOOL ISHWorkspaceSupportsSceneWindows(void);
CGFloat ISHWorkspaceToolScaledFontSize(WorkspaceThemedToolViewController *tool, CGFloat size);
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherArrayAtPath(NSArray<NSNumber *> *path);
CGSize ISHWorkspaceLauncherContentSizeAtTextScale(NSUInteger itemRowCount, BOOL showsBackRow, CGFloat textScale);
void ISHWorkspaceLauncherMutateAtPath(NSArray<NSNumber *> *path, ISHWorkspaceLauncherMutationBlock block);
void ISHWorkspaceLauncherMoveShortcut(NSArray<NSNumber *> *sourcePath, NSUInteger sourceIndex,
                                       NSArray<NSNumber *> *destinationPath, NSUInteger destinationIndex);
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherShortcuts(void);
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceShortcutChildren(NSDictionary<NSString *, id> *shortcut);
BOOL ISHWorkspaceShortcutIsGroup(NSDictionary<NSString *, id> *shortcut);
NSArray<NSDictionary<NSString *, NSString *> *> *ISHWorkspaceBuiltInThemeChoices(void);
NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *ISHWorkspaceBuiltInThemePalette(NSString *identifier);
NSString *ISHWorkspaceCurrentThemeIdentifier(void);
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceCustomThemeRecords(void);
UIImage *ISHWorkspaceThemeArtworkImage(NSString *identifier,
                                       NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette,
                                       CGSize size,
                                       BOOL wallpaper);
UIColor *ISHWorkspaceThemeBlendColors(UIColor *foreground, UIColor *background);
UIColor *ISHWorkspaceThemeColorFromDescriptor(NSDictionary<NSString *, NSNumber *> *descriptor);
CGFloat ISHWorkspaceThemeContrastRatio(UIColor *first, UIColor *second);
NSDictionary<NSString *, UIColor *> *ISHWorkspaceThemeDescriptorFromEditablePalette(NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette);
NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *ISHWorkspaceThemeEditablePaletteForIdentifier(NSString *identifier);
BOOL ISHWorkspaceThemeIdentifierIsValid(NSString *identifier);
NSDictionary<NSString *, id> *ISHWorkspaceThemeRecordForIdentifier(NSString *identifier);
BOOL ISHWorkspaceUsesRingGauges(void);
NSString *ISHWorkspaceTitleForTerminalRole(NSString *terminalRole, Terminal *terminal);
NSArray<NSString *> *ISHWorkspaceOpenableToolIdentifiers(void);
NSDictionary<NSString *, UIColor *> *ISHWorkspaceThemeDescriptor(void);
UIView *ISHWorkspaceFindFirstResponder(UIView *view);
CGSize ISHWorkspaceWorkspacesContentSize(NSUInteger count);
NSString *ISHWorkspaceTerminalRoleForTerminal(Terminal *terminal);
void ISHWorkspaceTrimDesktopNames(NSMutableArray<NSString *> *names);
#pragma GCC visibility pop

// Every file includes all of these and uses some; the rest are not compiled
// into it.
#pragma clang diagnostic ignored "-Wunused-function"

// Constants, classes and small helpers the tools share, moved here whole: a
// file that uses one compiles it just as WorkspaceViewController.m did.

static CGFloat ISHWorkspaceDensityValue(CGFloat compact, CGFloat roomy) {
    return compact + ((roomy - compact) * ISHWorkspaceCurrentDensity());
}

static NSString *const ISHWorkspaceGaugeStyleDidChangeNotification = @"ISHWorkspaceGaugeStyleDidChange";

static NSUInteger ISHWorkspacePhysicalMemoryMarketedGB(void) {
    const uint64_t oneGB = 1000ull * 1000ull * 1000ull;
    return (NSUInteger) ((ISHWorkspacePhysicalMemoryBytes() + oneGB - 1) / oneGB);
}

static BOOL ISHWorkspaceDeviceHasLowMemoryForWorkspace(void) {
    return ISHWorkspacePhysicalMemoryMarketedGB() < 4;
}

static NSString *const ISHWorkspaceDesktopsDidChangeNotification = @"ISHWorkspaceDesktopsDidChange";

// The Music player is a fixed-width "device": the window hugs it horizontally
// (locked, non-resizable) and only grows/shrinks vertically. Width = the device
// body width plus a thin margin on each side.
static CGFloat ISHWorkspaceAudioDeviceWidth(void) {
    return ISHWorkspaceUsesPhoneLayout() ? 240.0 : 200.0;
}

static NSString *const ISHWorkspaceLauncherShortcutsDidChangeNotification = @"ISHWorkspaceLauncherShortcutsDidChangeNotification";

// The Launcher's row heights, which its window size is computed from (see
// ISHWorkspaceLauncherContentSizeAtTextScale).
static CGFloat ISHWorkspaceLauncherRowHeight(CGFloat textScale) {
    return ceil((ISHWorkspaceUsesPhoneLayout() ? 34.0 : 38.0) * textScale);
}

static CGFloat ISHWorkspaceLauncherBackRowHeight(CGFloat textScale) {
    return ceil((ISHWorkspaceUsesPhoneLayout() ? 28.0 : 30.0) * textScale);
}

static NSString *const ISHWorkspaceToolThemePreferenceKey = @"ISHWorkspaceToolTheme";

static NSString *const ISHWorkspaceCustomThemesDefaultsKey = @"ISHWorkspaceCustomThemes";

static NSString *const ISHWorkspaceToolDensityPreferenceKey = @"ISHWorkspaceToolDensity";

static NSString *const ISHWorkspaceGaugeStylePreferenceKey = @"ISHWorkspaceGaugeStyle";

static NSString *const ISHWorkspaceToolThemeDidChangeNotification = @"ISHWorkspaceToolThemeDidChange";

static NSString *const ISHWorkspaceToolThemeGraphiteIdentifier = @"graphite";

// The theme a workspace uses when nobody has chosen one.
//
// Graphite rather than Aurora since 555: Aurora's light background under the
// launcher applet's own text did not carry enough contrast to read, and it is
// the one surface a new user meets first. A theme that has been CHOSEN is
// stored and is never touched by this; only "no preference yet" resolves here.
static NSString *const ISHWorkspaceToolThemeDefaultIdentifier = ISHWorkspaceToolThemeGraphiteIdentifier;

static const CGFloat ISHWorkspaceWindowTitleBarHeight = 24.0;

static CGRect ISHWorkspaceRectWithRoundedOriginPreservingSize(CGRect frame) {
    frame.origin.x = round(frame.origin.x);
    frame.origin.y = round(frame.origin.y);
    return frame;
}

static NSString *const ISHWorkspaceTerminalRoleGeneric = @"terminal";

// The monospaced detail text views (-workspaceThemeTextView), before any
// per-window text scale.
static CGFloat ISHWorkspaceThemeTextViewFontSize(void) {
    return ISHWorkspaceDensityValue(ISHWorkspaceUsesPhoneLayout() ? 8.5 : 9.5,
                                    ISHWorkspaceUsesPhoneLayout() ? 11.0 : 12.0);
}

// Safari's zoom levels. Relative steps suit an applet with several text sizes
// (a Markdown heading and its body grow together) better than the terminal's
// one point at a time.
static const CGFloat ISHWorkspaceTextScaleSteps[] = {0.5, 0.75, 0.85, 1.0, 1.15, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0};
static const size_t ISHWorkspaceTextScaleStepCount = sizeof(ISHWorkspaceTextScaleSteps) / sizeof(ISHWorkspaceTextScaleSteps[0]);

static CGFloat ISHWorkspaceClampedTextScale(CGFloat scale) {
    if (!(scale > 0))
        return 1.0;
    return MAX(ISHWorkspaceTextScaleSteps[0],
               MIN(ISHWorkspaceTextScaleSteps[ISHWorkspaceTextScaleStepCount - 1], scale));
}

// The next step above (`step` > 0) or below (`step` < 0) `current`. A current
// value between two steps -- restored from an older layout, say -- moves to the
// nearer step in the direction asked.
static CGFloat ISHWorkspaceSteppedTextScale(CGFloat current, NSInteger step) {
    current = ISHWorkspaceClampedTextScale(current);
    if (step > 0) {
        for (size_t i = 0; i < ISHWorkspaceTextScaleStepCount; i++)
            if (ISHWorkspaceTextScaleSteps[i] > current + 0.001)
                return ISHWorkspaceTextScaleSteps[i];
        return ISHWorkspaceTextScaleSteps[ISHWorkspaceTextScaleStepCount - 1];
    }
    if (step < 0) {
        for (size_t i = ISHWorkspaceTextScaleStepCount; i > 0; i--)
            if (ISHWorkspaceTextScaleSteps[i - 1] < current - 0.001)
                return ISHWorkspaceTextScaleSteps[i - 1];
        return ISHWorkspaceTextScaleSteps[0];
    }
    return 1.0;
}

static NSString *const ISHWorkspaceForgottenHiddenSessionsDefaultsKey = @"ISHWorkspaceForgottenHiddenSessions";

static NSString *const ISHWorkspacePersistentWorkspacesWindowFrameDefaultsKey = @"ISHWorkspacePersistentWorkspacesWindowFrame";

static NSString *const ISHWorkspaceLegacyPersistentWorkspacesWindowFrameDefaultsKeyPrefix = @"ISHWorkspacePersistentWorkspacesWindowFrame";

static NSString *const ISHWorkspacePersistentDockWindowDescriptorDefaultsKey = @"ISHWorkspacePersistentDockWindowDescriptor";

static NSString *const ISHWorkspacePersistentLauncherWindowFrameDefaultsKey = @"ISHWorkspacePersistentLauncherWindowFrame";

static NSString *const ISHWorkspaceDockFrameDidChangeNotification = @"ISHWorkspaceDockFrameDidChange";

static NSString *const ISHWorkspaceWorkspacesFrameDidChangeNotification = @"ISHWorkspaceWorkspacesFrameDidChange";

static NSString *const ISHWorkspaceTerminalRoleSessionShell = @"session-shell";

static NSString *const ISHWorkspaceTerminalRoleSystemConsole = @"system-console";

static CGSize ISHWorkspacePreferredDockContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(188, 56);
    return CGSizeMake(220, 64);
}

static CGSize ISHWorkspaceMinimumDockContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(156, 48);
    return CGSizeMake(180, 56);
}

static CGSize ISHWorkspaceMaximumDockContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(240, 88);
    return CGSizeMake(320, 104);
}

// The size an applet's window should have with its text at `textScale`: Info's and Monitor's grow
// with the text, and every other applet's is its preferred size whatever the scale. Anything that
// sizes a window back to "its" size has to ask this, not ISHWorkspacePreferredToolContentSize, or
// it undoes the growth and adjustsFontSizeToFitWidth shrinks the larger text back again.
// At 1.0 it is the preferred size exactly: the scaled width rounds up, and a fractional Monitor
// width would otherwise move the compact-sizing threshold by a fraction of a point.
static CGSize ISHWorkspacePreferredToolContentSizeForTextScale(NSString *toolIdentifier, CGFloat textScale) {
    if (fabs(textScale - 1.0) < 0.001)
        return ISHWorkspacePreferredToolContentSize(toolIdentifier);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolInfoIdentifier])
        return ISHWorkspaceInfoContentSizeForTextScale(textScale);
    if ([toolIdentifier isEqualToString:ISHWorkspaceToolMonitorIdentifier])
        return ISHWorkspaceMonitorContentSizeForTextScale(textScale);
    return ISHWorkspacePreferredToolContentSize(toolIdentifier);
}

// The Desktops themselves -- how many there were and which was showing.
//
// Window descriptors carry a desktopIndex, and assignRestoredWindow: grows the
// count to fit one, so a Desktop with something on it came back by accident of
// its contents. An EMPTY Desktop had nothing to grow it and was simply lost,
// and the Desktop you were looking at was never restored at all.
static NSString *const ISHWorkspaceSavedLayoutKindDesktops = @"desktops";

static CGSize ISHWorkspacePreferredTerminalContentSize(void) {
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(372, 288);
    return CGSizeMake(900, 620);
}

#pragma clang diagnostic pop
