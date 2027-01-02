//
//  TerminalViewControllerInternal.h
//  AOK-Workstation
//
//  What TerminalViewController's own files share: its class extension, and
//  the methods each of its categories defines.
//

#import "TerminalViewController.h"
#import "ArrowBarButton.h"
#import "BarButton.h"
#import "SmallKeyboardKeyRow.h"
#import "ShellFileBrowser.h"
#import "Snippets.h"
#import "TerminalView.h"

@interface TerminalViewController () <UIGestureRecognizerDelegate, UITextFieldDelegate, ISHShellFileBrowserDelegate, ISHSnippetsDelegate>

@property (weak, nonatomic) IBOutlet TerminalView *termView;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *bottomConstraint;

@property (weak, nonatomic) IBOutlet UIButton *tabKey;
@property (weak, nonatomic) IBOutlet UIButton *controlKey;
@property (weak, nonatomic) IBOutlet UIButton *escapeKey;
@property (weak, nonatomic) IBOutlet ArrowBarButton *arrowKey;
@property (strong, nonatomic) IBOutletCollection(id) NSArray *barButtons;
@property (strong, nonatomic) IBOutletCollection(id) NSArray *barControls;

@property (weak, nonatomic) IBOutlet UIInputView *barView;
@property (weak, nonatomic) IBOutlet UIStackView *bar;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barTop;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barBottom;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barLeading;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barTrailing;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barButtonWidth;
@property (weak, nonatomic) IBOutlet NSLayoutConstraint *barHeight;
@property (weak, nonatomic) IBOutlet UIView *settingsBadge;

@property (weak, nonatomic) IBOutlet UIButton *infoButton;
@property (strong, nonatomic) UIButton *workspaceButton;
@property (strong, nonatomic) UIButton *saveSessionButton;
@property (weak, nonatomic) UIAlertController *saveProgressHUD;
// The alert raised by a terminal load failure, so a terminal that comes back
// on its own can take its own complaint down again.
@property (weak, nonatomic) UIAlertController *loadFailureAlert;
@property (nonatomic) BOOL awaitingSessionChoice;
// Set when the resume was asked to CONSUME the image it came from. Acted on
// only after the restore has actually produced a session -- see
// -_bootAfterSessionChoice.
@property (nonatomic, copy) NSString *pendingResumeImageToDelete;
@property (nonatomic) BOOL saveSessionInProgress;
@property (strong, nonatomic) UIButton *terminalSwitcherButton;
@property (strong, nonatomic) BarButton *dotKey;
@property (strong, nonatomic) BarButton *slashKey;
@property (strong, nonatomic) BarButton *dashKey;
@property (strong, nonatomic) BarButton *colonKey;
@property (strong, nonatomic) BarButton *bangKey;
@property (strong, nonatomic) BarButton *pipeKey;
// The accessory bar's keys (#609): the built-in ones by id, kept here because
// they are off the bar whenever the list leaves them out; what is on it now, in
// order, with whether each is shown on a narrow bar; the custom ones; and the
// two spacers the centre keys sit between.
@property (strong, nonatomic) NSDictionary<NSString *, UIView *> *toolbarBuiltinKeys;
@property (strong, nonatomic) NSArray<UIView *> *toolbarPlacedKeys;
@property (strong, nonatomic) NSArray<NSNumber *> *toolbarPlacedKeyShownWhenNarrow;
@property (strong, nonatomic) NSArray<BarButton *> *toolbarCustomKeys;
@property (strong, nonatomic) UIView *toolbarLeftSpacer;
@property (strong, nonatomic) UIView *toolbarRightSpacer;
@property (weak, nonatomic) IBOutlet UIButton *pasteButton;
@property (weak, nonatomic) IBOutlet UIButton *hideKeyboardButton;
@property (strong, nonatomic) UIButton *floatingWorkspaceButton;
@property (strong, nonatomic) UIButton *floatingSettingsButton;
@property (strong, nonatomic) UIButton *floatingTerminalSwitcherButton;
@property (strong, nonatomic) UIView *floatingSettingsBadge;
@property (strong, nonatomic) NSLayoutConstraint *floatingSettingsBottomConstraint;
@property (strong, nonatomic) UIVisualEffectView *findBar;
@property (strong, nonatomic) UITextField *findField;
@property (strong, nonatomic) UILabel *findCountLabel;
@property (strong, nonatomic) UIButton *findPreviousButton;
@property (strong, nonatomic) UIButton *findNextButton;
@property (strong, nonatomic) UIButton *findCloseButton;
@property (nonatomic) BOOL findBarVisible;
@property (strong, nonatomic) UIView *terminalStartupOverlay;
@property (strong, nonatomic) UIActivityIndicatorView *terminalStartupSpinner;
@property (strong, nonatomic) UILabel *terminalStartupLabel;
@property (copy, nonatomic) NSString *sessionFailureTitle;
@property (copy, nonatomic) NSString *sessionFailureMessage;
@property (copy, nonatomic) NSString *sessionFailureOverlayText;

@property int sessionPid;
@property (nonatomic) Terminal *sessionTerminal;
// This window's session came back from an image rather than being started.
// Decides which terminal the window then shows -- see -startNewSession.
@property (nonatomic) BOOL sessionWasRestored;
@property (nonatomic) BOOL sessionStartInProgress;
@property (nonatomic) NSTimeInterval sessionStartedAt;
@property (nonatomic) NSInteger consecutiveQuickSessionExits;
@property BOOL ignoreKeyboardMotion;
// Between a UIKeyboardWillChangeFrame and its UIKeyboardDidChangeFrame, and a key-row
// change waiting for that to end -- see -_updateAccessoryBar.
@property (nonatomic) BOOL keyboardInMotion;
@property (nonatomic) CFTimeInterval keyboardMotionStartedAt;
@property (nonatomic) BOOL accessoryBarChangePending;
@property (nonatomic) BOOL accessoryBarChangeScheduled;
@property (nonatomic) BOOL accessoryBarRetryScheduled;
@property (nonatomic) CFTimeInterval accessoryBarChangePendingSince;
// The key row as a plain subview of this view, while UIKit must not host it
// (a hardware keyboard is attached) -- see -_updateAccessoryBar. Non-nil
// exactly while it is installed here.
@property (nonatomic) NSArray<NSLayoutConstraint *> *selfHostedKeyRowConstraints;
@property (nonatomic) BOOL barViewTranslatesAutoresizingMask;
// The key row on iPadOS's small floating keyboard, in two lines.
@property (strong, nonatomic) ISHSmallKeyboardKeyRow *smallKeyboardKeyRow;
@property (nonatomic) BOOL keyRowInTwoLines;
@property (strong, nonatomic) UIStackView *centerKeyLine;
@property (nonatomic) CGFloat ordinaryBarHeight;
@property (nonatomic) CGFloat ordinaryBarSpacing;
@property (strong, nonatomic) NSLayoutConstraint *ordinaryBarBottom;
@property (nonatomic) BOOL keepClearOfKeyRowScheduled;
@property (nonatomic) BOOL hasExternalKeyboard;
// For the bottom padding (-_idleBottomPadding): whether an on-screen keyboard
// was covering the bottom of the view at the last keyboard notification, and
// the inset that notification worked out when one was not.
@property (nonatomic) BOOL softwareKeyboardCoversBottom;
@property (nonatomic) BOOL haveBottomInsetWithoutKeyboard;
@property (nonatomic) CGFloat bottomInsetWithoutKeyboard;
@property (nonatomic) BOOL didApplyDeferredSafeAreaUpdate;
// See -_installWindowingControlsProbe.
@property (strong, nonatomic) UIView *windowingControlsProbe;
@property (nonatomic) CGFloat windowingControlsProbeTop;

@end

// Defined in TerminalViewController.m, used by its categories.
static const CGFloat kSmallKeyRowKeyHeight = 34;
static const CGFloat kSmallKeyRowPadding = 6;
static const CGFloat kSmallKeyRowSpacing = 4;
static const CGFloat kSmallKeyRowHeight = 2 * kSmallKeyRowKeyHeight + 3 * kSmallKeyRowPadding;

@interface TerminalViewController ()
- (Terminal *)currentConsoleTerminal;
- (BOOL)isConsoleTerminal:(Terminal *)terminal;
- (NSString *)consoleDisplayName;
- (void)_showTerminalStartupFailureOverlayWithText:(NSString *)text;
- (void)_updateFloatingSettingsButtonVisibility;
- (void)_keepClearOfExtraKeys;
- (void)_updateStyleFromPreferences:(BOOL)animated;
- (IBAction)showSnippets:(id)sender;
@end

// TerminalViewController+FindBar.m
@interface TerminalViewController (FindBar)
- (UIButton *)_findBarButtonWithSymbol:(NSString *)symbolName fallback:(NSString *)fallback action:(SEL)action accessibilityLabel:(NSString *)label accessibilityHint:(NSString *)hint;
- (void)_installFindBar;
- (void)_updateFindCount:(NSInteger)matches ordinal:(NSInteger)ordinal;
- (void)showFindBar:(id)sender;
- (void)hideFindBar:(id)sender;
- (void)_findFieldDidChange:(UITextField *)field;
- (void)findNext:(id)sender;
- (void)findPrevious:(id)sender;
- (void)_updateFindBarStyle;
- (BOOL)textFieldShouldReturn:(UITextField *)textField;
@end

// TerminalViewController+SessionMenu.m
@interface TerminalViewController (SessionMenu)
- (void)_installSaveSessionButton;
- (void)showSessionMenu:(UILongPressGestureRecognizer *)recognizer;
- (void)presentSessionMenuFromView:(UIView *)sourceView;
- (void)saveSessionFromKeyCommand:(__unused id)sender;
- (void)_scheduleSaveProgressHUD;
// `next` may be nil. Not annotated here: one annotation in this header makes
// clang ask for one on every pointer in it (-Wnullability-completeness).
- (void)_dismissSaveProgressHUDThen:(void (^)(void))next;
- (void)saveSessionFromBar:(__unused id)sender;
- (void)flashSaveSessionConfirmation;
@end

// TerminalViewController+ToolbarKeys.m
@interface TerminalViewController (ToolbarKeys)
- (BarButton *)_makeCenterKeyWithTitle:(NSString *)title action:(SEL)action;
- (void)_installSnippetsGesture;
- (void)_pasteKeyLongPressed:(UILongPressGestureRecognizer *)gesture;
- (void)_installCenterKeys;
- (BarButton *)_makeCustomToolbarKey:(NSDictionary *)item;
- (IBAction)pressCustomKey:(UIButton *)sender;
- (void)_applyToolbarKeys;
- (void)_setKeyRowInTwoLines:(BOOL)twoLines;
- (void)_updateCenterKeyVisibility;
- (void)_installTerminalSwitcherGestureOnView:(UIView *)view;
- (void)resizeBar;
- (CGFloat)_barButtonWidthFitting:(CGFloat)wanted horizontalPadding:(CGFloat)horizontal;
- (void)setBarHorizontalPadding:(CGFloat)horizontal verticalPadding:(CGFloat)vertical buttonWidth:(CGFloat)buttonWidth;
- (IBAction)pressEscape:(id)sender;
- (IBAction)pressTab:(id)sender;
- (IBAction)pressPeriod:(id)sender;
- (IBAction)pressSlash:(id)sender;
- (IBAction)pressDash:(id)sender;
- (IBAction)pressColon:(id)sender;
- (IBAction)pressBang:(id)sender;
- (IBAction)pressPipe:(id)sender;
- (void)pressKey:(NSString *)key;
- (IBAction)pressControl:(id)sender;
- (IBAction)pressArrow:(ArrowBarButton *)sender;
@end

// TerminalViewController+Sessions.m
@interface TerminalViewController (Sessions)
- (intptr_t)startSession;
- (void)processExited:(NSNotification *)notif;
- (void)showMessage:(NSString *)message subtitle:(NSString *)subtitle;
- (void)_reestablishTerminalGeometry;
@end

// TerminalViewController+Layout.m
@interface TerminalViewController (Layout)
- (BOOL)_keyRowHiddenByPreference;
- (BOOL)_hardwareKeyboardAttached;
- (UIInputView *)_wantedAccessoryBar;
- (void)_smallKeyboardChanged;
- (void)_updateAccessoryBar;
- (void)_scheduleAccessoryBarChange;
- (void)_applyPendingAccessoryBarChange;
- (void)_setTerminalAccessoryView:(UIInputView *)view;
- (BOOL)_selfHostedKeyRowWanted;
- (void)_updateSelfHostedKeyRow;
- (void)_removeSelfHostedKeyRow;
- (BOOL)_keyRowSelfHosted;
- (void)_scheduleKeepClearOfKeyRow;
- (void)_updateStyleAnimated;
- (UIStatusBarStyle)preferredStatusBarStyle;
- (BOOL)prefersStatusBarHidden;
- (CGFloat)_externalKeyboardBottomInset;
- (void)_applyScreenPadding;
- (CGFloat)_idleBottomPadding;
- (void)_updateSafeAreaCompensation;
- (void)_bottomPaddingPreferenceChanged;
- (void)viewSafeAreaInsetsDidChange;
- (void)_installWindowingControlsProbe;
- (void)viewDidLayoutSubviews;
- (void)viewWillTransitionToSize:(CGSize)size withTransitionCoordinator:(id<UIViewControllerTransitionCoordinator>)coordinator;
- (void)keyboardDidSomething:(NSNotification *)notification;
- (void)hardwareKeyboardDidChange:(NSNotification *)notification;
@end

// TerminalViewController+Switcher.m
@interface TerminalViewController (Switcher)
- (NSString *)terminalDisplayName:(Terminal *)terminal;
- (IBAction)showTerminalSwitcherFromButton:(id)sender;
- (void)showTerminalSwitcher:(UILongPressGestureRecognizer *)recognizer;
- (void)presentTerminalSwitcherFromView:(UIView *)sourceView;
@end
