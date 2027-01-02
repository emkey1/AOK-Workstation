//
//  AboutViewController.m
//  iSH
//
//  Created by Theodore Dubois on 9/23/18.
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


UINavigationController *ISHCreateAboutNavigationController(BOOL recoveryMode, BOOL startInDiagnostics) {
    UINavigationController *navigationController = [[UIStoryboard storyboardWithName:@"About" bundle:nil] instantiateInitialViewController];
    AboutViewController *aboutViewController = (AboutViewController *) navigationController.topViewController;
    aboutViewController.recoveryMode = recoveryMode;
    aboutViewController.startInDiagnostics = startInDiagnostics;
    return navigationController;
}

UIViewController *ISHCreateDiagnosticsViewController(void) {
    return [DiagnosticsViewController new];
}

UIViewController *ISHCreateToolbarKeysViewController(void) {
    return [ISHToolbarKeysViewController new];
}

UIViewController *ISHCreateDesktopSetupViewController(void) {
    return [ISHDesktopSetupViewController new];
}


@interface AboutViewController () <WorkspaceTextScaledPage>
@property (weak, nonatomic) IBOutlet UITableViewCell *capsLockMappingCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *keyboardToolbarCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *themeCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *initialWindowCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *diagnosticsCell;
@property (weak, nonatomic) IBOutlet UISwitch *disableDimmingSwitch;
@property (weak, nonatomic) IBOutlet UISwitch *keepKeyboardHiddenSwitch;
@property (weak, nonatomic) IBOutlet UISwitch *enableMulticoreSwitch;
@property (weak, nonatomic) IBOutlet UISwitch *enableHLESwitch;
@property (weak, nonatomic) IBOutlet UISwitch *enableCryptoAccelSwitch;
@property (weak, nonatomic) IBOutlet UISwitch *enablePixAccelSwitch;
@property (weak, nonatomic) IBOutlet UISwitch *enableExtraLockingSwitch;
@property (weak, nonatomic) IBOutlet UITextField *launchCommandField;
@property (weak, nonatomic) IBOutlet UITextField *bootCommandField;

@property (weak, nonatomic) IBOutlet UITableViewCell *sendFeedback;
@property (weak, nonatomic) IBOutlet UITableViewCell *openGithub;
@property (weak, nonatomic) IBOutlet UITableViewCell *openDiscord;
@property (weak, nonatomic) IBOutlet UITableViewCell *tipJarCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *privacyPolicyCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *legalCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *licencesCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *customDnsCell;

@property (weak, nonatomic) IBOutlet UITableViewCell *exportContainerCell;
@property (weak, nonatomic) IBOutlet UITableViewCell *resetMountsCell;

@property (weak, nonatomic) IBOutlet UILabel *versionLabel;

@property (nonatomic, strong) UISwitch *llmClientSwitch;
@property (nonatomic, strong) UISwitch *loginAsDefaultUserSwitch;
@property (nonatomic, strong) UISwitch *shortcutsRunCommandsSwitch;

@end


@implementation AboutViewController
{
    BOOL _didPresentInitialDiagnostics;
    // See -_guestSshdEnabled: the answer is a file in the booted root, so it
    // is read once per table reload rather than four times.
    BOOL _guestSshdEnabledCached;
    BOOL _guestSshdEnabledKnown;
    BOOL _guestSshdPasswordCached;
    BOOL _guestSshdPasswordKnown;
    __weak UIBarButtonItem *_modeButton;
    UIBarButtonItem *_doneButton;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    ISHSizeTableSectionTitlesOnMac(self.tableView);
    [self _updateUI];
    // Title and destination depend on which mode the window is currently in, and
    // the window isn't known until the view is in the hierarchy, so the title is
    // filled in by -_updateModeButton from -viewWillAppear: (GH #546).
    UIBarButtonItem *workspaceButton = [[UIBarButtonItem alloc] initWithTitle:NSLocalizedString(@"Workspace", @"Settings button that switches to the Workspace")
                                                                        style:UIBarButtonItemStylePlain
                                                                       target:self
                                                                       action:@selector(toggleWorkspaceMode:)];
    _modeButton = workspaceButton;
    if (self.recoveryMode) {
        self.navigationItem.title = NSLocalizedString(@"Recovery Mode", @"Settings title when launched in recovery mode");
        self.navigationItem.leftBarButtonItem = workspaceButton;
        self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:NSLocalizedString(@"Exit", @"Button that leaves recovery mode")
                                                                                  style:UIBarButtonItemStyleDone
                                                                                 target:self
                                                                                 action:@selector(exitRecovery:)];
    } else {
        // Done stays beside it. Replacing the storyboard's Done with this
        // button left a swipe down as the only way out, and on an iPhone in
        // landscape the sheet is full screen and cannot be swiped away
        // (TestFlight feedback on 564). -_updateModeButton drops Done again
        // where nothing presented Settings, as a Workspace tool window.
        _doneButton = self.navigationItem.rightBarButtonItem ?:
            [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                          target:self
                                                          action:@selector(dismiss:)];
        self.navigationItem.rightBarButtonItems = @[_doneButton, workspaceButton];
    }
    _versionLabel.text = [NSString stringWithFormat:NSLocalizedString(@"AOK-Workstation %@ (Build %@)", @"Settings version label; version, then build number"),
                          [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
                          [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleVersion"]];

    [UserPreferences.shared observe:@[@"capsLockMapping", @"fontSize", @"launchCommand", @"bootCommand", @"shouldLockSleepNanoseconds", @"keepKeyboardHiddenInMouseMode"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateUI];
        });
    }];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self _updateUI];
    [self _updateModeButton];
}

// The button switches to whichever mode you are NOT in, so it is labelled with
// its destination: "Workspace" from the shell, "Shell" from the Workspace. It
// used to always say "Workspace" and only ever go one way, which left no way
// back to the shell short of force-quitting the app (GH #546).
- (void)_updateModeButton {
    UIBarButtonItem *modeButton = _modeButton;
    if (modeButton == nil)
        return;
    // -viewWillAppear: can run before the view has a window (both when Settings
    // is presented modally and when the Workspace embeds it as a tool window),
    // and a nil window reads as "not the Workspace" -- which is why this is
    // refreshed again from -viewDidAppear:, where the window is attached. Fall
    // back to the app's own window so an early call still resolves the mode
    // rather than silently guessing "shell".
    UIWindow *window = self.view.window ?: ISHActivePresentationViewController().view.window;
    modeButton.title = ISHWindowIsShowingWorkspace(window) ? NSLocalizedString(@"Shell", @"Settings button that switches to the shell") : NSLocalizedString(@"Workspace", @"Settings button that switches to the Workspace");
    if (_doneButton != nil) {
        // Presented itself, not merely inside something presented: the
        // Workspace is presented over the shell, and its Settings window would
        // otherwise get a Done that dismissed the whole Workspace.
        UINavigationController *navigation = self.navigationController;
        BOOL presented = navigation != nil && navigation.presentingViewController.presentedViewController == navigation;
        self.navigationItem.rightBarButtonItems = presented ? @[_doneButton, modeButton] : @[modeButton];
    }
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    // The window is guaranteed attached by now; -viewWillAppear:'s attempt may
    // have had none to read.
    [self _updateModeButton];
    if (self.startInDiagnostics && !_didPresentInitialDiagnostics) {
        _didPresentInitialDiagnostics = YES;
        [self showDiagnostics:self.diagnosticsCell ?: self];
    }
    [self _explainAutomaticRecoveryIfNeeded];
}

// The launch guard turned Recovery Mode on (Diagnostics.h): say why, once,
// since nobody chose it.
- (void)_explainAutomaticRecoveryIfNeeded {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSInteger earlyEnds = [defaults integerForKey:ISHAutomaticRecoveryKey];
    if (!self.recoveryMode || earlyEnds <= 0 || self.presentedViewController != nil)
        return;
    [defaults removeObjectForKey:ISHAutomaticRecoveryKey];
    NSString *message = [NSString stringWithFormat:NSLocalizedString(@"AOK-Workstation closed before it finished starting the last %ld times it was opened. To break the loop, it started in Recovery Mode this time and did not start the filesystem.\n\nChange what is needed here, such as the filesystem or the launch command. Diagnostics shows how far the last launch got. Then tap Exit.", @"Alert after the app turned Recovery Mode on by itself; %ld is the number of launches that ended early"),
                         (long) earlyEnds];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Started in Recovery Mode", @"Alert title after the app turned Recovery Mode on by itself")
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Dismiss button")
                                              style:UIAlertActionStyleDefault
                                            handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (IBAction)dismiss:(id)sender {
    [self dismissViewControllerAnimated:self completion:nil];
}

- (void)exitRecovery:(id)sender {
    // The switch is what leaves recovery mode; it is read once, at launch, so
    // it takes a new launch to act on it. That used to be forced with exit(0)
    // on the next line. An app may not terminate itself (ISHPresentFinalScreen
    // says why), so this says what to do instead.
    [NSUserDefaults.standardUserDefaults setBool:NO forKey:@"recovery"];
    [NSUserDefaults.standardUserDefaults removeObjectForKey:ISHAutomaticRecoveryKey];
    ISHPresentFinalScreen(NSLocalizedString(@"Recovery Mode is off", @"Final screen title after leaving recovery mode"),
                          NSLocalizedString(@"Close AOK-Workstation and open it again to start normally.",
                                            @"Final screen message after leaving recovery mode"));
}

- (void)showDiagnostics:(id)sender {
    UIViewController *viewController = ISHCreateDiagnosticsViewController();
    [self.navigationController pushViewController:viewController animated:YES];
}

- (void)toggleWorkspaceMode:(id)sender {
    (void) sender;
    // Switch the current scene's root between the two modes, the same way
    // launch-at-startup picks one (SceneDelegate sets window.rootViewController).
    // Asking iPadOS to activate a *separate* scene instead opened split screen on
    // some iPads and failed outright on others (Stage Manager / M4). Swapping the
    // root sidesteps all of that, and the scene's state restoration still reports
    // a workspace scene because its root is one.
    UIWindow *window = self.view.window;
    if (window == nil) {
        // No window to swap the root of (Settings presented detached). Only the
        // forward direction has a sensible fallback here.
        if (!ISHWindowIsShowingWorkspace(window))
            [self presentViewController:ISHCreateWorkspaceNavigationControllerForTool(nil) animated:YES completion:nil];
        return;
    }
    if (ISHWindowIsShowingWorkspace(window))
        ISHWindowShowSessionShell(window);
    else
        ISHWindowShowWorkspace(window);
    [self _updateModeButton];
}

- (void)_updateUI:(NSNotification *)notification {
    [self _updateUI];
}

- (void)_updateUI {
    NSAssert(NSThread.isMainThread, @"This method needs to be called on the main thread");
    [self _forgetGuestSshdEnabled];
    self.disableDimmingSwitch.on = UserPreferences.shared.shouldDisableDimming;
    self.keepKeyboardHiddenSwitch.on = UserPreferences.shared.keepKeyboardHiddenInMouseMode;
    self.enableMulticoreSwitch.on = UserPreferences.shared.shouldEnableMulticore;
    self.enableHLESwitch.on = UserPreferences.shared.shouldEnableHLE;
    self.enableCryptoAccelSwitch.on = UserPreferences.shared.shouldEnableCryptoAccel;
    self.enablePixAccelSwitch.on = UserPreferences.shared.shouldEnablePixAccel;
    self.enableExtraLockingSwitch.on = UserPreferences.shared.shouldEnableExtraLocking;
    self.initialWindowCell.textLabel.text = NSLocalizedString(@"Startup Mode", @"Settings row label");
    self.initialWindowCell.detailTextLabel.text = [self _initialWindowTitle];
    self.launchCommandField.text = [UserPreferences.shared.launchCommand componentsJoinedByString:@" "];
    self.bootCommandField.text = [UserPreferences.shared.bootCommand componentsJoinedByString:@" "];
    self.customDnsCell.textLabel.text = NSLocalizedString(@"Custom DNS Servers", @"Settings row label");
    NSString *customDnsServers = [UserPreferences.shared.customDnsServers stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (UserPreferences.shared.shouldDisableResolvConfRewrite)
        self.customDnsCell.detailTextLabel.text = NSLocalizedString(@"Off (guest manages)", @"Custom DNS Servers value when resolv.conf is left alone");
    else
        self.customDnsCell.detailTextLabel.text = customDnsServers.length > 0 ? customDnsServers : NSLocalizedString(@"Automatic", @"Custom DNS Servers value when none are set");
    [self.tableView reloadData];
}

- (NSInteger)_visibleStoryboardSectionCount {
    return [super numberOfSectionsInTableView:self.tableView];
}

// Appended sections live past the storyboard's static ones, in a fixed order:
// user-account section, then LLM section, then Shortcuts section, then Other
// Filesystems, then Translated Code.
- (NSInteger)_userAccountSectionIndex {
    return [self _visibleStoryboardSectionCount];
}

- (NSInteger)_llmSectionIndex {
    return [self _visibleStoryboardSectionCount] + 1;
}

- (NSInteger)_shortcutsSectionIndex {
    return [self _visibleStoryboardSectionCount] + 2;
}

- (NSInteger)_foreignExecSectionIndex {
    return [self _visibleStoryboardSectionCount] + 3;
}

- (NSInteger)_jitCacheSectionIndex {
    return [self _visibleStoryboardSectionCount] + 4;
}

// Installing and choosing the Wayland display's desktop (GH #639).
- (NSInteger)_desktopSectionIndex {
    return [self _visibleStoryboardSectionCount] + 5;
}

// sshd. Its own switches only while a native root is booted (kernel/
// guest_sshd.h): on a distro root sshd comes from the distribution, and a switch
// that silently did nothing would be worse than no switch. The one for the host
// key is about every filesystem and always there, as the last row.
- (NSInteger)_sshdSectionIndex {
    return [self _visibleStoryboardSectionCount] + 6;
}

- (NSInteger)_sshdRowCount {
    if (![AppDelegate bootedRootIsNative])
        return 1;
    return [self _guestSshdEnabled] ? 4 : 2;
}

// Whether the booted root runs sshd is a file in that root, not a preference,
// so reading it costs a guest VFS call -- and the table asks four times per
// reload (sections, rows, the cell, the footer). Read once and remember until
// something could have changed it.
- (BOOL)_guestSshdEnabled {
    if (!_guestSshdEnabledKnown) {
        _guestSshdEnabledCached = [AppDelegate guestSshdEnabled];
        _guestSshdEnabledKnown = YES;
    }
    return _guestSshdEnabledCached;
}

- (void)_forgetGuestSshdEnabled {
    _guestSshdEnabledKnown = NO;
    _guestSshdPasswordKnown = NO;
}

// Password Login: a file in the booted root too, read once per reload.
- (BOOL)_guestSshdPasswordLogin {
    if (!_guestSshdPasswordKnown) {
        _guestSshdPasswordCached = [AppDelegate guestSshdPasswordLogin];
        _guestSshdPasswordKnown = YES;
    }
    return _guestSshdPasswordCached;
}

- (UITableViewCell *)_guestSshdPasswordCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Password Login", @"Settings switch label: lets the ssh server accept an account's password as well as keys");
    UISwitch *passwordSwitch = [UISwitch new];
    passwordSwitch.on = [self _guestSshdPasswordLogin];
    [passwordSwitch addTarget:self action:@selector(guestSshdPasswordChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = passwordSwitch;
    return cell;
}

- (void)guestSshdPasswordChanged:(UISwitch *)sender {
    [AppDelegate setGuestSshdPasswordLogin:sender.on];
    // Re-read, as the sshd switch does: a failed write puts it back.
    [self _forgetGuestSshdEnabled];
    [self.tableView reloadData];
}

- (UITableViewCell *)_sharedHostKeyCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Same Key in Every Filesystem", @"Settings switch label, sshd section: all filesystems use one ssh host key");
    cell.textLabel.numberOfLines = 0;
    UISwitch *sharedSwitch = [UISwitch new];
    sharedSwitch.on = UserPreferences.shared.sharedSSHHostKey;
    [sharedSwitch addTarget:self action:@selector(sharedHostKeyChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = sharedSwitch;
    return cell;
}

- (void)sharedHostKeyChanged:(UISwitch *)sender {
    sender.enabled = NO;
    __weak typeof(self) weakSelf = self;
    [AppDelegate setSharedSSHHostKey:sender.on completion:^(int error) {
        // The switch shows the preference, which a failure leaves off.
        [weakSelf.tableView reloadData];
        if (error == 0)
            return;
        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Could Not Share the Host Key", @"Alert title: the switch Same Key in Every Filesystem failed")
                                                message:[NSString stringWithFormat:NSLocalizedString(@"This filesystem's ssh host key could not be read or made (error %d).", @"Alert message; %d is an error number"), error]
                                         preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button") style:UIAlertActionStyleDefault handler:nil]];
        [weakSelf presentViewController:alert animated:YES completion:nil];
    }];
}

// What the sshd section's footer says of the switch above.
- (NSString *)_sharedHostKeyFooter {
    return UserPreferences.shared.sharedSSHHostKey
        ? NSLocalizedString(@"Every filesystem uses the same host key, so other machines know this device whichever one is running. Turn it off and each gets its own key back the next time it boots. Root in any of them can read the key.", @"sshd section footer when Same Key in Every Filesystem is on")
        : NSLocalizedString(@"Each filesystem has its own ssh host key, so other machines warn that this device's key has changed when you boot a different one. With Same Key in Every Filesystem on, they all use this filesystem's key, each from the next time it boots.", @"sshd section footer when Same Key in Every Filesystem is off; the name must match the switch's translation");
}

- (UITableViewCell *)_guestSshdEnabledCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Enable sshd", @"Settings switch label: turns on the ssh server in a native filesystem");
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = [self _guestSshdEnabled];
    [enabledSwitch addTarget:self action:@selector(guestSshdEnabledChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    return cell;
}

- (UITableViewCell *)_guestSshdPortCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.textLabel.text = NSLocalizedString(@"Port", @"Settings row label: the port the ssh server listens on");
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%ld", (long) UserPreferences.shared.guestSshdPort];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}

- (void)guestSshdEnabledChanged:(UISwitch *)sender {
    [AppDelegate setGuestSshdEnabled:sender.on];
    // Re-read rather than assume: if the write failed the switch goes back,
    // which is the truth about the root and better than a switch that lies.
    [self _forgetGuestSshdEnabled];
    [self.tableView reloadData];
}

- (void)_showGuestSshdPortEditor {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"sshd Port", @"Alert title: choosing the ssh server's port")
                                            message:NSLocalizedString(@"1 to 65535. Pick one nothing else on this device is listening on; 1022 is what AOK-Workstation's own filesystems use.", @"sshd port alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = [NSString stringWithFormat:@"%ld", (long) UserPreferences.shared.guestSshdPort];
        textField.placeholder = NSLocalizedString(@"e.g. 1022", @"sshd port field placeholder");
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.keyboardType = UIKeyboardTypeNumberPad;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"Alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        // A value out of range is clamped back to the default by
        // UserPreferences, so nothing here has to reject it -- but re-reading
        // the preference is what makes the row show what was actually kept.
        UserPreferences.shared.guestSshdPort = alert.textFields.firstObject.text.integerValue;
        if ([self _guestSshdEnabled])
            [AppDelegate setGuestSshdEnabled:YES];
        [self.tableView reloadData];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (UITableViewCell *)_desktopSetupCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.textLabel.text = NSLocalizedString(@"Install a Desktop…", @"Settings row and Wayland display menu action: opens the desktop setup page");
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}

static NSString *ISHForeignExecTitle(NSString *mode) {
    if ([mode isEqualToString:@"libs"])
        return NSLocalizedString(@"Use Their Libraries Here", @"Programs From Other Roots option");
    if ([mode isEqualToString:@"off"])
        return NSLocalizedString(@"Off", @"Programs From Other Roots option");
    return NSLocalizedString(@"Run Inside Their Root", @"Programs From Other Roots option");
}

- (UITableViewCell *)_foreignExecCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.textLabel.text = NSLocalizedString(@"Programs From Other Roots", @"Settings row label");
    cell.detailTextLabel.text = ISHForeignExecTitle(UserPreferences.shared.foreignExecMode);
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}

- (void)_showForeignExecPickerFromCell:(UITableViewCell *)cell {
    ISHActionSheet *alert = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Programs From Other Roots", @"Action sheet title")
                                                         message:NSLocalizedString(@"How a program from another installed filesystem, such as /AOK/roots/Devuan6-arm64/usr/bin/tmux, runs when its libraries are not in this one. Applies to the next program started.", @"Programs From Other Roots action sheet message")];
    NSString *current = UserPreferences.shared.foreignExecMode;
    for (NSString *mode in @[@"root", @"libs", @"off"]) {
        NSString *title = ISHForeignExecTitle(mode);
        if ([mode isEqualToString:current])
            title = [NSString stringWithFormat:NSLocalizedString(@"%@  Current", @"Action sheet option marked as the current choice; %@ is the option name"), title];
        [alert addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            UserPreferences.shared.foreignExecMode = mode;
            [self.tableView reloadData];
        }];
    }
    [alert addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [alert presentFromViewController:self sourceView:cell sourceRect:cell.bounds];
}

- (UITableViewCell *)_loginAsDefaultUserCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Open Everything as Default User", @"Settings switch label");
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = UserPreferences.shared.shouldLoginAsDefaultUser;
    [enabledSwitch addTarget:self action:@selector(loginAsDefaultUserChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    self.loginAsDefaultUserSwitch = enabledSwitch;
    return cell;
}

// A native root has no adduser, and its first-start prompt asks only once:
// this is how a later account is made (see AppDelegate's Add a User sheet).
// Native roots only; a distribution's root has its own adduser.
- (UITableViewCell *)_addNativeUserCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.textLabel.text = NSLocalizedString(@"Add User…", @"Settings row: create an account in a native filesystem");
    cell.textLabel.textColor = self.view.tintColor;
    return cell;
}

- (UITableViewCell *)_llmEnabledCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"LLM Client", @"Settings switch label");
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = UserPreferences.shared.shouldEnableLLMClient;
    [enabledSwitch addTarget:self action:@selector(llmClientEnabledChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    self.llmClientSwitch = enabledSwitch;
    return cell;
}

- (UITableViewCell *)_llmSettingsCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.textLabel.text = NSLocalizedString(@"LLM Settings", @"Settings row label");
    cell.detailTextLabel.text = UserPreferences.shared.llmModel;
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}

- (UITableViewCell *)_jitCacheCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Cache Translated Code (arm64)", @"Settings switch label");
    cell.textLabel.adjustsFontSizeToFitWidth = YES;
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = UserPreferences.shared.shouldEnableJITCache;
    [enabledSwitch addTarget:self action:@selector(jitCacheChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    return cell;
}

- (UITableViewCell *)_libraryAddressesCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Same Address for Each Library", @"Settings switch label");
    cell.textLabel.adjustsFontSizeToFitWidth = YES;
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = UserPreferences.shared.shouldShareLibraryAddresses;
    [enabledSwitch addTarget:self action:@selector(libraryAddressesChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    return cell;
}

- (UITableViewCell *)_shortcutsRunCommandsCell {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    cell.textLabel.text = NSLocalizedString(@"Allow Shortcuts to Run Commands", @"Settings switch label");
    UISwitch *enabledSwitch = [UISwitch new];
    enabledSwitch.on = UserPreferences.shared.shortcutsRunCommandsEnabled;
    [enabledSwitch addTarget:self action:@selector(shortcutsRunCommandsChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = enabledSwitch;
    self.shortcutsRunCommandsSwitch = enabledSwitch;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == [self _foreignExecSectionIndex]) {
        [self _showForeignExecPickerFromCell:[tableView cellForRowAtIndexPath:indexPath]];
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        return;
    }
    if (indexPath.section == [self _userAccountSectionIndex]) {
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        if (indexPath.row == 1) {
            __weak typeof(self) weakSelf = self;
            [AppDelegate presentAddNativeUserFromViewController:self completion:^(BOOL added) {
                // The footer names the everyday account, which this may have made.
                if (added)
                    [weakSelf.tableView reloadData];
            }];
        }
        return;
    }
    if (indexPath.section == [self _sshdSectionIndex]) {
        if (indexPath.row == 1 && [self _sshdRowCount] == 4)
            [self _showGuestSshdPortEditor];
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        return;
    }
    if (indexPath.section == [self _desktopSectionIndex]) {
        UIViewController *setup = ISHCreateDesktopSetupViewController();
        if (self.ish_canPushSubpage) {
            [self.navigationController pushViewController:setup animated:YES];
        } else {
            UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:setup];
            ISHConfigureLLMSettingsNavigationController(navigationController);
            [self presentViewController:navigationController animated:YES completion:nil];
        }
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        return;
    }
    if (indexPath.section == [self _llmSectionIndex]) {
        if (indexPath.row == 1) {
            UIViewController *settingsViewController = ISHCreateLLMSettingsViewController();
            if (self.ish_canPushSubpage) {
                [self.navigationController pushViewController:settingsViewController animated:YES];
            } else {
                UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:settingsViewController];
                ISHConfigureLLMSettingsNavigationController(navigationController);
                [self presentViewController:navigationController animated:YES completion:nil];
            }
        }
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        return;
    }
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    if (cell == self.sendFeedback) {
        [UIApplication openURL:@"https://github.com/emkey1/AOK-Workstation/issues/new"];
    } else if (cell == self.diagnosticsCell) {
        [self showDiagnostics:cell];
    } else if (cell == self.initialWindowCell) {
        [self _showInitialWindowPickerFromCell:cell];
    } else if (cell == self.openGithub) {
        [UIApplication openURL:@"https://github.com/emkey1/AOK-Workstation"];
    } else if (cell == self.openDiscord) {
        [UIApplication openURL:@"https://discord.gg/RkdBXHMbgc"];
    } else if (cell == self.privacyPolicyCell) {
        // App Review guideline 5.1.1(i) wants the policy reachable from inside
        // the app, not only from the App Store listing. It lives in the source
        // repository so that its revisions are public and diffable.
        [UIApplication openURL:@"https://emkey1.github.io/AOK-Workstation/privacy/"];
    } else if (cell == self.legalCell || cell == self.licencesCell || cell == self.tipJarCell) {
        // Legal and Licences are pushed rather than opened in Safari: the
        // GPL's written offer, and the licence notices, have to accompany the
        // binaries, and a link to a website does not.
        UIViewController *page = cell == self.legalCell ? ISHCreateLegalViewController()
            : cell == self.licencesCell ? ISHCreateLicencesViewController()
            : ISHCreateTipJarViewController();
        if (self.ish_canPushSubpage) {
            [self.navigationController pushViewController:page animated:YES];
        } else {
            UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:page];
            ISHConfigureLLMSettingsNavigationController(navigationController);
            [self presentViewController:navigationController animated:YES completion:nil];
        }
    } else if (cell == self.exportContainerCell) {
        [self _exportContainer];
    } else if (cell == self.resetMountsCell) {
        iosfs_clear_all_bookmarks();
    } else if (cell == self.customDnsCell) {
        [self _showCustomDnsServersEditorFromCell:cell];
    } else if (cell == self.keyboardToolbarCell) {
        UIViewController *toolbarKeys = ISHCreateToolbarKeysViewController();
        if (self.ish_canPushSubpage) {
            [self.navigationController pushViewController:toolbarKeys animated:YES];
        } else {
            UINavigationController *navigationController =
                [[UINavigationController alloc] initWithRootViewController:toolbarKeys];
            ISHConfigureLLMSettingsNavigationController(navigationController);
            [self presentViewController:navigationController animated:YES completion:nil];
        }
    }
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
}

#pragma mark - Export container

// Secret Advanced Debugging Options > Export container copies every root to
// "roots copy" in the app's Documents folder, where Finder's file sharing
// reaches it (upstream iSH's debugging aid, d6353da21). It used to copy on the
// main thread with every error ignored. A real install is gigabytes and a
// hundred thousand files, so the app froze until it was killed: two TestFlight
// crash reports with no log (548, 558). The copy now runs off the main thread,
// shows how far it has got, can be cancelled, keeps going for as long as iOS
// allows in the background, and ends by saying where the copy is or why it
// failed. A failed or cancelled copy is removed.
//
// copyfile clones on APFS, so the copy takes almost no space until one side
// changes. Sockets, FIFOs and device nodes are left out: copyfile cannot copy a
// socket (ENOTSUP, which ended the whole copy) and would open a FIFO and wait.
// The guest keeps running meanwhile, so a file it writes during the copy
// (meta.db among them) can be caught halfway, as it always could.

static BOOL containerExportRunning;              // main thread only
static atomic_bool containerExportCancelled;     // by Cancel, or iOS ending the background time
static atomic_long containerExportFilesDone;
static atomic_long containerExportFilesTotal;    // -1 while counting
static atomic_int containerExportError;          // errno of the step that failed

static int ISHContainerExportCallback(int what, int stage, __unused copyfile_state_t state,
                                      const char *src, __unused const char *dst, __unused void *context) {
    if (atomic_load(&containerExportCancelled))
        return COPYFILE_QUIT;
    if (what == COPYFILE_RECURSE_FILE && stage == COPYFILE_START) {
        struct stat st;
        if (lstat(src, &st) == 0 && !S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode))
            return COPYFILE_SKIP;
    }
    if (what == COPYFILE_RECURSE_FILE && stage == COPYFILE_FINISH)
        atomic_fetch_add(&containerExportFilesDone, 1);
    if (stage == COPYFILE_ERR) {
        // Kept here: once told to quit, copyfile returns with errno saying
        // only that it was cancelled.
        int expected = 0;
        atomic_compare_exchange_strong(&containerExportError, &expected, errno != 0 ? errno : EIO);
        return COPYFILE_QUIT;
    }
    return COPYFILE_CONTINUE;
}

// What copyfile will copy: everything but directories and what the callback
// skips. The same lstat-level walk, so the two counts agree.
static long ISHContainerExportCountFiles(const char *path) {
    char *paths[] = {(char *) path, NULL};
    FTS *fts = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (fts == NULL)
        return 0;
    long count = 0;
    FTSENT *entry;
    while ((entry = fts_read(fts)) != NULL && !atomic_load(&containerExportCancelled)) {
        if (entry->fts_info == FTS_F || entry->fts_info == FTS_SL || entry->fts_info == FTS_SLNONE)
            count++;
    }
    fts_close(fts);
    return count;
}

static NSString *ISHContainerExportCountString(long count) {
    return [NSNumberFormatter localizedStringFromNumber:@(count) numberStyle:NSNumberFormatterDecimalStyle];
}

- (void)_exportContainer {
    if (containerExportRunning)
        return;
    containerExportRunning = YES;
    atomic_store(&containerExportCancelled, false);
    atomic_store(&containerExportFilesDone, 0);
    atomic_store(&containerExportFilesTotal, -1);
    atomic_store(&containerExportError, 0);

    NSURL *source = [ContainerURL() URLByAppendingPathComponent:@"roots"];
    NSURL *documents = [NSFileManager.defaultManager URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *destination = [documents URLByAppendingPathComponent:@"roots copy"];

    __block BOOL cancelledByUser = NO;
    UIAlertController *progress =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Exporting Container", @"Alert title while Export container copies the filesystems")
                                            message:NSLocalizedString(@"Counting files…", @"Export container progress, before the copy starts")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [progress addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button")
                                                 style:UIAlertActionStyleCancel
                                               handler:^(__unused UIAlertAction *action) {
        cancelledByUser = YES;
        atomic_store(&containerExportCancelled, true);
    }]];
    [self presentViewController:progress animated:YES completion:nil];

    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 0), NSEC_PER_SEC / 4, NSEC_PER_SEC / 20);
    dispatch_source_set_event_handler(timer, ^{
        long total = atomic_load(&containerExportFilesTotal);
        if (total < 0)
            return;
        long done = MIN(atomic_load(&containerExportFilesDone), total);
        progress.message = [NSString stringWithFormat:NSLocalizedString(@"%1$@ of %2$@ files", @"Export container progress; both are numbers of files"),
                            ISHContainerExportCountString(done), ISHContainerExportCountString(total)];
    });
    dispatch_resume(timer);

    // A copy left running when the app goes to the background gets the time iOS
    // gives; when that ends, it stops and says so rather than being killed.
    UIApplication *application = UIApplication.sharedApplication;
    __block UIBackgroundTaskIdentifier backgroundTask = UIBackgroundTaskInvalid;
    void (^endBackgroundTask)(void) = ^{
        if (backgroundTask != UIBackgroundTaskInvalid) {
            [application endBackgroundTask:backgroundTask];
            backgroundTask = UIBackgroundTaskInvalid;
        }
    };
    backgroundTask = [application beginBackgroundTaskWithName:@"Export container" expirationHandler:^{
        int expected = 0;
        atomic_compare_exchange_strong(&containerExportError, &expected, ECANCELED);
        atomic_store(&containerExportCancelled, true);
        endBackgroundTask();
    }];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *manager = [[NSFileManager alloc] init];
        atomic_store(&containerExportFilesTotal, ISHContainerExportCountFiles(source.fileSystemRepresentation));

        NSError *removeError = nil;
        if (!atomic_load(&containerExportCancelled)
            && ![manager removeItemAtURL:destination error:&removeError]
            && !([removeError.domain isEqualToString:NSCocoaErrorDomain] && removeError.code == NSFileNoSuchFileError)) {
            NSError *underlying = removeError.userInfo[NSUnderlyingErrorKey];
            int expected = 0;
            atomic_compare_exchange_strong(&containerExportError, &expected,
                                           [underlying.domain isEqualToString:NSPOSIXErrorDomain] ? (int) underlying.code : EIO);
        }

        int result = -1;
        if (!atomic_load(&containerExportCancelled) && atomic_load(&containerExportError) == 0) {
            copyfile_state_t state = copyfile_state_alloc();
            copyfile_state_set(state, COPYFILE_STATE_STATUS_CB, (const void *) &ISHContainerExportCallback);
            result = copyfile(source.fileSystemRepresentation, destination.fileSystemRepresentation, state,
                              COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_CLONE | COPYFILE_NOFOLLOW);
            int copyErrno = errno;
            copyfile_state_free(state);
            if (result != 0) {
                int expected = 0;
                atomic_compare_exchange_strong(&containerExportError, &expected, copyErrno != 0 ? copyErrno : EIO);
            }
        }
        BOOL succeeded = result == 0 && !atomic_load(&containerExportCancelled);
        if (!succeeded)
            [manager removeItemAtURL:destination error:nil];
        long copied = atomic_load(&containerExportFilesDone);
        int error = atomic_load(&containerExportError);

        dispatch_async(dispatch_get_main_queue(), ^{
            dispatch_source_cancel(timer);
            endBackgroundTask();
            containerExportRunning = NO;
            if (cancelledByUser)
                return;
            UIAlertController *outcome;
            if (succeeded) {
                outcome = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Container Exported", @"Alert title when Export container has finished")
                                                              message:[NSString stringWithFormat:NSLocalizedString(@"%@ files were copied to “roots copy”. To get them, connect this device to a Mac, open it in Finder, and find AOK-Workstation under Files.", @"Export container result; %@ is a number of files. “roots copy” is a folder name and stays in English; Files is the tab in Finder's window for a connected device"),
                                                                       ISHContainerExportCountString(copied)]
                                                       preferredStyle:UIAlertControllerStyleAlert];
            } else {
                NSError *reason = [NSError errorWithDomain:NSPOSIXErrorDomain code:error != 0 ? error : EIO userInfo:nil];
                outcome = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Export Failed", @"Alert title when Export container could not finish")
                                                              message:reason.localizedDescription
                                                       preferredStyle:UIAlertControllerStyleAlert];
            }
            [outcome addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button") style:UIAlertActionStyleDefault handler:nil]];
            void (^show)(void) = ^{
                if (self.view.window != nil && self.presentedViewController == nil)
                    [self presentViewController:outcome animated:YES completion:nil];
            };
            if (self.presentedViewController == progress)
                [progress dismissViewControllerAnimated:YES completion:show];
            else
                show();
        });
    });
}

- (void)_showCustomDnsServersEditorFromCell:(UITableViewCell *)cell {
    (void) cell;
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Custom DNS Servers", @"Alert title")
                                            message:NSLocalizedString(@"Space- or comma-separated nameserver IPs written into the guest's /etc/resolv.conf on every refresh. Leave blank to follow this device's network-provided DNS automatically, or pick Don't Manage to leave the file alone entirely, for a root that runs its own resolver.", @"Custom DNS Servers alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = UserPreferences.shared.customDnsServers;
        textField.placeholder = NSLocalizedString(@"e.g. 1.1.1.1 1.0.0.1", @"Custom DNS Servers field placeholder");
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.spellCheckingType = UITextSpellCheckingTypeNo;
        textField.keyboardType = UIKeyboardTypeURL;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Don't Manage", @"Custom DNS Servers button that leaves resolv.conf alone") style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
        // Mutually exclusive from here: picking this drops any pinned list, so
        // the cell never shows servers it is no longer writing.
        UserPreferences.shared.customDnsServers = @"";
        UserPreferences.shared.shouldDisableResolvConfRewrite = YES;
        [self _updateUI];
        AppDelegate *dnsOffDelegate = (AppDelegate *) UIApplication.sharedApplication.delegate;
        if ([dnsOffDelegate isKindOfClass:AppDelegate.class]) {
            [dnsOffDelegate refreshDnsConfiguration];
        }
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"Alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSString *value = [alert.textFields.firstObject.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        UserPreferences.shared.customDnsServers = value;
        UserPreferences.shared.shouldDisableResolvConfRewrite = NO;
        [self _updateUI];
        AppDelegate *appDelegate = (AppDelegate *) UIApplication.sharedApplication.delegate;
        if ([appDelegate isKindOfClass:AppDelegate.class]) {
            [appDelegate refreshDnsConfiguration];
        }
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (NSString *)_initialWindowPreferenceValue {
    NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:kPreferenceInitialWindowKey];
    if ([value isEqualToString:ISHInitialWindowWorkspaceValue])
        return value;
    if ([value isEqualToString:ISHInitialWindowChooseFilesystemValue])
        return value;
    if ([value isEqualToString:ISHInitialWindowWaylandValue])
        return value;
    if ([value isEqualToString:@"session-shell"])
        return value;
    return @"terminal";
}

- (NSString *)_initialWindowTitle {
    if ([[self _initialWindowPreferenceValue] isEqualToString:ISHInitialWindowWorkspaceValue])
        return NSLocalizedString(@"Workspace", @"Startup Mode option");
    if ([[self _initialWindowPreferenceValue] isEqualToString:ISHInitialWindowChooseFilesystemValue])
        return NSLocalizedString(@"Choose Filesystem", @"Startup Mode option");
    if ([[self _initialWindowPreferenceValue] isEqualToString:ISHInitialWindowWaylandValue])
        return NSLocalizedString(@"Wayland Display", @"Startup Mode option");
    if ([[self _initialWindowPreferenceValue] isEqualToString:@"session-shell"])
        return NSLocalizedString(@"Session Shell (pts/1)", @"Startup Mode option");
    return NSLocalizedString(@"Plain Terminal", @"Startup Mode option");
}

- (void)_setInitialWindowPreferenceValue:(NSString *)value {
    [NSUserDefaults.standardUserDefaults setObject:value forKey:kPreferenceInitialWindowKey];
    [self _updateUI];
}

- (void)_showInitialWindowPickerFromCell:(UITableViewCell *)cell {
    ISHActionSheet *alert = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Startup Mode", @"Action sheet title")
                                                         message:NSLocalizedString(@"Choose whether new app launches open the Workspace, the Wayland Display, show a filesystem chooser, or open a terminal.", @"Startup Mode action sheet message")];

    NSString *currentValue = [self _initialWindowPreferenceValue];
    NSString *workspaceTitle = [currentValue isEqualToString:ISHInitialWindowWorkspaceValue]
        ? NSLocalizedString(@"Workspace  Current", @"Startup Mode option, marked current")
        : NSLocalizedString(@"Workspace", @"Startup Mode option");
    NSString *chooseFilesystemTitle = [currentValue isEqualToString:ISHInitialWindowChooseFilesystemValue]
        ? NSLocalizedString(@"Choose Filesystem  Current", @"Startup Mode option, marked current")
        : NSLocalizedString(@"Choose Filesystem", @"Startup Mode option");
    NSString *waylandTitle = [currentValue isEqualToString:ISHInitialWindowWaylandValue]
        ? NSLocalizedString(@"Wayland Display  Current", @"Startup Mode option, marked current")
        : NSLocalizedString(@"Wayland Display", @"Startup Mode option");
    NSString *terminalTitle = [currentValue isEqualToString:@"terminal"]
        ? NSLocalizedString(@"Plain Terminal  Current", @"Startup Mode option, marked current")
        : NSLocalizedString(@"Plain Terminal", @"Startup Mode option");
    NSString *sessionTitle = [currentValue isEqualToString:@"session-shell"]
        ? NSLocalizedString(@"Session Shell (pts/1)  Current", @"Startup Mode option, marked current")
        : NSLocalizedString(@"Session Shell (pts/1)", @"Startup Mode option");

    [alert addActionWithTitle:workspaceTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self _setInitialWindowPreferenceValue:ISHInitialWindowWorkspaceValue];
    }];
    [alert addActionWithTitle:waylandTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self _setInitialWindowPreferenceValue:ISHInitialWindowWaylandValue];
    }];
    [alert addActionWithTitle:chooseFilesystemTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self _setInitialWindowPreferenceValue:ISHInitialWindowChooseFilesystemValue];
    }];
    [alert addActionWithTitle:terminalTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self _setInitialWindowPreferenceValue:@"terminal"];
    }];
    [alert addActionWithTitle:sessionTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self _setInitialWindowPreferenceValue:@"session-shell"];
    }];
    [alert addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button")
                        style:UIAlertActionStyleCancel
                      handler:nil];

    [alert presentFromViewController:self sourceView:cell sourceRect:cell.bounds];
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == [self _userAccountSectionIndex]) {
        NSString *accountName = [AppDelegate defaultUserAccountName];
        return accountName.length != 0
            ? [NSString stringWithFormat:NSLocalizedString(@"When enabled, new Workspace terminals, app sessions, and headless commands (LLM Chat's shell tool, Shortcuts' Run Command) run as \"%@\" (UID %d) instead of root. The Session Shell always signs in as root.", @"Default User section footer; %@ is an account name, %d its UID"),
               accountName, ISHDefaultUserAccountUID]
            : [NSString stringWithFormat:NSLocalizedString(@"When enabled, new Workspace terminals, app sessions, and headless commands (LLM Chat's shell tool, Shortcuts' Run Command) run as the UID %d account instead of root -- but this filesystem doesn't have one yet. The Session Shell always signs in as root.", @"Default User section footer; %d is a UID"),
               ISHDefaultUserAccountUID];
    }
    if (section == [self _llmSectionIndex])
        return UserPreferences.shared.shouldEnableLLMClient
            ? NSLocalizedString(@"When enabled, LLM Chat appears in Switch Terminal and Workspace menus.", @"LLM Client section footer")
            : NSLocalizedString(@"Enable to show an OpenAI-compatible LLM client in terminal and Workspace menus.", @"LLM Client section footer");
    if (section == [self _shortcutsSectionIndex])
        return NSLocalizedString(@"When enabled, the Shortcuts app's \"Run Command\" action can run shell commands in the guest system without opening AOK-Workstation.", @"Shortcuts section footer");
    if (section == [self _foreignExecSectionIndex])
        return NSLocalizedString(@"Run Inside Their Root: the program sees that filesystem's own files, as if you had chrooted into it (mount-root.sh). "
               @"Use Their Libraries Here: it sees this filesystem's files and your home, borrowing only its libraries; programs that need data files of their own may not work. "
               @"Off: it fails, as on Linux.", @"Other Filesystems section footer; option names must match their translations");
    if (section == [self _jitCacheSectionIndex])
        return [NSString stringWithFormat:@"%@\n\n%@",
            NSLocalizedString(@"Same Address for Each Library puts each library at one address in every program until AOK-Workstation restarts, so programs share its translated code and use less memory. Scripts that start many short programs run much faster, two to three times in tests.\n\n"
               @"A program can then tell where another program's libraries are, which makes some memory-corruption bugs easier to turn into an attack. Everything else still moves each time, and set-user-ID programs such as sudo are left out. With it off, every program lays its libraries out anew, as on Linux. Applies to programs started after the change.", @"Translated Code section footer: what Same Address for Each Library does; the name must match that label's translation"),
            NSLocalizedString(@"Cache Translated Code keeps the code AOK-Workstation has translated after the program that needed it exits, so the next program that loads the same code starts faster. It helps scripts and builds that start many short programs (about a tenth faster in tests) and does little for one long-running program.\n\n"
               @"A cached translation is found by the address its code was loaded at, so while this is on, address space layout randomization (ASLR) is off in the Linux system: every program and library loads at the same addresses each time. ASLR does not prevent bugs; it makes a memory-corruption bug harder to turn into an attack, because the attacker cannot know where anything is. With it off, such a bug in a program you run here -- a network service above all -- is easier to exploit. iOS's own protection of the app is not affected.\n\n"
               @"Applies to programs started after the change, on arm64 filesystems. Uses up to 48 MB of memory.", @"Translated Code section footer: what the translation cache does and that it turns ASLR off")];
    if (section == [self _desktopSectionIndex])
        return [AppDelegate bootedRootIsNative]
            ? NSLocalizedString(@"Installs the desktop the Wayland display shows and chooses which one it starts. Native mode has none of its own: the desktop lives in a second filesystem named Devuan, installed the first time you add one.", @"Wayland Desktop section footer in Settings, in native mode")
            : NSLocalizedString(@"Installs the desktop the Wayland display shows, in the filesystem that is running, and chooses which one it starts.", @"Wayland Desktop section footer in Settings");
    if (section == [self _sshdSectionIndex]) {
        if (![AppDelegate bootedRootIsNative])
            return [self _sharedHostKeyFooter];
        NSString *sshd = [self _guestSshdEnabled]
            ? [NSString stringWithFormat:([self _guestSshdPasswordLogin]
                ? NSLocalizedString(@"sshd is listening on port %ld now, and starts again at every launch.\n\nKeys and passwords. An account with no password still cannot sign in, and root takes keys only. ssh-copy-id works, to put a key here.\n\ned25519 keys work; RSA and ECDSA do not.", @"sshd section footer when on with Password Login on; %ld is a port number")
                : NSLocalizedString(@"sshd is listening on port %ld now, and starts again at every launch.\n\nKeys only. Turn on Password Login to sign in with an account's password, and to use ssh-copy-id, which needs one. Or fetch your key with the client, from a terminal in this filesystem:\n\nmkdir -p ~/.ssh && ssh you@your-machine 'cat ~/.ssh/id_ed25519.pub' >> ~/.ssh/authorized_keys\n\ned25519 keys work; RSA and ECDSA do not.", @"sshd section footer when on with Password Login off; %ld is a port number")),
               (long) UserPreferences.shared.guestSshdPort]
            : NSLocalizedString(@"Lets you reach this filesystem over ssh from another machine. ssh OUT already works and needs nothing here.", @"sshd section footer when off");
        return [NSString stringWithFormat:@"%@\n\n%@", sshd, [self _sharedHostKeyFooter]];
    }
    return [super tableView:tableView titleForFooterInSection:section];
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == [self _userAccountSectionIndex])
        return NSLocalizedString(@"Default User", @"Settings section header");
    if (section == [self _llmSectionIndex])
        return NSLocalizedString(@"LLM Client", @"Settings section header");
    if (section == [self _shortcutsSectionIndex])
        return NSLocalizedString(@"Shortcuts", @"Settings section header");
    if (section == [self _foreignExecSectionIndex])
        return NSLocalizedString(@"Other Filesystems", @"Settings section header");
    if (section == [self _jitCacheSectionIndex])
        return NSLocalizedString(@"Translated Code", @"Settings section header");
    if (section == [self _desktopSectionIndex])
        return NSLocalizedString(@"Wayland Desktop", @"Desktop setup page title");
    if (section == [self _sshdSectionIndex])
        return NSLocalizedString(@"sshd", @"Settings section header: the ssh server; a program name, the same in every language");
    return [super tableView:tableView titleForHeaderInSection:section];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return [self _visibleStoryboardSectionCount] + 7;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == [self _desktopSectionIndex])
        return 1;
    if (section == [self _userAccountSectionIndex])
        return [AppDelegate bootedRootIsNative] ? 2 : 1;
    if (section == [self _llmSectionIndex])
        return UserPreferences.shared.shouldEnableLLMClient ? 2 : 1;
    if (section == [self _shortcutsSectionIndex])
        return 1;
    if (section == [self _foreignExecSectionIndex])
        return 1;
    if (section == [self _jitCacheSectionIndex])
        return 2;
    if (section == [self _sshdSectionIndex])
        return [self _sshdRowCount];
    return [super tableView:tableView numberOfRowsInSection:section];
}

// At the text size of the Workspace window Settings is in; see
// WorkspaceTextScaledPage. Anywhere else the rows are left as they are. The
// version line under the table stays as it is: a table footer view with a fixed
// 44-point frame, which the table does not re-measure. So do the section headers
// and footers, which UIKit makes and measures from its own font.
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [self unscaledTableView:tableView cellForRowAtIndexPath:indexPath];
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (UITableViewCell *)unscaledTableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == [self _userAccountSectionIndex])
        return indexPath.row == 0 ? [self _loginAsDefaultUserCell] : [self _addNativeUserCell];
    if (indexPath.section == [self _llmSectionIndex]) {
        if (indexPath.row == 0)
            return [self _llmEnabledCell];
        return [self _llmSettingsCell];
    }
    if (indexPath.section == [self _shortcutsSectionIndex])
        return [self _shortcutsRunCommandsCell];
    if (indexPath.section == [self _foreignExecSectionIndex])
        return [self _foreignExecCell];
    if (indexPath.section == [self _jitCacheSectionIndex])
        return indexPath.row == 0 ? [self _libraryAddressesCell] : [self _jitCacheCell];
    if (indexPath.section == [self _desktopSectionIndex])
        return [self _desktopSetupCell];
    if (indexPath.section == [self _sshdSectionIndex] && indexPath.row == [self _sshdRowCount] - 1)
        return [self _sharedHostKeyCell];
    if (indexPath.section == [self _sshdSectionIndex])
        return indexPath.row == 0 ? [self _guestSshdEnabledCell]
             : indexPath.row == 1 ? [self _guestSshdPortCell] : [self _guestSshdPasswordCell];
    return [super tableView:tableView cellForRowAtIndexPath:indexPath];
}

// iOS 27's UIKit bounds-checks the storyboard's static-section array. Our
// appended sections (user account, LLM) live at indexes >= the static section
// count, so any UITableViewController static *layout* delegate method reached
// via [super ...] for one of them indexes out of bounds -> "index N beyond
// bounds [0..N-1]" (reloadData asks the static layout for the appended
// section's heights). Older UIKit tolerated it; 27 throws. Guard these the
// same way we guard the data-source methods above, generalized to any
// section past the static ones rather than one specific index, since there
// are now two appended sections sharing this guard. heightForRow/
// indentationLevel are part of the static-cell support (proven by the
// [super ...] calls above); header/footer heights may be table defaults, so
// only forward those when super implements them.
- (BOOL)_isAppendedSection:(NSInteger)section {
    return section >= [self _visibleStoryboardSectionCount];
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    CGFloat height = [self _isAppendedSection:indexPath.section]
        ? 44
        : [super tableView:tableView heightForRowAtIndexPath:indexPath];
    // The storyboard's switch and command rows centre their label and control
    // with nothing above or below, so they stay 44 points tall whatever the text
    // size, and larger text would be clipped.
    return ISHWorkspaceTextScaledRowHeight(height, ISHWorkspaceTextScaleForViewController(self));
}

- (NSInteger)tableView:(UITableView *)tableView indentationLevelForRowAtIndexPath:(NSIndexPath *)indexPath {
    if ([self _isAppendedSection:indexPath.section])
        return 0;
    return [super tableView:tableView indentationLevelForRowAtIndexPath:indexPath];
}

- (CGFloat)tableView:(UITableView *)tableView heightForHeaderInSection:(NSInteger)section {
    if ([self _isAppendedSection:section])
        return UITableViewAutomaticDimension;
    if ([UITableViewController instancesRespondToSelector:_cmd])
        return [super tableView:tableView heightForHeaderInSection:section];
    return UITableViewAutomaticDimension;
}

- (CGFloat)tableView:(UITableView *)tableView heightForFooterInSection:(NSInteger)section {
    if ([self _isAppendedSection:section])
        return UITableViewAutomaticDimension;
    if ([UITableViewController instancesRespondToSelector:_cmd])
        return [super tableView:tableView heightForFooterInSection:section];
    return UITableViewAutomaticDimension;
}

// Without an override here, UIKit falls back to its own default header/footer
// view synthesis (-[UITableViewDataSource tableView:viewForHeaderInSection:]),
// which hits the same static-section-array bounds check as the [super ...]
// calls above -- crashing on an appended section ("index N beyond bounds
// [0..N-1]"). Returning nil lets UITableView fall back to the plain
// title-based header/footer from titleForHeaderInSection/titleForFooterInSection.
- (UIView *)tableView:(UITableView *)tableView viewForHeaderInSection:(NSInteger)section {
    if ([self _isAppendedSection:section])
        return nil;
    if ([UITableViewController instancesRespondToSelector:_cmd])
        return [super tableView:tableView viewForHeaderInSection:section];
    return nil;
}

- (UIView *)tableView:(UITableView *)tableView viewForFooterInSection:(NSInteger)section {
    if ([self _isAppendedSection:section])
        return nil;
    if ([UITableViewController instancesRespondToSelector:_cmd])
        return [super tableView:tableView viewForFooterInSection:section];
    return nil;
}

- (IBAction)disableDimmingChanged:(id)sender {
    UserPreferences.shared.shouldDisableDimming = self.disableDimmingSwitch.on;
}

- (IBAction)keepKeyboardHiddenChanged:(id)sender {
    UserPreferences.shared.keepKeyboardHiddenInMouseMode = self.keepKeyboardHiddenSwitch.on;
}

- (IBAction)enableCryptoAccelChanged:(id)sender {
    UserPreferences.shared.shouldEnableCryptoAccel = self.enableCryptoAccelSwitch.on;
}

- (IBAction)enablePixAccelChanged:(id)sender {
    UserPreferences.shared.shouldEnablePixAccel = self.enablePixAccelSwitch.on;
}

- (IBAction)enableHLEChanged:(id)sender {
    UserPreferences.shared.shouldEnableHLE = self.enableHLESwitch.on;
}

- (IBAction)enableMulticoreChanged:(id)sender {
    UserPreferences.shared.shouldEnableMulticore = self.enableMulticoreSwitch.on;
}

- (IBAction)enableExtraLockingChanged:(id)sender {
    UserPreferences.shared.shouldEnableExtraLocking = self.enableExtraLockingSwitch.on;
}

- (void)llmClientEnabledChanged:(UISwitch *)sender {
    UserPreferences.shared.shouldEnableLLMClient = sender.on;
    [self.tableView reloadData];
}

- (void)loginAsDefaultUserChanged:(UISwitch *)sender {
    UserPreferences.shared.shouldLoginAsDefaultUser = sender.on;
}

- (void)jitCacheChanged:(UISwitch *)sender {
    UserPreferences.shared.shouldEnableJITCache = sender.on;
}

- (void)libraryAddressesChanged:(UISwitch *)sender {
    UserPreferences.shared.shouldShareLibraryAddresses = sender.on;
}

- (void)shortcutsRunCommandsChanged:(UISwitch *)sender {
    UserPreferences.shared.shortcutsRunCommandsEnabled = sender.on;
}

//- (IBAction)shouldLockSleepNanoseconds:(id)sender {
//    UserPreferences.shared.shouldLockSleepNanoseconds = self.shouldLockSleepNanosecondsSwitch.on;
//}

- (IBAction)textBoxSubmit:(id)sender {
    [sender resignFirstResponder];
}

// Splitting a command line typed into a text field. componentsSeparatedByString:@" "
// was wrong in two ways that both end in an unusable session:
//
//   - it splits on SINGLE spaces, so a trailing space -- which a mobile keyboard
//     offers freely -- turns "/bin/login -f root " into four components, the last
//     of them empty. That is no longer the default login command as far as
//     ISHCommandIsDefaultLogin is concerned, and login is handed "" as the
//     username. Two spaces between arguments do the same thing mid-line.
//   - it never returns an empty array: clearing the field stores @[@""], one
//     empty string. registerDefaults only supplies a value for an ABSENT key, so
//     that is not "back to the default", it is a permanently broken command that
//     survives a restart.
//
// Split on whitespace, drop the empties, and treat "nothing left" as a request
// for the default by removing the key entirely.
static NSArray<NSString *> *ISHCommandFromFieldText(NSString *text) {
    NSMutableArray<NSString *> *words = [NSMutableArray array];
    for (NSString *word in [text componentsSeparatedByCharactersInSet:
                            NSCharacterSet.whitespaceAndNewlineCharacterSet]) {
        if (word.length != 0)
            [words addObject:word];
    }
    return words;
}

- (IBAction)launchCommandChanged:(id)sender {
    NSArray<NSString *> *command = ISHCommandFromFieldText(self.launchCommandField.text);
    if (command.count == 0)
        [UserPreferences.shared resetLaunchCommand];
    else
        UserPreferences.shared.launchCommand = command;
}

- (IBAction)bootCommandChanged:(id)sender {
    NSArray<NSString *> *command = ISHCommandFromFieldText(self.bootCommandField.text);
    if (command.count == 0)
        [UserPreferences.shared resetBootCommand];
    else
        UserPreferences.shared.bootCommand = command;
}

@end
