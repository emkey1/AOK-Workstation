//
//  DesktopSetupViewController.m
//  AOK-Workstation
//
//  Installing a desktop for the Wayland display and choosing which one
//  starts (GH #639): the list of desktops and the page that runs a setup
//  script.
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

#pragma mark - Wayland desktop setup (GH #639)

// The desktop the Wayland display shows is ordinary packages in the guest,
// installed once per filesystem by /AOK/tools/setup-*.sh. That meant opening a
// terminal and typing `sudo sh /AOK/tools/setup-wayland.sh`, which is what the
// display's own failure message told people to do. These two pages run the
// same scripts from the app: one lists the desktops with what is installed
// and which one starts, the other runs a script and shows what it prints.

// The line the wrapper prints when the script is done, carrying its status.
// A guest process started with pipes reports no exit status of its own.
static NSString *const ISHDesktopScriptDoneMarker = @"__AOK_SCRIPT_DONE__";

NSString *const ISHDesktopSetupDidChangeNotification = @"ISHDesktopSetupDidChange";

// One queue for everything that starts, stops or runs a command in the guest
// from these pages: guest_process_spawn_user and run_guest_command_capture
// must not be called from the main thread or the shared pool.
static dispatch_queue_t ISHDesktopSetupQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("app.ish.desktop-setup", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

// Runs one script as root in the guest and shows its output as it comes.
@interface ISHDesktopScriptViewController : UIViewController <UITextViewDelegate>
- (instancetype)initWithTitle:(NSString *)title command:(NSString *)command completion:(void (^_Nullable)(BOOL succeeded))completion;
@end

@implementation ISHDesktopScriptViewController {
    NSString *_command;
    void (^_completion)(BOOL);
    UITextView *_textView;
    UIActivityIndicatorView *_spinner;
    struct guest_process _process;
    BOOL _started, _running, _stopRequested;
    NSMutableData *_pending; // bytes read and not yet a whole line
    BOOL _idleTimerWasDisabled;
    // Progress (GH #646), read from what the script prints: the step from its
    // "==>" lines, and a bar for the package transaction under way.
    UILabel *_stepLabel, *_countLabel;
    UIProgressView *_progressView;
    NSInteger _apkDone, _apkTotal;
    NSString *_apkVerb;
    BOOL _apkDownloaded; // this transaction downloaded first (apk 3's --cache-predownload)
    NSInteger _aptInstall, _aptRemove, _aptGets, _aptUnpacks, _aptSetups, _aptRemoves;
    // The output follows what is printed until the person scrolls up, and
    // again once they scroll back to the end.
    BOOL _scrolledAway;
}

- (instancetype)initWithTitle:(NSString *)title command:(NSString *)command completion:(void (^)(BOOL))completion {
    self = [super initWithNibName:nil bundle:nil];
    if (self != nil) {
        self.title = title;
        _command = [command copy];
        _completion = [completion copy];
        _pending = [NSMutableData data];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    _textView = [UITextView new];
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    _textView.editable = NO;
    _textView.alwaysBounceVertical = YES;
    _textView.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    _textView.textContainerInset = UIEdgeInsetsMake(10, 8, 10, 8);
    _textView.delegate = self;
    [self.view addSubview:_textView];

    // How far along it is: the script's own step, and how many packages of
    // the transaction under way are done. A script runs several transactions,
    // so the bar fills once for each; the step line says which.
    _stepLabel = [UILabel new];
    _stepLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    _stepLabel.adjustsFontForContentSizeCategory = YES;
    _stepLabel.numberOfLines = 2;
    _stepLabel.text = NSLocalizedString(@"Starting…", @"Wayland display status text");
    _countLabel = [UILabel new];
    _countLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    _countLabel.adjustsFontForContentSizeCategory = YES;
    _countLabel.textColor = UIColor.secondaryLabelColor;
    _countLabel.hidden = YES;
    _progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    UIStackView *progress = [[UIStackView alloc] initWithArrangedSubviews:@[_stepLabel, _progressView, _countLabel]];
    progress.axis = UILayoutConstraintAxisVertical;
    progress.spacing = 6;
    progress.translatesAutoresizingMaskIntoConstraints = NO;
    progress.layoutMarginsRelativeArrangement = YES;
    progress.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(12, 16, 10, 16);
    progress.accessibilityElements = @[_stepLabel, _countLabel];
    [self.view addSubview:progress];
    UIView *rule = [UIView new];
    rule.translatesAutoresizingMaskIntoConstraints = NO;
    rule.backgroundColor = UIColor.separatorColor;
    [self.view addSubview:rule];

    [NSLayoutConstraint activateConstraints:@[
        [progress.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [progress.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [progress.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [rule.topAnchor constraintEqualToAnchor:progress.bottomAnchor],
        [rule.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [rule.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [rule.heightAnchor constraintEqualToConstant:1.0 / UIScreen.mainScreen.scale],
        [_textView.topAnchor constraintEqualToAnchor:rule.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];
    _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!_started) {
        _started = YES;
        [self startScript];
    }
}

- (void)setRunning:(BOOL)running {
    _running = running;
    // Leaving the page would not stop the script, so there is no leaving it
    // while it runs: Stop is how it ends early.
    [self.navigationItem setHidesBackButton:running animated:YES];
    self.navigationController.interactivePopGestureRecognizer.enabled = !running;
    self.modalInPresentation = running;
    if (running) {
        [_spinner startAnimating];
        self.navigationItem.rightBarButtonItems = @[
            [[UIBarButtonItem alloc] initWithTitle:NSLocalizedString(@"Stop", @"Desktop setup: button that stops the running script")
                                             style:UIBarButtonItemStylePlain target:self action:@selector(stopScript)],
            [[UIBarButtonItem alloc] initWithCustomView:_spinner],
        ];
        // A package download that the screen locking suspends is a download
        // started over, and the scripts say so themselves.
        _idleTimerWasDisabled = UIApplication.sharedApplication.idleTimerDisabled;
        UIApplication.sharedApplication.idleTimerDisabled = YES;
    } else {
        [_spinner stopAnimating];
        self.navigationItem.rightBarButtonItems = nil;
        UIApplication.sharedApplication.idleTimerDisabled = _idleTimerWasDisabled;
    }
}

- (void)appendOutput:(NSString *)text {
    if (text.length == 0)
        return;
    NSAttributedString *more = [[NSAttributedString alloc] initWithString:text attributes:@{
        NSFontAttributeName: _textView.font ?: [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular],
        NSForegroundColorAttributeName: UIColor.labelColor,
    }];
    [_textView.textStorage appendAttributedString:more];
    if (!_scrolledAway)
        [_textView scrollRangeToVisible:NSMakeRange(_textView.textStorage.length, 0)];
}

- (BOOL)outputIsAtEnd {
    return _textView.contentOffset.y + _textView.bounds.size.height >= _textView.contentSize.height - 40.0;
}

- (void)scrollViewWillBeginDragging:(UIScrollView *)scrollView {
    _scrolledAway = YES;
}

- (void)scrollViewDidEndDragging:(UIScrollView *)scrollView willDecelerate:(BOOL)decelerate {
    if (!decelerate)
        _scrolledAway = ![self outputIsAtEnd];
}

- (void)scrollViewDidEndDecelerating:(UIScrollView *)scrollView {
    _scrolledAway = ![self outputIsAtEnd];
}

// What the scripts print is made for a terminal: colour sequences, and
// carriage returns that redraw a progress line. A text view gets the text.
static NSString *ISHDesktopPlainText(NSString *text) {
    static NSRegularExpression *escapes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        escapes = [NSRegularExpression regularExpressionWithPattern:@"\\x1b\\[[0-9;?]*[A-Za-z]|\\x1b[()][A-Za-z0-9]" options:0 error:nil];
    });
    NSString *plain = [escapes stringByReplacingMatchesInString:text options:0 range:NSMakeRange(0, text.length) withTemplate:@""];
    plain = [plain stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"];
    return [plain stringByReplacingOccurrencesOfString:@"\r" withString:@"\n"];
}

- (void)startScript {
    intptr_t booted = [AppDelegate ensureBooted];
    if (booted < 0) {
        [self finishWithStatus:-1 startError:(int) booted];
        return;
    }
    [self setRunning:YES];
    [self appendOutput:[NSString stringWithFormat:@"# %@\n\n", _command]];
    // stderr into the same stream, in order, and the status on a line of its own.
    NSString *wrapped = [NSString stringWithFormat:@"{ %@; echo; echo %@ $?; } 2>&1", _command, ISHDesktopScriptDoneMarker];
    __weak typeof(self) weakSelf = self;
    dispatch_async(ISHDesktopSetupQueue(), ^{
        struct guest_process process = {0};
        // No terminal, so apt and apk print lines rather than redrawn
        // progress bars, and nothing asks a question.
        int rc = guest_process_spawn_user(NULL, wrapped.UTF8String,
                                          "PATH=/AOK/persist/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0"
                                          "HOME=/root\0TERM=dumb\0LANG=C.UTF-8\0DEBIAN_FRONTEND=noninteractive\0",
                                          &process);
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) strongSelf = weakSelf;
            if (strongSelf == nil) {
                if (rc >= 0) {
                    dispatch_async(ISHDesktopSetupQueue(), ^{
                        struct guest_process orphan = process;
                        guest_process_stop(&orphan);
                    });
                }
                return;
            }
            if (rc < 0) {
                [strongSelf finishWithStatus:-1 startError:rc];
                return;
            }
            strongSelf->_process = process;
            [strongSelf readOutputFrom:process.stdout_fd drain:process.stderr_fd];
        });
    });
}

- (void)readOutputFrom:(int)stdoutFD drain:(int)stderrFD {
    __weak typeof(self) weakSelf = self;
    // Nothing is written to stderr (it is folded into stdout above), but a
    // pipe nobody reads stalls whoever does write to it.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        char sink[512];
        while (read(stderrFD, sink, sizeof(sink)) > 0)
            ;
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char buffer[4096];
        ssize_t n;
        while ((n = read(stdoutFD, buffer, sizeof(buffer))) > 0) {
            NSData *chunk = [NSData dataWithBytes:buffer length:(NSUInteger) n];
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf consumeOutput:chunk atEnd:NO];
            });
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf consumeOutput:[NSData data] atEnd:YES];
        });
    });
}

// Reads one line of output for the progress header. The scripts' own steps
// are "==> ..." (log() in each setup script). apk numbers each package of a
// transaction, "(12/345) Installing foo"; apt says how many first ("3
// upgraded, 40 newly installed, 0 to remove") and then names each package as
// it is downloaded (Get:), unpacked and set up, or removed.
- (void)noteProgressLine:(NSString *)line {
    static NSRegularExpression *apkLine, *aptSummary;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        apkLine = [NSRegularExpression regularExpressionWithPattern:@"^\\(\\s*(\\d+)/(\\d+)\\)\\s+(\\S+)" options:0 error:nil];
        aptSummary = [NSRegularExpression regularExpressionWithPattern:@"^(\\d+) upgraded, (\\d+) newly installed, (\\d+) to remove" options:0 error:nil];
    });
    NSRange all = NSMakeRange(0, line.length);
    if ([line hasPrefix:@"==> "]) {
        _stepLabel.text = [[line substringFromIndex:4] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        _apkTotal = 0;
        _apkDownloaded = NO;
        _aptInstall = _aptRemove = 0;
        [self showProgress];
        return;
    }
    NSTextCheckingResult *m = [apkLine firstMatchInString:line options:0 range:all];
    if (m != nil) {
        _apkDone = [line substringWithRange:[m rangeAtIndex:1]].integerValue;
        _apkTotal = [line substringWithRange:[m rangeAtIndex:2]].integerValue;
        _apkVerb = [line substringWithRange:[m rangeAtIndex:3]];
        if ([_apkVerb isEqualToString:@"Downloading"])
            _apkDownloaded = YES;
        [self showProgress];
        return;
    }
    m = [aptSummary firstMatchInString:line options:0 range:all];
    if (m != nil) {
        _aptInstall = [line substringWithRange:[m rangeAtIndex:1]].integerValue + [line substringWithRange:[m rangeAtIndex:2]].integerValue;
        _aptRemove = [line substringWithRange:[m rangeAtIndex:3]].integerValue;
        _aptGets = _aptUnpacks = _aptSetups = _aptRemoves = 0;
        _apkTotal = 0;
        [self showProgress];
        return;
    }
    if (_aptInstall + _aptRemove == 0)
        return;
    if ([line hasPrefix:@"Get:"])
        _aptGets++;
    else if ([line hasPrefix:@"Unpacking "])
        _aptUnpacks++;
    else if ([line hasPrefix:@"Setting up "])
        _aptSetups++;
    else if ([line hasPrefix:@"Removing "])
        _aptRemoves++;
    else
        return;
    [self showProgress];
}

- (void)showProgress {
    NSString *count = @"";
    float fraction = 0;
    if (_apkTotal > 0) {
        // apk 3 with --cache-predownload numbers the downloads first, then
        // the installs: each takes half the bar.
        NSInteger done = MIN(_apkDone, _apkTotal);
        fraction = (float) done / (float) _apkTotal;
        NSString *format;
        if ([_apkVerb isEqualToString:@"Downloading"]) {
            format = NSLocalizedString(@"Downloading %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all");
            fraction /= 2;
        } else if ([_apkVerb isEqualToString:@"Purging"] || [_apkVerb isEqualToString:@"Deleting"]) {
            format = NSLocalizedString(@"Removing %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all");
        } else {
            format = NSLocalizedString(@"Installing %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all");
            if (_apkDownloaded)
                fraction = 0.5f + fraction / 2;
        }
        count = [NSString localizedStringWithFormat:format, (long) done, (long) _apkTotal];
    } else if (_aptInstall + _aptRemove > 0) {
        // Each package to install is downloaded, unpacked and set up: three
        // steps; one to remove is one. A package already downloaded skips
        // its Get:, so the bar can end a little short of full.
        NSInteger gets = MIN(_aptGets, _aptInstall), unpacks = MIN(_aptUnpacks, _aptInstall);
        NSInteger setups = MIN(_aptSetups, _aptInstall), removes = MIN(_aptRemoves, _aptRemove);
        fraction = (float) (gets + unpacks + setups + removes) / (float) (3 * _aptInstall + _aptRemove);
        if (removes > 0 || _aptInstall == 0)
            count = [NSString localizedStringWithFormat:NSLocalizedString(@"Removing %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all"), (long) removes, (long) _aptRemove];
        else if (setups > 0)
            count = [NSString localizedStringWithFormat:NSLocalizedString(@"Setting up %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all"), (long) setups, (long) _aptInstall];
        else if (unpacks > 0)
            count = [NSString localizedStringWithFormat:NSLocalizedString(@"Unpacking %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all"), (long) unpacks, (long) _aptInstall];
        else
            count = [NSString localizedStringWithFormat:NSLocalizedString(@"Downloading %1$ld of %2$ld packages", @"Desktop setup progress; %1$ld packages done, %2$ld in all"), (long) gets, (long) _aptInstall];
    }
    _countLabel.text = count;
    _countLabel.hidden = count.length == 0;
    [_progressView setProgress:fraction animated:fraction > _progressView.progress];
}

// Whole lines only, so that a multi-byte character split across two reads is
// never decoded in halves, and the status line is seen whole.
- (void)consumeOutput:(NSData *)chunk atEnd:(BOOL)atEnd {
    [_pending appendData:chunk];
    const char *bytes = _pending.bytes;
    NSUInteger length = _pending.length, lineStart = 0;
    NSMutableString *text = [NSMutableString string];
    int status = INT_MIN;
    for (NSUInteger i = 0; i < length; i++) {
        if (bytes[i] != '\n')
            continue;
        NSString *line = [[NSString alloc] initWithBytes:bytes + lineStart length:i - lineStart encoding:NSUTF8StringEncoding]
            ?: [[NSString alloc] initWithBytes:bytes + lineStart length:i - lineStart encoding:NSISOLatin1StringEncoding] ?: @"";
        lineStart = i + 1;
        if ([line hasPrefix:ISHDesktopScriptDoneMarker]) {
            status = [line substringFromIndex:ISHDesktopScriptDoneMarker.length].intValue;
            continue;
        }
        for (NSString *part in [ISHDesktopPlainText(line) componentsSeparatedByString:@"\n"])
            [self noteProgressLine:part];
        [text appendString:line];
        [text appendString:@"\n"];
    }
    [_pending replaceBytesInRange:NSMakeRange(0, lineStart) withBytes:NULL length:0];
    if (atEnd && _pending.length > 0) {
        NSString *rest = [[NSString alloc] initWithData:_pending encoding:NSUTF8StringEncoding] ?: @"";
        [text appendString:rest];
        [_pending setLength:0];
    }
    [self appendOutput:ISHDesktopPlainText(text)];
    if (status != INT_MIN)
        [self finishWithStatus:status startError:0];
    else if (atEnd && _running)
        [self finishWithStatus:-1 startError:0]; // ended without saying how: stopped, or killed
}

- (void)stopScript {
    if (!_running || _stopRequested)
        return;
    _stopRequested = YES;
    [self appendOutput:[NSString stringWithFormat:@"\n%@\n", NSLocalizedString(@"Stopping…", @"Desktop setup: shown in the output while the script is being stopped")]];
    struct guest_process process = _process;
    __weak typeof(self) weakSelf = self;
    dispatch_async(ISHDesktopSetupQueue(), ^{
        struct guest_process stopping = process;
        guest_process_stop(&stopping);
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) strongSelf = weakSelf;
            if (strongSelf != nil && strongSelf->_running)
                [strongSelf finishWithStatus:-1 startError:0];
        });
    });
}

- (void)finishWithStatus:(int)status startError:(int)startError {
    BOOL wasRunning = _running;
    if (wasRunning)
        [self setRunning:NO];
    else if (!_started || startError == 0)
        return; // already finished
    BOOL stopped = _stopRequested;
    if (wasRunning && !stopped) {
        // The script is gone; let go of its pipes and reap it.
        struct guest_process process = _process;
        dispatch_async(ISHDesktopSetupQueue(), ^{
            struct guest_process done = process;
            guest_process_stop(&done);
        });
    }
    BOOL succeeded = status == 0 && startError == 0 && !stopped;
    NSString *summary;
    if (startError != 0)
        summary = [NSString stringWithFormat:NSLocalizedString(@"The script could not be started (error %d).", @"Desktop setup result; %d is an error number"), startError];
    else if (stopped)
        summary = NSLocalizedString(@"Stopped.", @"Desktop setup result: the user stopped the script");
    else if (succeeded)
        summary = NSLocalizedString(@"Finished.", @"Desktop setup result: the script succeeded");
    else
        summary = [NSString stringWithFormat:NSLocalizedString(@"The script failed (status %d). What went wrong is in its output above.", @"Desktop setup result; %d is an exit status"), status];
    [self appendOutput:[NSString stringWithFormat:@"\n%@\n", summary]];
    _stepLabel.text = summary;
    _countLabel.hidden = YES;
    if (succeeded)
        [_progressView setProgress:1.0f animated:YES];
    [_textView scrollRangeToVisible:NSMakeRange(_textView.textStorage.length, 0)];
    UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, summary);
    if (succeeded)
        [NSNotificationCenter.defaultCenter postNotificationName:ISHDesktopSetupDidChangeNotification object:nil];
    void (^completion)(BOOL) = _completion;
    _completion = nil;
    if (completion != nil)
        completion(succeeded);
}

- (void)dealloc {
    if (_running) {
        struct guest_process process = _process;
        dispatch_async(ISHDesktopSetupQueue(), ^{
            struct guest_process orphan = process;
            guest_process_stop(&orphan);
        });
        BOOL idle = _idleTimerWasDisabled;
        dispatch_async(dispatch_get_main_queue(), ^{
            UIApplication.sharedApplication.idleTimerDisabled = idle;
        });
    }
}

@end

typedef NS_ENUM(NSInteger, ISHDesktopSetupSection) {
    ISHDesktopSetupSectionDesktops,
    ISHDesktopSetupSectionExtras,
    ISHDesktopSetupSectionCount,
};

@implementation ISHDesktopSetupViewController {
    // What select-desktop.sh reports: which of the four are installed, and
    // which one the next session starts. nil until the first answer.
    NSSet<NSString *> *_Nullable _installed;
    NSString *_Nullable _selected;
    // What setup-wayland-extras.sh status and setup-gpu.sh --status report,
    // by the name in -extras: "installed", "partly installed" or "not
    // installed". nil until the first answer.
    NSDictionary<NSString *, NSString *> *_Nullable _extrasState;
    BOOL _probing, _probeFailed;
}

static NSArray<NSString *> *ISHDesktopNames(void) {
    return @[@"labwc", @"xfce", @"wayfire", @"sway"];
}

static NSString *ISHDesktopTitle(NSString *name) {
    if ([name isEqualToString:@"labwc"])
        return NSLocalizedString(@"Basic Desktop (labwc)", @"Desktop setup: desktop name");
    if ([name isEqualToString:@"xfce"])
        return @"Xfce";
    if ([name isEqualToString:@"wayfire"])
        return @"Wayfire";
    return @"Sway";
}

// The script that installs each. labwc and sway come together. Wayfire is
// told which panel the person chose (wayfirePanelSheet), so that it has
// nothing to ask.
static NSString *ISHDesktopInstallCommand(NSString *name) {
    if ([name isEqualToString:@"xfce"])
        return @"sh /AOK/tools/setup-xfce.sh";
    return @"sh /AOK/tools/setup-wayland.sh";
}

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self != nil)
        self.title = NSLocalizedString(@"Wayland Desktop", @"Desktop setup page title");
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    ISHSizeTableSectionTitlesOnMac(self.tableView);
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self probe];
}

// Asks the guest: `select-desktop.sh` with no argument lists the four with
// "installed" or "not installed", a star on the one that starts; the extras'
// and the GPU scripts' status lines ("games installed", "gpu not installed")
// follow in the same answer. None of the three installs anything to answer.
- (void)probe {
    if (_probing)
        return;
    _probing = YES;
    [self.tableView reloadData];
    __weak typeof(self) weakSelf = self;
    dispatch_async(ISHDesktopSetupQueue(), ^{
        NSMutableSet<NSString *> *installed = nil;
        NSMutableDictionary<NSString *, NSString *> *extrasState = nil;
        NSString *selected = nil;
        if ([AppDelegate ensureBooted] >= 0) {
            struct guest_command_result result = {0};
            int rc = run_guest_command_capture("sh /AOK/tools/select-desktop.sh 2>&1; "
                                               "sh /AOK/tools/setup-wayland-extras.sh status 2>&1; "
                                               "sh /AOK/tools/setup-gpu.sh --status 2>&1",
                                               NULL, 60000, 16384, &result);
            if (rc == 0 && result.launched && result.output != NULL) {
                installed = [NSMutableSet set];
                extrasState = [NSMutableDictionary dictionary];
                NSArray<NSString *> *extrasNames = [[self extras] valueForKey:@"name"];
                NSString *output = [[NSString alloc] initWithBytes:result.output length:result.output_len encoding:NSUTF8StringEncoding] ?: @"";
                for (NSString *line in [output componentsSeparatedByString:@"\n"]) {
                    NSArray<NSString *> *words = [[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]
                        componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                    words = [words filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"length > 0"]];
                    if (words.count >= 2 && [extrasNames containsObject:words[0]]) {
                        extrasState[words[0]] = [[words subarrayWithRange:NSMakeRange(1, words.count - 1)] componentsJoinedByString:@" "];
                        continue;
                    }
                    BOOL starred = words.count > 0 && [words[0] isEqualToString:@"*"];
                    if (starred)
                        words = [words subarrayWithRange:NSMakeRange(1, words.count - 1)];
                    if (words.count < 2 || ![ISHDesktopNames() containsObject:words[0]])
                        continue;
                    if ([words[1] isEqualToString:@"installed"])
                        [installed addObject:words[0]];
                    if (starred)
                        selected = words[0];
                }
            }
            free(result.output);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) strongSelf = weakSelf;
            if (strongSelf == nil)
                return;
            strongSelf->_probing = NO;
            strongSelf->_probeFailed = installed == nil;
            strongSelf->_installed = installed;
            strongSelf->_extrasState = extrasState;
            strongSelf->_selected = selected;
            [strongSelf.tableView reloadData];
        });
    });
}

- (NSArray<NSDictionary<NSString *, NSString *> *> *)extras {
    return @[
        @{@"name": @"games", @"title": NSLocalizedString(@"Games", @"Desktop setup: a set of extra programs"), @"command": @"sh /AOK/tools/setup-wayland-extras.sh games"},
        @{@"name": @"tools", @"title": NSLocalizedString(@"Tools", @"Desktop setup: a set of extra programs"), @"command": @"sh /AOK/tools/setup-wayland-extras.sh tools"},
        @{@"name": @"x11", @"title": NSLocalizedString(@"X11 Programs", @"Desktop setup: a set of extra programs"), @"command": @"sh /AOK/tools/setup-wayland-extras.sh x11"},
        @{@"name": @"gpu", @"title": NSLocalizedString(@"GPU Drivers", @"Desktop setup: installs the GPU drivers"), @"command": @"sh /AOK/tools/setup-gpu.sh"},
    ];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return ISHDesktopSetupSectionCount;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == ISHDesktopSetupSectionDesktops)
        return (NSInteger) ISHDesktopNames().count;
    return (NSInteger) [self extras].count;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == ISHDesktopSetupSectionDesktops)
        return NSLocalizedString(@"Desktops", @"Desktop setup section header");
    return NSLocalizedString(@"More Programs", @"Desktop setup section header");
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == ISHDesktopSetupSectionDesktops) {
        if (_probeFailed)
            return NSLocalizedString(@"The Linux system did not answer. It has to be running for a desktop to be installed in it.", @"Desktop setup footer when the guest cannot be asked");
        return [NSString stringWithFormat:@"%@ %@",
                NSLocalizedString(@"Tap a desktop to install it in the filesystem that is running, or to make it the one the Wayland display starts. Installing downloads packages and takes several minutes; keep AOK-Workstation open until it finishes. Wayfire needs Devuan and the GPU.", @"Desktop setup footer"),
                NSLocalizedString(@"To remove an installed desktop, swipe left on it, or touch and hold it.", @"Desktop setup footer, second sentence")];
    }
    return NSLocalizedString(@"Programs for the desktop's Applications menu, and the drivers that let the desktop and its programs use the GPU.", @"Desktop setup footer for the extra programs");
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    if (indexPath.section == ISHDesktopSetupSectionDesktops) {
        NSString *name = ISHDesktopNames()[(NSUInteger) indexPath.row];
        cell.textLabel.text = ISHDesktopTitle(name);
        if (_installed == nil) {
            cell.detailTextLabel.text = _probing ? NSLocalizedString(@"Checking…", @"Desktop setup: state while asking the guest") : @"";
        } else if ([_installed containsObject:name]) {
            BOOL selected = [name isEqualToString:_selected];
            cell.detailTextLabel.text = selected
                ? NSLocalizedString(@"Starts", @"Desktop setup: the desktop the Wayland display starts")
                : NSLocalizedString(@"Installed", @"Desktop setup: desktop state");
            cell.accessoryType = selected ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
        } else {
            cell.detailTextLabel.text = NSLocalizedString(@"Not Installed", @"Desktop setup: desktop state");
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        }
    } else {
        // As the desktops show theirs. Tapping an installed set still runs
        // its script, which brings it up to date.
        NSDictionary<NSString *, NSString *> *extra = [self extras][(NSUInteger) indexPath.row];
        cell.textLabel.text = extra[@"title"];
        NSString *state = _extrasState[extra[@"name"]];
        if (_extrasState == nil || state == nil) {
            cell.detailTextLabel.text = _probing ? NSLocalizedString(@"Checking…", @"Desktop setup: state while asking the guest") : @"";
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        } else if ([state isEqualToString:@"installed"]) {
            cell.detailTextLabel.text = NSLocalizedString(@"Installed", @"Desktop setup: desktop state");
            cell.accessoryType = UITableViewCellAccessoryNone;
        } else if ([state isEqualToString:@"partly installed"]) {
            cell.detailTextLabel.text = NSLocalizedString(@"Partly Installed", @"Desktop setup: a set of extra programs, some of whose packages did not install");
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        } else {
            cell.detailTextLabel.text = NSLocalizedString(@"Not Installed", @"Desktop setup: desktop state");
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        }
    }
    cell.accessibilityTraits |= UIAccessibilityTraitButton;
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (void)confirmRunning:(NSString *)title command:(NSString *)command fromCell:(UITableViewCell *)cell {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:title
                                                         message:[AppDelegate bootedRootIsNative]
        ? NSLocalizedString(@"Native mode has no desktop of its own, so this goes into a second filesystem named Devuan (installed the first time) and runs from there. It downloads packages and takes several minutes. Keep AOK-Workstation open until it finishes.", @"Desktop setup in native mode: confirmation before installing")
        : NSLocalizedString(@"This downloads packages into the filesystem that is running and takes several minutes. Keep AOK-Workstation open until it finishes.", @"Desktop setup: confirmation before installing")];
    __weak typeof(self) weakSelf = self;
    [sheet addActionWithTitle:NSLocalizedString(@"Install", @"Desktop setup: confirm button")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [weakSelf pushScript:title command:command];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:cell sourceRect:cell.bounds];
}

- (void)pushScript:(NSString *)title command:(NSString *)command {
    ISHDesktopScriptViewController *runner = [[ISHDesktopScriptViewController alloc] initWithTitle:title command:command completion:nil];
    [self.navigationController pushViewController:runner animated:YES];
}

// Wayfire comes with a choice of panel (setup-wayfire.sh --panel). The
// install asks it here, in place of the confirmation the others get.
- (void)wayfirePanelSheetFromCell:(UITableViewCell *)cell {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:ISHDesktopTitle(@"wayfire")
                                                         message:[AppDelegate bootedRootIsNative]
        ? NSLocalizedString(@"Choose Wayfire's panel. This downloads packages into the Devuan filesystem (installed the first time) and takes several minutes; keep AOK-Workstation open until it finishes. With both, select-desktop.sh --panel switches between them later.", @"Desktop setup in native mode: Wayfire install, the panel choice")
        : NSLocalizedString(@"Choose Wayfire's panel. This downloads packages into the filesystem that is running and takes several minutes; keep AOK-Workstation open until it finishes. With both, select-desktop.sh --panel switches between them later.", @"Desktop setup: Wayfire install, the panel choice")];
    NSArray<NSArray<NSString *> *> *panels = @[
        @[NSLocalizedString(@"Install with the Fast Panel", @"Desktop setup: Wayfire with the faster wf-panel"), @"fast"],
        @[NSLocalizedString(@"Install with Waybar", @"Desktop setup: Wayfire with waybar as its panel"), @"waybar"],
        @[NSLocalizedString(@"Install with Both Panels", @"Desktop setup: Wayfire with the fast wf-panel and waybar"), @"both"],
        @[NSLocalizedString(@"Install with the Packaged Panel", @"Desktop setup: Wayfire with the distribution's own wf-panel"), @"stock"],
    ];
    __weak typeof(self) weakSelf = self;
    for (NSArray<NSString *> *panel in panels) {
        NSString *command = [@"sh /AOK/tools/setup-wayfire.sh --panel " stringByAppendingString:panel[1]];
        [sheet addActionWithTitle:panel[0] style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            [weakSelf pushScript:ISHDesktopTitle(@"wayfire") command:command];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:cell sourceRect:cell.bounds];
}

// Removing a desktop takes out its own packages (select-desktop.sh --remove,
// GH #646); what the other desktops and programs use stays.
- (BOOL)canRemoveDesktopAtIndexPath:(NSIndexPath *)indexPath {
    return indexPath.section == ISHDesktopSetupSectionDesktops && _installed != nil
        && [_installed containsObject:ISHDesktopNames()[(NSUInteger) indexPath.row]];
}

- (void)confirmRemovingDesktopAtIndexPath:(NSIndexPath *)indexPath {
    NSString *name = ISHDesktopNames()[(NSUInteger) indexPath.row];
    UITableViewCell *cell = [self.tableView cellForRowAtIndexPath:indexPath];
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:[NSString stringWithFormat:NSLocalizedString(@"Remove %@?", @"Desktop setup: confirmation title; %@ is the desktop's name"), ISHDesktopTitle(name)]
                                                         message:NSLocalizedString(@"This removes the desktop's own packages from the filesystem that is running. Whatever other desktops and programs still use stays installed.", @"Desktop setup: confirmation before removing a desktop")];
    __weak typeof(self) weakSelf = self;
    [sheet addActionWithTitle:NSLocalizedString(@"Remove", @"Desktop setup: button that removes a desktop")
                        style:UIAlertActionStyleDestructive
                      handler:^(__unused UIAlertAction *action) {
        [weakSelf pushScript:[NSString stringWithFormat:NSLocalizedString(@"Remove %@", @"Desktop setup: title of the page that removes a desktop; %@ is its name"), ISHDesktopTitle(name)]
                     command:[@"sh /AOK/tools/select-desktop.sh --remove " stringByAppendingString:name]];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil];
    if (cell != nil)
        [sheet presentFromViewController:self sourceView:cell sourceRect:cell.bounds];
    else
        [sheet presentFromViewController:self sourceView:self.tableView sourceRect:self.tableView.bounds];
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tableView trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (![self canRemoveDesktopAtIndexPath:indexPath])
        return nil;
    __weak typeof(self) weakSelf = self;
    UIContextualAction *remove = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                         title:NSLocalizedString(@"Remove", @"Desktop setup: button that removes a desktop")
                                                                       handler:^(__unused UIContextualAction *action, __unused UIView *view, void (^done)(BOOL)) {
        done(YES);
        [weakSelf confirmRemovingDesktopAtIndexPath:indexPath];
    }];
    UISwipeActionsConfiguration *configuration = [UISwipeActionsConfiguration configurationWithActions:@[remove]];
    configuration.performsFirstActionWithFullSwipe = NO;
    return configuration;
}

- (UIContextMenuConfiguration *)tableView:(UITableView *)tableView contextMenuConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath point:(CGPoint)point {
    if (![self canRemoveDesktopAtIndexPath:indexPath])
        return nil;
    __weak typeof(self) weakSelf = self;
    return [UIContextMenuConfiguration configurationWithIdentifier:nil previewProvider:nil actionProvider:^UIMenu *(__unused NSArray<UIMenuElement *> *suggested) {
        UIAction *remove = [UIAction actionWithTitle:NSLocalizedString(@"Remove…", @"Desktop setup: menu item that removes a desktop")
                                               image:[UIImage systemImageNamed:@"trash"]
                                          identifier:nil
                                             handler:^(__unused UIAction *action) {
            [weakSelf confirmRemovingDesktopAtIndexPath:indexPath];
        }];
        remove.attributes = UIMenuElementAttributesDestructive;
        return [UIMenu menuWithChildren:@[remove]];
    }];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    if (indexPath.section == ISHDesktopSetupSectionExtras) {
        NSDictionary<NSString *, NSString *> *extra = [self extras][(NSUInteger) indexPath.row];
        [self confirmRunning:extra[@"title"] command:extra[@"command"] fromCell:cell];
        return;
    }
    if (_installed == nil)
        return; // not known yet, or the guest did not answer
    NSString *name = ISHDesktopNames()[(NSUInteger) indexPath.row];
    if (![_installed containsObject:name]) {
        if ([name isEqualToString:@"wayfire"])
            [self wayfirePanelSheetFromCell:cell];
        else
            [self confirmRunning:ISHDesktopTitle(name) command:ISHDesktopInstallCommand(name) fromCell:cell];
        return;
    }
    if ([name isEqualToString:_selected])
        return;
    // Installed, and not the one that starts: make it so. Quick, and with
    // nothing to show but the new checkmark.
    // The status comes back in the output, on a line of its own: the guest's
    // init is the command's parent as well, and when it reaps the command
    // first the capture has no exit status to give.
    NSString *command = [NSString stringWithFormat:@"sh /AOK/tools/select-desktop.sh %@ 2>&1; echo; echo %@ $?", name, ISHDesktopScriptDoneMarker];
    __weak typeof(self) weakSelf = self;
    dispatch_async(ISHDesktopSetupQueue(), ^{
        struct guest_command_result result = {0};
        int rc = run_guest_command_capture(command.UTF8String, NULL, 30000, 4096, &result);
        NSString *output = result.output != NULL
            ? [[NSString alloc] initWithBytes:result.output length:result.output_len encoding:NSUTF8StringEncoding] : nil;
        free(result.output);
        BOOL ok = NO;
        NSRange marker = [output rangeOfString:ISHDesktopScriptDoneMarker options:NSBackwardsSearch];
        if (rc == 0 && marker.location != NSNotFound) {
            ok = [output substringFromIndex:NSMaxRange(marker)].intValue == 0;
            output = [[output substringToIndex:marker.location] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) strongSelf = weakSelf;
            if (strongSelf == nil)
                return;
            if (!ok) {
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:ISHDesktopTitle(name)
                                                                               message:output.length > 0 ? output : NSLocalizedString(@"The Linux system did not answer. It has to be running for a desktop to be installed in it.", @"Desktop setup footer when the guest cannot be asked")
                                                                        preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button") style:UIAlertActionStyleDefault handler:nil]];
                [strongSelf presentViewController:alert animated:YES completion:nil];
            } else {
                [NSNotificationCenter.defaultCenter postNotificationName:ISHDesktopSetupDidChangeNotification object:nil];
            }
            [strongSelf probe];
        });
    });
}

@end
