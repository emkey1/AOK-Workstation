//
//  WorkspaceStatus.m
//  AOK-Workstation
//
//  The Status applet: the guest's recent logs.
//

#include "kernel/init.h"
#import "WorkspaceInternal.h"

// Guest log reads run /bin/sh in the guest via run_guest_command_capture, which repoints
// the kernel's `current`, so they must run on a dedicated host thread (never a guest task
// thread). Serialize them on one queue so overlapping refreshes can't race.
static dispatch_queue_t ISHWorkspaceLogReaderQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("app.ish.workspace.logreader", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

// Cmd+= / Cmd+- / Cmd+0 (WorkspaceTextScalable). The log is a -workspaceThemeTextView, which the
// base class re-fonts, in a card that fills the window and scrolls it, so nothing here needs an
// override. The header stays: the RECENT LOGS caption and the log file's path title the card.
@interface WorkspaceStatusToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceStatusToolViewController {
    UILabel *_sourceLabel;
    UITextView *_logTextView;
    NSTimer *_timer;
    NSUInteger _refreshGeneration;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Logs", @"Logs tool title");

    UIView *card = [self workspaceThemeCardView];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    [self.toolContentView addSubview:card];

    UIStackView *cardStack = [UIStackView new];
    cardStack.translatesAutoresizingMaskIntoConstraints = NO;
    cardStack.axis = UILayoutConstraintAxisVertical;
    cardStack.spacing = 6;
    [card addSubview:cardStack];

    [cardStack addArrangedSubview:[self workspaceTileHeaderRowWithIcon:@"doc.text" caption:NSLocalizedString(@"RECENT LOGS", @"Logs tool section caption") trailingLabel:&_sourceLabel]];
    _sourceLabel.textAlignment = NSTextAlignmentRight;

    // The log text view fills the (resizable) window below the fixed header and scrolls
    // internally, so resizing the window changes how much of the log is visible.
    _logTextView = [self workspaceThemeTextView];
    _logTextView.scrollEnabled = YES;
    _logTextView.alwaysBounceVertical = YES;
    [_logTextView setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisVertical];
    [_logTextView setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisVertical];
    [cardStack addArrangedSubview:_logTextView];

    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor constant:6],
        [card.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor constant:6],
        [card.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor constant:-6],
        [card.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor constant:-6],
        [cardStack.topAnchor constraintEqualToAnchor:card.topAnchor constant:10],
        [cardStack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
        [cardStack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [cardStack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-10],
    ]];

    _sourceLabel.text = NSLocalizedString(@"reading…", @"Logs tool source label while loading");
    _logTextView.text = NSLocalizedString(@"Loading recent log entries…", @"Logs tool status while loading");
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshLogs];
    [_timer invalidate];
    _timer = [NSTimer scheduledTimerWithTimeInterval:20.0
                                              target:self
                                            selector:@selector(refreshLogs)
                                            userInfo:nil
                                             repeats:YES];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)refreshLogs {
    NSUInteger generation = ++_refreshGeneration;
    // Probe the conventional log locations across rootfs's (Alpine writes /var/log/messages,
    // Devuan/Debian write /var/log/syslog), then fall back to the newest non-empty file in
    // /var/log. Running it as a guest shell snippet keeps it rootfs-agnostic.
    static NSString *const script =
        @"for f in /var/log/messages /var/log/syslog /var/log/dmesg /var/log/auth.log; do "
        @"[ -s \"$f\" ] && { printf '== %s ==\\n' \"$f\"; tail -n 200 \"$f\"; exit 0; }; done; "
        @"for f in $(ls -1t /var/log 2>/dev/null); do p=\"/var/log/$f\"; "
        @"[ -f \"$p\" ] && [ -s \"$p\" ] && { printf '== %s ==\\n' \"$p\"; tail -n 200 \"$p\"; exit 0; }; done; "
        @"echo __NOLOGS__";
    dispatch_async(ISHWorkspaceLogReaderQueue(), ^{
        struct guest_command_result result;
        memset(&result, 0, sizeof(result));
        int rc = run_guest_command_capture(script.UTF8String, NULL, 6000, 64 * 1024, &result);
        BOOL launched = (rc >= 0 && result.launched);
        NSString *captured = nil;
        if (launched && result.output != NULL && result.output_len > 0)
            captured = [[NSString alloc] initWithBytes:result.output length:result.output_len encoding:NSUTF8StringEncoding];
        if (result.output != NULL)
            free(result.output);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (generation != self->_refreshGeneration)
                return;
            [self applyLogText:captured launched:launched];
        });
    });
}

- (void)applyLogText:(NSString *)captured launched:(BOOL)launched {
    if (!launched) {
        _sourceLabel.text = NSLocalizedString(@"guest", @"Logs tool source label");
        _logTextView.text = NSLocalizedString(@"The guest system isn't running yet. Start a shell or console, then recent log lines will appear here.", @"Logs tool message");
        return;
    }
    NSString *trimmed = [(captured ?: @"") stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length == 0 || [trimmed containsString:@"__NOLOGS__"]) {
        _sourceLabel.text = @"/var/log";
        _logTextView.text = NSLocalizedString(@"No populated log files under /var/log. Many minimal rootfs's don't run a syslog daemon by default.", @"Logs tool message");
        return;
    }
    NSMutableArray<NSString *> *lines = [[trimmed componentsSeparatedByString:@"\n"] mutableCopy];
    NSString *source = @"/var/log";
    if (lines.count > 0 && [lines.firstObject hasPrefix:@"== "]) {
        source = [[[lines.firstObject stringByReplacingOccurrencesOfString:@"== " withString:@""]
                   stringByReplacingOccurrencesOfString:@" ==" withString:@""]
                  stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        [lines removeObjectAtIndex:0];
    }
    _sourceLabel.text = source;
    _logTextView.text = lines.count > 0 ? [lines componentsJoinedByString:@"\n"] : NSLocalizedString(@"(log file is empty)", @"Logs tool message");
}

@end
