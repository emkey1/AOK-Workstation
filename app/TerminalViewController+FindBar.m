//
//  TerminalViewController+FindBar.m
//  AOK-Workstation
//
//  The scrollback search bar: hterm does the searching; this is the native
//  field and buttons over the terminal.
//

#import "TerminalViewControllerInternal.h"
#import <os/log.h>
#import "AppDelegate.h"
#import "UIApplication+OpenURL.h"
#import "TerminalView.h"
#import "BarButton.h"
#import "ArrowBarButton.h"
#import "UserPreferences.h"
#import "AboutViewController.h"
#import "CurrentRoot.h"
#import "Diagnostics.h"
#import "ExternalDisplaySceneDelegate.h"
#import "Roots.h"
#import "NSObject+SaneKVO.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "ShellFileBrowser.h"
#import "Snippets.h"
#import "SceneDelegate.h"
#import <GameController/GameController.h>
#import <objc/runtime.h>
#include "kernel/init.h"
#include "kernel/task.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include "kernel/fs.h"
#include "fs/devices.h"
#include "fs/path.h"

@implementation TerminalViewController (FindBar)

// MARK: Scrollback search
//
// The search itself is hterm's (see the find* exports in term.js); this is only
// the chrome. The query lives in a native UITextField rather than hterm's own
// find-bar input because focusing anything inside the WKWebView fights
// TerminalView for first responder.

static const CGFloat kFindBarHeight = 44;

- (UIButton *)_findBarButtonWithSymbol:(NSString *)symbolName fallback:(NSString *)fallback action:(SEL)action accessibilityLabel:(NSString *)label accessibilityHint:(NSString *)hint {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityLabel = label;
    button.accessibilityHint = hint;
    UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightSemibold];
    UIImage *image = [UIImage systemImageNamed:symbolName withConfiguration:config];
    if (image != nil) {
        [button setImage:image forState:UIControlStateNormal];
    } else {
        [button setTitle:fallback forState:UIControlStateNormal];
    }
    [button addTarget:self action:action forControlEvents:UIControlEventPrimaryActionTriggered];
    [button.widthAnchor constraintEqualToConstant:32].active = YES;
    return button;
}

- (void)_installFindBar {
    UIVisualEffectView *bar = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemChromeMaterial]];
    bar.translatesAutoresizingMaskIntoConstraints = NO;
    bar.hidden = YES;
    bar.layer.cornerRadius = 10;
    bar.layer.masksToBounds = YES;
    [self.view addSubview:bar];
    self.findBar = bar;

    UITextField *field = [[UITextField alloc] init];
    field.translatesAutoresizingMaskIntoConstraints = NO;
    field.placeholder = NSLocalizedString(@"Find in scrollback", @"Find bar field placeholder");
    field.accessibilityLabel = NSLocalizedString(@"Find in scrollback", @"Find bar field placeholder");
    field.borderStyle = UITextBorderStyleNone;
    field.clearButtonMode = UITextFieldViewModeWhileEditing;
    field.returnKeyType = UIReturnKeySearch;
    field.enablesReturnKeyAutomatically = NO;
    field.autocorrectionType = UITextAutocorrectionTypeNo;
    field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    field.spellCheckingType = UITextSpellCheckingTypeNo;
    field.smartQuotesType = UITextSmartQuotesTypeNo;
    field.smartDashesType = UITextSmartDashesTypeNo;
    field.font = [UIFont systemFontOfSize:15];
    field.delegate = self;
    [field addTarget:self action:@selector(_findFieldDidChange:) forControlEvents:UIControlEventEditingChanged];
    [bar.contentView addSubview:field];
    self.findField = field;

    UILabel *count = [[UILabel alloc] init];
    count.translatesAutoresizingMaskIntoConstraints = NO;
    count.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightRegular];
    count.textAlignment = NSTextAlignmentRight;
    count.text = @"";
    count.isAccessibilityElement = NO;
    [count setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [count setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [bar.contentView addSubview:count];
    self.findCountLabel = count;

    self.findPreviousButton = [self _findBarButtonWithSymbol:@"chevron.up" fallback:@"↑"
                                                      action:@selector(findPrevious:)
                                          accessibilityLabel:NSLocalizedString(@"Previous match", @"Find bar button")
                                           accessibilityHint:NSLocalizedString(@"Navigates to the previous occurrence of the search term.", @"Find bar button hint")];
    self.findNextButton = [self _findBarButtonWithSymbol:@"chevron.down" fallback:@"↓"
                                                  action:@selector(findNext:)
                                      accessibilityLabel:NSLocalizedString(@"Next match", @"Find bar button")
                                       accessibilityHint:NSLocalizedString(@"Navigates to the next occurrence of the search term.", @"Find bar button hint")];
    self.findCloseButton = [self _findBarButtonWithSymbol:@"xmark" fallback:@"✕"
                                                   action:@selector(hideFindBar:)
                                       accessibilityLabel:NSLocalizedString(@"Close find bar", @"Find bar button")
                                        accessibilityHint:NSLocalizedString(@"Dismisses the search bar.", @"Find bar button hint")];
    for (UIButton *button in @[self.findPreviousButton, self.findNextButton, self.findCloseButton]) {
        [bar.contentView addSubview:button];
    }

    [NSLayoutConstraint activateConstraints:@[
        [bar.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:6],
        [bar.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:8],
        [bar.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-8],
        [bar.heightAnchor constraintEqualToConstant:kFindBarHeight],

        [field.leadingAnchor constraintEqualToAnchor:bar.contentView.leadingAnchor constant:12],
        [field.centerYAnchor constraintEqualToAnchor:bar.contentView.centerYAnchor],
        [count.leadingAnchor constraintEqualToAnchor:field.trailingAnchor constant:8],
        [count.centerYAnchor constraintEqualToAnchor:bar.contentView.centerYAnchor],
        [self.findPreviousButton.leadingAnchor constraintEqualToAnchor:count.trailingAnchor constant:4],
        [self.findPreviousButton.centerYAnchor constraintEqualToAnchor:bar.contentView.centerYAnchor],
        [self.findNextButton.leadingAnchor constraintEqualToAnchor:self.findPreviousButton.trailingAnchor],
        [self.findNextButton.centerYAnchor constraintEqualToAnchor:bar.contentView.centerYAnchor],
        [self.findCloseButton.leadingAnchor constraintEqualToAnchor:self.findNextButton.trailingAnchor],
        [self.findCloseButton.centerYAnchor constraintEqualToAnchor:bar.contentView.centerYAnchor],
        [self.findCloseButton.trailingAnchor constraintEqualToAnchor:bar.contentView.trailingAnchor constant:-6],
    ]];

    __weak typeof(self) weakSelf = self;
    self.termView.findResultsDidChange = ^(NSInteger matches, NSInteger ordinal) {
        [weakSelf _updateFindCount:matches ordinal:ordinal];
    };
}

- (void)_updateFindCount:(NSInteger)matches ordinal:(NSInteger)ordinal {
    if (self.findField.text.length == 0) {
        self.findCountLabel.text = @"";
    } else if (matches == 0) {
        self.findCountLabel.text = NSLocalizedString(@"No results", @"Find bar match count when nothing matches");
    } else if (ordinal < 0) {
        // Still batching, or nothing selected yet: report the running total.
        self.findCountLabel.text = [NSString stringWithFormat:@"%ld", (long) matches];
    } else {
        self.findCountLabel.text = [NSString stringWithFormat:@"%ld/%ld", (long) (ordinal + 1), (long) matches];
    }
    BOOL enabled = matches > 0;
    self.findPreviousButton.enabled = enabled;
    self.findNextButton.enabled = enabled;
    self.findField.accessibilityValue = self.findCountLabel.text;
}

- (void)showFindBar:(id)sender {
    if (self.terminal == nil)
        return;
    if (self.findBarVisible) {
        // ⌘F with the bar already up re-focuses and selects, the way every other
        // find bar behaves, so a second ⌘F starts a new query instead of nothing.
        [self.findField becomeFirstResponder];
        [self.findField selectAll:nil];
        return;
    }
    self.findBarVisible = YES;
    self.findBar.hidden = NO;
    self.findBar.alpha = 0;
    [self _updateFindBarStyle];
    [self.termView findOpen];
    [self.findField becomeFirstResponder];
    [UIView animateWithDuration:0.15 animations:^{
        self.findBar.alpha = 1;
    }];
    // Carry the previous query over, and re-run it against the current scrollback.
    if (self.findField.text.length > 0) {
        [self.termView findSetText:self.findField.text];
        [self.findField selectAll:nil];
    } else {
        [self _updateFindCount:0 ordinal:-1];
    }
}

- (void)hideFindBar:(id)sender {
    if (!self.findBarVisible)
        return;
    self.findBarVisible = NO;
    [self.termView findClose];
    [self.findField resignFirstResponder];
    [UIView animateWithDuration:0.15 animations:^{
        self.findBar.alpha = 0;
    } completion:^(BOOL finished) {
        if (!self.findBarVisible)
            self.findBar.hidden = YES;
    }];
    [self focusTerminal];
}

- (void)_findFieldDidChange:(UITextField *)field {
    [self.termView findSetText:field.text];
    if (field.text.length == 0)
        [self _updateFindCount:0 ordinal:-1];
}

- (void)findNext:(id)sender {
    [self.termView findNext];
}

- (void)findPrevious:(id)sender {
    [self.termView findPrevious];
}

- (void)_updateFindBarStyle {
    BOOL light = UserPreferences.shared.keyboardAppearance == UIKeyboardAppearanceLight;
    self.findField.keyboardAppearance = UserPreferences.shared.keyboardAppearance;
    self.findBar.effect = [UIBlurEffect effectWithStyle:light ? UIBlurEffectStyleSystemChromeMaterialLight
                                                              : UIBlurEffectStyleSystemChromeMaterialDark];
    UIColor *textColor = light ? UIColor.blackColor : UIColor.whiteColor;
    self.findField.textColor = textColor;
    self.findCountLabel.textColor = [textColor colorWithAlphaComponent:0.6];
    UIColor *tint = light ? UIColor.blackColor : UIColor.whiteColor;
    self.findPreviousButton.tintColor = tint;
    self.findNextButton.tintColor = tint;
    self.findCloseButton.tintColor = tint;
}

// Return runs the search forward, matching Safari and Xcode. Returning NO keeps
// the keyboard up so you can step through matches without re-opening it.
- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self.termView findNext];
    return NO;
}

@end
