//
//  TerminalViewController+Switcher.m
//  AOK-Workstation
//
//  The terminal switcher: the names terminals are listed by and the menu
//  that switches between them.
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

@implementation TerminalViewController (Switcher)

- (NSString *)terminalDisplayName:(Terminal *)terminal {
    if (terminal == nil)
        return NSLocalizedString(@"Unknown Terminal", @"Terminal switcher entry");
    if (terminal == self.sessionTerminal)
        return [NSString stringWithFormat:NSLocalizedString(@"Session Shell (pts/%d)", @"Terminal switcher entry; %d is a pts number"), terminal.number];
    if ([self isConsoleTerminal:terminal])
        return [self consoleDisplayName];
    if (terminal.type == TTY_CONSOLE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"Terminal (tty%d)", @"Terminal switcher entry; %d is a tty number"), terminal.number];
    if (terminal.type == TTY_PSEUDO_SLAVE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"Pseudo Terminal (pts/%d)", @"Terminal switcher entry; %d is a pts number"), terminal.number];
    return [NSString stringWithFormat:NSLocalizedString(@"Terminal (%d:%d)", @"Terminal switcher entry; device major:minor"), terminal.type, terminal.number];
}

- (IBAction)showTerminalSwitcherFromButton:(id)sender {
    UIView *sourceView = [sender isKindOfClass:UIView.class] ? sender : self.infoButton;
    [self presentTerminalSwitcherFromView:sourceView];
}

- (void)showTerminalSwitcher:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;

    [self presentTerminalSwitcherFromView:recognizer.view];
}

- (void)presentTerminalSwitcherFromView:(UIView *)sourceView {
    if (sourceView == nil)
        sourceView = self.infoButton;

    ISHActionSheet *alert = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Switch Terminal", @"Terminal switcher title")
                                                         message:NSLocalizedString(@"Boot via init creates both a session shell and system consoles.", @"Terminal switcher message")];

    Terminal *sessionTerminal = self.sessionTerminal;
    if (sessionTerminal != nil) {
        NSString *title = (self.terminal == sessionTerminal)
            ? [NSString stringWithFormat:NSLocalizedString(@"%@ (Current)", @"Terminal switcher entry for the terminal being shown; %@ is its name"), [self terminalDisplayName:sessionTerminal]]
            : [self terminalDisplayName:sessionTerminal];
        [alert addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            self.terminal = sessionTerminal;
        }];
    }

    Terminal *consoleTerminal = [self currentConsoleTerminal];
    if (consoleTerminal != nil && consoleTerminal.type != TTY_CONSOLE_MAJOR) {
        NSString *title = [self.terminal.uuid isEqual:consoleTerminal.uuid]
            ? [NSString stringWithFormat:NSLocalizedString(@"%@ (Current)", @"Terminal switcher entry for the terminal being shown; %@ is its name"), [self terminalDisplayName:consoleTerminal]]
            : [self terminalDisplayName:consoleTerminal];
        [alert addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            self.terminal = consoleTerminal;
        }];
    }

    for (int i = 1; i <= 7; i++) {
        Terminal *console = [Terminal terminalWithType:TTY_CONSOLE_MAJOR number:i];
        NSString *title = [self.terminal.uuid isEqual:console.uuid]
            ? [NSString stringWithFormat:NSLocalizedString(@"%@ (Current)", @"Terminal switcher entry for the terminal being shown; %@ is its name"), [self terminalDisplayName:console]]
            : [self terminalDisplayName:console];
        [alert addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            self.terminal = console;
        }];
    }

    // Snippets live behind a long press on the Paste key, which is in the
    // accessory bar -- and this button only appears when there is no accessory
    // bar, which is exactly the case a hardware keyboard produces. Without an
    // entry here the library is unreachable by touch on the setup most likely
    // to want it, and inside Workspace there is no bar to long-press at all.
    [alert addActionWithTitle:NSLocalizedString(@"Snippets…", @"Terminal switcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self showSnippets:nil];
    }];
    [alert addActionWithTitle:NSLocalizedString(@"Find in Scrollback…", @"Terminal switcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self showFindBar:nil];
    }];

    if (ISHLLMClientEnabled()) {
        [alert addActionWithTitle:NSLocalizedString(@"LLM Chat", @"Terminal switcher action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:ISHCreateLLMClientViewController()];
            [self presentViewController:navigationController animated:YES completion:nil];
        }];
        NSString *terminalContext = Terminal_debugReadRows(self.terminal.type, self.terminal.number, 80) ?: @"";
        [alert addActionWithTitle:NSLocalizedString(@"LLM: Explain Current Terminal", @"Terminal switcher action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            NSString *prompt = [NSString stringWithFormat:@"Explain the important details in this terminal output. If there is an error, identify the likely cause.\n\nTerminal output:\n```text\n%@\n```", terminalContext];
            UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:ISHCreateLLMClientViewControllerWithInitialPrompt(prompt)];
            [self presentViewController:navigationController animated:YES completion:nil];
        }];
        [alert addActionWithTitle:NSLocalizedString(@"LLM: Suggest Fix", @"Terminal switcher action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            NSString *prompt = [NSString stringWithFormat:@"Find the most likely error in this terminal output and suggest concrete commands or edits to fix it.\n\nTerminal output:\n```text\n%@\n```", terminalContext];
            UINavigationController *navigationController = [[UINavigationController alloc] initWithRootViewController:ISHCreateLLMClientViewControllerWithInitialPrompt(prompt)];
            [self presentViewController:navigationController animated:YES completion:nil];
        }];
    }

    [alert addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button")
                        style:UIAlertActionStyleCancel
                      handler:nil];
    [alert presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

@end
