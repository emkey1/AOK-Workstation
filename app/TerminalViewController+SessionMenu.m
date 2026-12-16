//
//  TerminalViewController+SessionMenu.m
//  AOK-Workstation
//
//  The session menu and saving a session to disk: the save button on the
//  accessory bar, the long-press menu, the key command and the progress HUD.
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

@implementation TerminalViewController (SessionMenu)

// Suspend to disk, on the accessory bar.
//
// iPad only, and hidden unless the preference is on. The bar is tight enough
// that desktop switching was given to a long-press rather than a key of its own
// (see the arrowKey handler), so it does not get a permanent button for a
// feature that is off by default -- the Workspace root menu carries the always
// present entry, which is where someone LEARNS the feature exists. This is the
// other half: once you have opted in, saving before you put the iPad down is
// one tap instead of five.
- (void)_installSaveSessionButton {
    if (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone)
        return;

    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityLabel = NSLocalizedString(@"Save Session", @"Accessibility label for the save session button");
    button.accessibilityHint = NSLocalizedString(@"Writes this session to disk so the next launch resumes it.", @"Accessibility hint for the save session button");
    if (@available(iOS 13, *)) {
        [button setImage:[UIImage systemImageNamed:@"arrow.down.doc"] forState:UIControlStateNormal];
    } else {
        [button setTitle:NSLocalizedString(@"Save", @"Save session button title (no SF Symbols)") forState:UIControlStateNormal];
    }
    [button addTarget:self
               action:@selector(saveSessionFromBar:)
     forControlEvents:UIControlEventPrimaryActionTriggered];

    UIView *infoContainer = self.infoButton.superview;
    NSUInteger infoIndex = [self.bar.arrangedSubviews indexOfObject:infoContainer];
    if (infoIndex == NSNotFound)
        infoIndex = self.bar.arrangedSubviews.count;
    [self.bar insertArrangedSubview:button atIndex:infoIndex];
    [button.widthAnchor constraintEqualToAnchor:self.infoButton.widthAnchor].active = YES;
    self.saveSessionButton = button;

    // Tap saves; touch and hold asks what else there is. The menu exists mostly
    // for one question -- "it said the session was not saved, why?" -- which
    // the checkpoint can answer precisely and had nowhere to say.
    UILongPressGestureRecognizer *hold =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self
                                                      action:@selector(showSessionMenu:)];
    hold.minimumPressDuration = 0.5;
    [button addGestureRecognizer:hold];
    button.accessibilityHint = NSLocalizedString(@"Writes this session to disk so the next launch resumes it. "
                               @"Touch and hold for session options.", @"Accessibility hint for the save session button");

    // Follows the Settings switch live, so turning it on does not need a
    // relaunch to put the button there -- and turning it off takes it away.
    [UserPreferences.shared observe:@[@"shouldSuspendToDisk"]
                            options:NSKeyValueObservingOptionInitial
                              owner:self
                         usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self.saveSessionButton.hidden = !UserPreferences.shared.shouldSuspendToDisk;
        });
    }];
}

- (void)showSessionMenu:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentSessionMenuFromView:recognizer.view];
}

// Everything about suspending, in the one place a person is already touching
// when they want it.
//
// The refusal is the reason this exists. /proc/ish/checkpoint has always known
// exactly why a save was refused -- it names the pid and the program -- but in
// the app that string only ever appeared in the toast of a save you had just
// attempted, and was gone a moment later. "Session not saved" with no way back
// to the reason is the complaint this answers.
- (void)presentSessionMenuFromView:(UIView *)sourceView {
    if (sourceView == nil)
        sourceView = self.saveSessionButton ?: self.infoButton;

    struct checkpoint_status ck;
    checkpoint_get_status(&ck);
    BOOL enabled = UserPreferences.shared.shouldSuspendToDisk;

    NSString *subtitle;
    if (!enabled) {
        subtitle = NSLocalizedString(@"Suspend to Disk is off, so nothing is being saved.", @"Session menu message");
    } else if (ck.last_refusal[0] != '\0') {
        subtitle = NSLocalizedString(@"The last attempt was refused.", @"Session menu message");
    } else if (ck.saves > 0 && ck.natives_restarted != 0) {
        subtitle = [NSString stringWithFormat:
                    NSLocalizedString(@"%lu saved so far; %lu process(es) will start again rather than resume.", @"Session menu message; save count, then process count"),
                    ck.saves, ck.natives_restarted];
    } else if (ck.saves > 0) {
        subtitle = [NSString stringWithFormat:NSLocalizedString(@"%lu saved so far; the last held %lu processes.", @"Session menu message; save count, then process count"),
                    ck.saves, ck.tasks];
    } else {
        subtitle = NSLocalizedString(@"Nothing saved yet this run.", @"Session menu message");
    }

    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Session", @"Session menu title") message:subtitle];

    if (enabled) {
        [sheet addActionWithTitle:NSLocalizedString(@"Save Session Now", @"Session menu action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            [self saveSessionFromBar:nil];
        }];
    } else {
        [sheet addActionWithTitle:NSLocalizedString(@"Turn On Suspend to Disk…", @"Session menu action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            [UIApplication openURL:UIApplicationOpenSettingsURLString];
        }];
    }

    // Only when there is one. An empty "why it refused" is worse than no entry,
    // because it implies something went wrong when nothing did.
    if (ck.last_refusal[0] != '\0') {
        NSString *why = [NSString stringWithUTF8String:ck.last_refusal];
        [sheet addActionWithTitle:NSLocalizedString(@"Why It Was Not Saved", @"Session menu action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            UIAlertController *alert =
                [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"Alert title")
                                                    message:why
                                             preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button")
                                                      style:UIAlertActionStyleCancel
                                                    handler:nil]];
            if (self.presentedViewController == nil)
                [self presentViewController:alert animated:YES completion:nil];
        }];
    }

    // Separate from "Save Session Now" because the outcome is different in the
    // way that matters: the app goes away. Confirmed rather than immediate --
    // the two entries sit next to each other and one of them quits.
    if (enabled) {
        [sheet addActionWithTitle:NSLocalizedString(@"Suspend and Exit", @"Session menu action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            UIAlertController *confirm = [UIAlertController
                alertControllerWithTitle:NSLocalizedString(@"Suspend and exit?", @"Suspend and exit confirmation title")
                                 message:NSLocalizedString(@"AOK-Workstation writes this session to disk and stops. You close it, "
                                         @"and the next launch picks it up where you left it.", @"Suspend and exit confirmation message")
                          preferredStyle:UIAlertControllerStyleAlert];
            [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Suspend and Exit", @"Suspend and exit confirmation button")
                                                        style:UIAlertActionStyleDefault
                                                      handler:^(__unused UIAlertAction *go) {
                // The Wayland desktop and GPU programs cannot be saved: ask first.
                ISHSuspendSessionConfirmGPUThen(self, @"Suspend", ^(BOOL leaveOutGPU) {
                    [self _scheduleSaveProgressHUD];
                    self.saveSessionInProgress = YES;
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        // Returns on success now too (566 and earlier exited
                        // here instead), so the failure alert below must be
                        // reached only when it actually failed.
                        int err = ISHSuspendSessionSuspendAndStop(leaveOutGPU);
                        if (err >= 0) {
                            // The final screen is already up and covers this;
                            // tidy the HUD state so nothing is left mid-save.
                            dispatch_async(dispatch_get_main_queue(), ^{
                                self.saveSessionInProgress = NO;
                                [self _dismissSaveProgressHUDThen:nil];
                            });
                            return;
                        }
                        struct checkpoint_status ck;
                        checkpoint_get_status(&ck);
                        dispatch_async(dispatch_get_main_queue(), ^{
                            self.saveSessionInProgress = NO;
                            [self _dismissSaveProgressHUDThen:^{
                                [self showMessage:NSLocalizedString(@"Session not suspended", @"Alert title")
                                         subtitle:ck.last_refusal[0] != '\0'
                                                  ? @(ck.last_refusal)
                                                  : NSLocalizedString(@"AOK-Workstation could not write the session.", @"Session save failure message")];
                            }];
                        });
                    });
                });
            }]];
            [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button")
                                                        style:UIAlertActionStyleCancel
                                                      handler:nil]];
            if (self.presentedViewController == nil)
                [self presentViewController:confirm animated:YES completion:nil];
        }];
    }

    [sheet addActionWithTitle:NSLocalizedString(@"What Would Be Saved", @"Session menu action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *a) {
        struct checkpoint_status now;
        checkpoint_get_status(&now);
        NSMutableString *body = [NSMutableString string];
        [body appendFormat:NSLocalizedString(@"Saves this run: %lu\n", @"Session details line"), now.saves];
        if (now.saves > 0) {
            [body appendFormat:NSLocalizedString(@"Last image: %lu processes, %lu descriptors, %lu pages\n", @"Session details line"),
                               now.tasks, now.fds, now.pages];
        }
        if (now.natives_restarted != 0) {
            [body appendFormat:NSLocalizedString(@"Started again rather than resumed: %s\n", @"Session details line; %s lists programs"), now.natives_note];
        }
        [body appendFormat:NSLocalizedString(@"This launch resumed a saved session: %@", @"Session details line; %@ is yes or no"), now.restored ? NSLocalizedString(@"yes", @"Session details answer") : NSLocalizedString(@"no", @"Session details answer")];
        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session", @"Session details alert title")
                                                message:body
                                         preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button")
                                                  style:UIAlertActionStyleCancel
                                                handler:nil]];
        if (self.presentedViewController == nil)
            [self presentViewController:alert animated:YES completion:nil];
    }];

    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button")
                        style:UIAlertActionStyleCancel
                      handler:nil];

    // An action sheet on iPad is a popover and needs somewhere to point.
    if (self.presentedViewController == nil)
        [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

// Command-S, arriving up the responder chain from TerminalView. Same save as
// the bar button, but it must handle the preference being off itself: the bar
// button is hidden in that case and simply is not there to press, while a key
// command with a discoverability title is always advertised.
- (void)saveSessionFromKeyCommand:(__unused id)sender {
    if (!UserPreferences.shared.shouldSuspendToDisk) {
        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:NSLocalizedString(@"Suspend to Disk is off", @"Alert title")
                             message:NSLocalizedString(@"Turn on Suspend to Disk in the iOS Settings app, under "
                                     @"Workstation. This session is then saved whenever AOK-Workstation goes "
                                     @"to the background, and Command-S saves one on demand.", @"Alert message when Command-S is pressed with Suspend to Disk off")
                      preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Open Settings", @"Alert button that opens the iOS Settings app")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *a) {
            [UIApplication openURL:UIApplicationOpenSettingsURLString];
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Not Now", @"Alert button")
                                                  style:UIAlertActionStyleCancel
                                                handler:nil]];
        if (self.presentedViewController == nil)
            [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    [self saveSessionFromBar:sender];
}

// Shown only if the save is SLOW, and that delay is the whole design.
//
// A save of a nine-process session is ~260ms, and a dialog that appears and
// disappears inside 260ms is worse than no dialog: it reads as a glitch. But
// the time is not a constant -- it scales with the session, and a native
// program that has to be asked to flush its work before the machine can stop
// can make it seconds. So the HUD is SCHEDULED rather than shown, and a save
// that beats the threshold never puts anything on screen.
static const NSTimeInterval kSaveProgressDelay = 0.4;

- (void)_scheduleSaveProgressHUD {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kSaveProgressDelay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        // Beaten by the save, or something else is on screen: say nothing.
        if (!self.saveSessionInProgress || self.presentedViewController != nil)
            return;
        UIAlertController *hud =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Saving session…", @"Progress alert title")
                                                message:@"\n\n"
                                         preferredStyle:UIAlertControllerStyleAlert];
        UIActivityIndicatorView *spinner;
        if (@available(iOS 13, *)) {
            spinner = [[UIActivityIndicatorView alloc]
                       initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        } else {
            spinner = [[UIActivityIndicatorView alloc] init];
        }
        spinner.translatesAutoresizingMaskIntoConstraints = NO;
        [spinner startAnimating];
        [hud.view addSubview:spinner];
        [NSLayoutConstraint activateConstraints:@[
            [spinner.centerXAnchor constraintEqualToAnchor:hud.view.centerXAnchor],
            [spinner.bottomAnchor constraintEqualToAnchor:hud.view.bottomAnchor constant:-20],
        ]];
        self.saveProgressHUD = hud;
        [self presentViewController:hud animated:YES completion:nil];
    });
}

// Take the HUD down, then run `next` -- ordered, because the confirmation and
// the refusal both present something of their own and UIKit will not present
// on top of a controller that is still dismissing.
- (void)_dismissSaveProgressHUDThen:(nullable void (^)(void))next {
    // `next` is nil after a successful Suspend and Exit. Calling a nil block
    // crashes, which every such suspend did from 566 until this check.
    UIAlertController *hud = self.saveProgressHUD;
    self.saveProgressHUD = nil;
    if (hud == nil || hud.presentingViewController == nil) {
        if (next != nil)
            next();
        return;
    }
    [hud dismissViewControllerAnimated:NO completion:next];
}

- (void)saveSessionFromBar:(__unused id)sender {
    if (self.saveSessionInProgress)
        return;
    // The Wayland desktop and GPU programs cannot be saved: ask first.
    ISHSuspendSessionConfirmGPUThen(self, @"Save", ^(BOOL leaveOutGPU) {
        self.saveSessionInProgress = YES;
        self.saveSessionButton.enabled = NO;
        [self _scheduleSaveProgressHUD];

        // OFF the main thread: the save freezes every guest task, writes the image
        // and thaws before it returns. The guest is stopped for that time either
        // way -- it is the UI that must not be. Measured at ~260ms for a nine
        // process session, which is why the confirmation below has to linger: the
        // work is over before a spinner would have finished appearing.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int err = ISHSuspendSessionSaveNow(leaveOutGPU);
            struct checkpoint_status ck;
            checkpoint_get_status(&ck);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.saveSessionInProgress = NO;
                self.saveSessionButton.enabled = YES;
                [self _dismissSaveProgressHUDThen:^{
                    if (err == 0) {
                        [self flashSaveSessionConfirmation];
                        return;
                    }
                    [self showMessage:NSLocalizedString(@"Session not saved", @"Alert title")
                             subtitle:ck.last_refusal[0] != '\0'
                                      ? @(ck.last_refusal)
                                      : NSLocalizedString(@"AOK-Workstation could not write the session.", @"Session save failure message")];
                }];
            });
        });
    });
}

// Confirm in the button itself: it turns into a checkmark for a moment and goes
// back. A floating label was tried first and never drew -- something in this
// view composites above anything added to it -- and chasing that was not worth
// it when the better answer is to put the feedback where the finger already is.
// An alert for "it worked" would be worse than saying nothing at all.
- (void)flashSaveSessionConfirmation {
    UIButton *button = self.saveSessionButton;
    // No button to flash: a hardware keyboard hides the accessory bar, and on
    // iPhone the button is never installed. Command-S would then save in total
    // silence, so say it out loud instead -- brief, and it cannot be missed.
    if (button == nil || button.hidden || button.window == nil) {
        struct checkpoint_status ck;
        checkpoint_get_status(&ck);
        NSMutableString *detail = [NSMutableString stringWithFormat:
            NSLocalizedString(@"%lu processes written. The next launch resumes here.", @"Session saved message; %lu is a process count"), ck.tasks];
        // Named, because a restart is the one difference between what was
        // saved and what comes back.
        if (ck.natives_restarted != 0) {
            [detail appendFormat:NSLocalizedString(@" %lu will start again rather than resume: %s.", @"Appended to the session saved message; count, then program names"),
                                 ck.natives_restarted, ck.natives_note];
        }
        [self showMessage:NSLocalizedString(@"Session saved", @"Alert title") subtitle:detail];
        return;
    }
    if (@available(iOS 13, *)) {
        [button setImage:[UIImage systemImageNamed:@"checkmark"] forState:UIControlStateNormal];
    } else {
        [button setTitle:@"✓" forState:UIControlStateNormal];
    }
    button.accessibilityLabel = NSLocalizedString(@"Session saved", @"Accessibility label after a session save");
    // Announce it too: the icon swap is invisible to VoiceOver on its own.
    if (@available(iOS 11.0, *)) {
        UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, NSLocalizedString(@"Session saved", @"VoiceOver announcement after a session save"));
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.6 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (self.saveSessionButton != button || self.saveSessionInProgress)
            return;
        if (@available(iOS 13, *)) {
            [button setImage:[UIImage systemImageNamed:@"arrow.down.doc"] forState:UIControlStateNormal];
        } else {
            [button setTitle:NSLocalizedString(@"Save", @"Save session button title (no SF Symbols)") forState:UIControlStateNormal];
        }
        button.accessibilityLabel = NSLocalizedString(@"Save Session", @"Accessibility label for the save session button");
    });
}

@end
