//
//  WorkspaceViewController+Menus.m
//  AOK-Workstation
//
//  The Workspace's menus: the root menu and its pip, the Launcher menu and its
//  editors, the icon manager and Snippets, and saving the session from the menu.
//

#import "AboutViewController.h"
#import "AppDelegate.h"
#import "Snippets.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import "UserPreferences.h"
#import "WorkspaceInternal.h"
#import "WorkspaceNotifications.h"
#include "kernel/checkpoint.h"

// A launcher shortcut whose command is just a {token} opens a built-in tool/applet instead of
// running a shell command. Returns the tool identifier for a recognized token, or nil.
static NSString *ISHWorkspaceLauncherToolIdentifierForCommand(NSString *command) {
    NSString *trimmed = [command stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length < 3 || ![trimmed hasPrefix:@"{"] || ![trimmed hasSuffix:@"}"])
        return nil;
    NSString *token = [[trimmed substringWithRange:NSMakeRange(1, trimmed.length - 2)]
                       stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet].lowercaseString;
    NSDictionary<NSString *, NSString *> *map = @{
        @"browser": ISHWorkspaceToolBrowserIdentifier,
        @"web": ISHWorkspaceToolBrowserIdentifier,
        @"web_browser": ISHWorkspaceToolBrowserIdentifier,
        @"webbrowser": ISHWorkspaceToolBrowserIdentifier,
        @"clock": ISHWorkspaceToolClockIdentifier,
        @"settings": ISHWorkspaceToolSettingsIdentifier,
        @"themes": ISHWorkspaceToolThemesIdentifier,
        @"sessions": ISHWorkspaceToolSessionsIdentifier,
        @"storage": ISHWorkspaceToolStorageIdentifier,
        @"monitor": ISHWorkspaceToolMonitorIdentifier,
        @"networks": ISHWorkspaceToolNetworksIdentifier,
        @"logs": ISHWorkspaceToolStatusIdentifier,
        @"status": ISHWorkspaceToolStatusIdentifier,
        @"diagnostics": ISHWorkspaceToolDiagnosticsIdentifier,
        @"filesystems": ISHWorkspaceToolFilesystemsIdentifier,
        @"images": ISHWorkspaceToolFilesystemsIdentifier,
        @"boot_images": ISHWorkspaceToolFilesystemsIdentifier,
        @"info": ISHWorkspaceToolInfoIdentifier,
        @"workspaces": ISHWorkspaceToolWorkspacesIdentifier,
        @"shortcuts": ISHWorkspaceToolShortcutsIdentifier,
        @"quick_actions": ISHWorkspaceToolShortcutsIdentifier,
        @"llm": ISHWorkspaceToolLLMIdentifier,
        @"chat": ISHWorkspaceToolLLMIdentifier,
        @"music": ISHWorkspaceToolAudioIdentifier,
        @"audio": ISHWorkspaceToolAudioIdentifier,
        @"equalizer": ISHWorkspaceToolEqualizerIdentifier,
        @"eq": ISHWorkspaceToolEqualizerIdentifier,
        @"sound": ISHWorkspaceToolSoundIdentifier,
        @"volume": ISHWorkspaceToolSoundIdentifier,
        @"mic": ISHWorkspaceToolSoundIdentifier,
        @"notifications": ISHWorkspaceToolNotificationsIdentifier,
        @"notification": ISHWorkspaceToolNotificationsIdentifier,
        @"motepad": ISHWorkspaceToolMotePadIdentifier,
        @"editor": ISHWorkspaceToolMotePadIdentifier,
        @"notepad": ISHWorkspaceToolMotePadIdentifier,
        @"textedit": ISHWorkspaceToolMotePadIdentifier,
        @"text": ISHWorkspaceToolMotePadIdentifier,
        @"files": ISHWorkspaceToolFileManagerIdentifier,
        @"filemanager": ISHWorkspaceToolFileManagerIdentifier,
        @"finder": ISHWorkspaceToolFileManagerIdentifier,
        @"markdown": ISHWorkspaceToolMarkdownViewerIdentifier,
        @"md": ISHWorkspaceToolMarkdownViewerIdentifier,
        @"imageviewer": ISHWorkspaceToolImageViewerIdentifier,
        @"image": ISHWorkspaceToolImageViewerIdentifier,
        @"img": ISHWorkspaceToolImageViewerIdentifier,
        @"videoplayer": ISHWorkspaceToolVideoPlayerIdentifier,
        @"video": ISHWorkspaceToolVideoPlayerIdentifier,
        @"transcode": ISHWorkspaceToolTranscodeIdentifier,
        @"converter": ISHWorkspaceToolTranscodeIdentifier,
        @"display": ISHWorkspaceToolDisplayIdentifier,
        @"vnc": ISHWorkspaceToolDisplayIdentifier,
        @"wayland": ISHWorkspaceToolDisplayIdentifier,
    };
    return map[token];
}

// A launcher shortcut whose command is {shell} or {console} opens/focuses the primary Session
// Shell or System Console — the same singleton terminals as the dock's Terminal menu — rather
// than a generic tool applet (they're not tool identifiers) or an ad-hoc fresh terminal (a plain
// blank-command shortcut already covers that case). Returns the matching terminal role, or nil.
static NSString *ISHWorkspaceLauncherTerminalRoleForCommand(NSString *command) {
    NSString *trimmed = [command stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length < 3 || ![trimmed hasPrefix:@"{"] || ![trimmed hasSuffix:@"}"])
        return nil;
    NSString *token = [[trimmed substringWithRange:NSMakeRange(1, trimmed.length - 2)]
                       stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet].lowercaseString;
    NSDictionary<NSString *, NSString *> *map = @{
        @"shell": ISHWorkspaceTerminalRoleSessionShell,
        @"session_shell": ISHWorkspaceTerminalRoleSessionShell,
        @"sessionshell": ISHWorkspaceTerminalRoleSessionShell,
        @"console": ISHWorkspaceTerminalRoleSystemConsole,
        @"system_console": ISHWorkspaceTerminalRoleSystemConsole,
        @"systemconsole": ISHWorkspaceTerminalRoleSystemConsole,
    };
    return map[token];
}

@implementation WorkspaceViewController (Menus)

- (UIButton *)makeModernMenuPip {
    UIButton *pip = [UIButton buttonWithType:UIButtonTypeSystem];
    pip.translatesAutoresizingMaskIntoConstraints = NO;
    if (@available(iOS 13.0, *)) {
        [pip setImage:[UIImage systemImageNamed:@"line.3.horizontal"] forState:UIControlStateNormal];
    } else {
        [pip setTitle:@"☰" forState:UIControlStateNormal];
    }
    NSDictionary<NSString *, UIColor *> *pipTheme = ISHWorkspaceThemeDescriptor();
    UIColor *pipFill = pipTheme[@"accent"] ?: [UIColor colorWithRed:0.20 green:0.48 blue:0.96 alpha:1.0];
    // Same rule as the title bar: the glyph is measured against the pill it sits on.
    UIColor *pipInk = ISHWorkspaceThemeOnSurfaceColor(pipFill, 4.5);
    pip.tintColor = pipInk;
    [pip setTitleColor:pipInk forState:UIControlStateNormal];
    pip.backgroundColor = pipFill;
    pip.layer.cornerRadius = 22.0;
    pip.layer.borderWidth = 1.5;
    pip.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.85].CGColor;
    pip.layer.shadowColor = UIColor.blackColor.CGColor;
    pip.layer.shadowOpacity = 0.35;
    pip.layer.shadowRadius = 6.0;
    pip.layer.shadowOffset = CGSizeMake(0.0, 2.0);
    pip.accessibilityLabel = NSLocalizedString(@"Workspace menu", @"accessibility label for workspace menu button");
    pip.accessibilityHint = NSLocalizedString(@"Opens the desktop menu for window management.", @"accessibility hint for workspace menu button");
    [pip addTarget:self action:@selector(menuPipTapped:) forControlEvents:UIControlEventTouchUpInside];
    pip.hidden = !ISHWorkspaceUsesModernStyle();
    return pip;
}

- (void)menuPipTapped:(UIButton *)sender {
    [self presentDesktopRootMenuFromView:sender sourceRect:sender.bounds];
}

- (void)presentIconManagerFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Windows", @"action sheet title listing open windows") message:nil];

    NSUInteger listed = 0;
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows.copy) {
        if (![windowView isKindOfClass:ISHWorkspaceContainedWindowView.class] || windowView.hidden)
            continue;
        if (windowView == self.dashboardWindow || windowView == self.dockWindow)
            continue;
        NSString *name = windowView.titleLabel.text.length > 0 ? windowView.titleLabel.text : NSLocalizedString(@"Window", @"generic window name");
        __weak typeof(self) weakSelf = self;
        __weak typeof(windowView) weakWindow = windowView;
        [sheet addActionWithTitle:name
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [weakSelf focusDesktopWindow:weakWindow];
        }];
        listed++;
    }
    if (listed == 0) {
        UIAlertAction *empty = [sheet addActionWithTitle:NSLocalizedString(@"No open windows", @"action sheet placeholder item") style:UIAlertActionStyleDefault handler:nil];
        empty.enabled = NO;
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceRect];
}

// Run a launcher shortcut: a {token} command opens the matching built-in tool or singleton
// terminal; anything else runs in a fresh terminal (an empty command just opens a terminal).
- (void)runLauncherShortcutWithCommand:(NSString *)command title:(NSString *)title {
    NSString *terminalRole = ISHWorkspaceLauncherTerminalRoleForCommand(command);
    if (terminalRole.length > 0) {
        [self openTerminalHerePreferringConsole:[terminalRole isEqualToString:ISHWorkspaceTerminalRoleSystemConsole]];
        return;
    }
    NSString *toolIdentifier = ISHWorkspaceLauncherToolIdentifierForCommand(command);
    if (toolIdentifier.length > 0) {
        [self openOrFocusWorkspaceToolIdentifier:toolIdentifier];
        return;
    }
    [self launchTerminalWithCommand:command title:title];
}

- (void)presentLauncherFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect {
    [self presentLauncherFromView:sourceView sourceRect:sourceRect path:@[]];
}

// Quick-launch popup. A leaf action runs its command; a group action re-presents this same
// sheet scoped to the group's children (with a "‹ Back" action to return), so nested shortcuts
// are reachable without leaving the popup.
- (void)presentLauncherFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect path:(NSArray<NSNumber *> *)path {
    NSArray<NSDictionary<NSString *, id> *> *shortcuts = ISHWorkspaceLauncherArrayAtPath(path);
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Launcher", @"launcher action sheet title")
                                                         message:shortcuts.count == 0 ? NSLocalizedString(@"Add a shortcut to run a command in a new terminal.", @"launcher message when there are no shortcuts") : nil];
    [shortcuts enumerateObjectsUsingBlock:^(NSDictionary<NSString *, id> *shortcut, NSUInteger idx, __unused BOOL *stop) {
        NSString *command = shortcut[@"command"] ?: @"";
        NSString *shortcutName = shortcut[@"name"];
        NSString *name = shortcutName.length > 0 ? shortcutName
                       : (command.length > 0 ? command : NSLocalizedString(@"Terminal", @"launcher shortcut name fallback"));
        if (ISHWorkspaceShortcutIsGroup(shortcut)) {
            [sheet addActionWithTitle:[name stringByAppendingString:@" ›"]
                                style:UIAlertActionStyleDefault
                              handler:^(__unused UIAlertAction *action) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [self presentLauncherFromView:sourceView sourceRect:sourceRect
                                              path:[path arrayByAddingObject:@(idx)]];
                });
            }];
        } else {
            [sheet addActionWithTitle:name
                                style:UIAlertActionStyleDefault
                              handler:^(__unused UIAlertAction *action) {
                [self runLauncherShortcutWithCommand:command title:name];
            }];
        }
    }];
    if (path.count > 0) {
        [sheet addActionWithTitle:NSLocalizedString(@"‹ Back", @"launcher action to go up one group level")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentLauncherFromView:sourceView sourceRect:sourceRect
                                          path:[path subarrayWithRange:NSMakeRange(0, path.count - 1)]];
            });
        }];
    }
    if (path.count == 0) {
        [sheet addActionWithTitle:NSLocalizedString(@"Show on Desktop", @"launcher action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self openOrFocusWorkspaceToolIdentifier:ISHWorkspaceToolLauncherIdentifier];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Edit Shortcuts…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        // Defer: presenting from a sheet handler races the sheet dismissal and
        // iOS 27 drops it (see presentDesktopRootMenuFromView).
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentLauncherEditorFromView:sourceView path:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceRect];
}

// Lean "+" entry point (used by the Launcher applet's own Add button, alongside its Edit
// toggle): just the three add actions, scoped to `path` — no item list, unlike
// -presentLauncherEditorFromView:path: (which the popup-menu "Edit Shortcuts…" flow still uses
// and which also lists items for rename/delete — redundant with the applet's own inline
// delete/drag chrome, so the applet uses this instead).
- (void)presentAddLauncherOptionsFromView:(UIView *)sourceView path:(NSArray<NSNumber *> *)path {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Add", @"launcher add sheet title") message:nil];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Shortcut…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherShortcutAtPath:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Built-in…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherBuiltinFromView:sourceView path:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Group…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherGroupAtPath:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)presentAddLauncherShortcutAtPath:(NSArray<NSNumber *> *)path {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Add Shortcut", @"alert title")
                                            message:NSLocalizedString(@"A name, and a command to run in a new terminal. Leave it blank for just a terminal, or use a {token} like {clock} or {browser} to open a built-in.", @"add shortcut alert message; keep {token}, {clock}, {browser} untranslated")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = NSLocalizedString(@"Name (e.g. skippy or terminal)", @"shortcut name placeholder");
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    }];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = NSLocalizedString(@"Command (e.g. ssh skippy — blank for a shell)", @"shortcut command placeholder");
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        NSString *command = alert.textFields[1].text ?: @"";
        NSString *nameField = alert.textFields[0].text ?: @"";
        if (command.length == 0 && nameField.length == 0)
            return;
        NSString *name = nameField.length > 0 ? nameField : command;
        ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
            [level addObject:@{@"name": name, @"command": command}];
        });
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

// A group holds its own nested list of shortcuts (or further groups) — created empty, then
// populated by drilling into it and using "Add Shortcut…"/"Add Built-in…"/"Add Group…" again.
- (void)presentAddLauncherGroupAtPath:(NSArray<NSNumber *> *)path {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Add Group", @"alert title")
                                            message:NSLocalizedString(@"A group holds its own list of shortcuts — e.g. \"Remote Login\" holding several hosts. Add shortcuts to it after creating it.", @"add launcher group alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = NSLocalizedString(@"Name (e.g. Remote Login)", @"launcher group name placeholder");
        textField.autocapitalizationType = UITextAutocapitalizationTypeWords;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        NSString *name = alert.textFields[0].text ?: @"";
        if (name.length == 0)
            return;
        ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
            [level addObject:@{@"name": name, @"children": @[]}];
        });
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

// "Edit Shortcuts" entry point: pick a shortcut to edit/delete, or add a new one. Replaces
// the old separate Add/Remove sheets and is shared by the root-menu Launcher and the applet.
// `path` scopes this to a level of the tree (root, or a group's children when drilled in).
- (void)presentLauncherEditorFromView:(UIView *)sourceView {
    [self presentLauncherEditorFromView:sourceView path:@[]];
}

- (void)presentLauncherEditorFromView:(UIView *)sourceView path:(NSArray<NSNumber *> *)path {
    NSArray<NSDictionary<NSString *, id> *> *shortcuts = ISHWorkspaceLauncherArrayAtPath(path);
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Edit Shortcuts", @"action sheet title")
                                                         message:shortcuts.count == 0 ? NSLocalizedString(@"Add a shortcut to run a command — or just open a terminal.", @"edit shortcuts message when empty") : NSLocalizedString(@"Pick a shortcut to rename, change, move, or delete.", @"edit shortcuts message")];
    [shortcuts enumerateObjectsUsingBlock:^(NSDictionary<NSString *, id> *shortcut, NSUInteger idx, __unused BOOL *stop) {
        NSString *command = shortcut[@"command"];
        NSString *shortcutName = shortcut[@"name"];
        NSString *name = shortcutName.length > 0 ? shortcutName
                       : (command.length > 0 ? command : NSLocalizedString(@"Terminal", @"launcher shortcut name fallback"));
        if (ISHWorkspaceShortcutIsGroup(shortcut))
            name = [name stringByAppendingString:@" ›"];
        [sheet addActionWithTitle:name
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentEditLauncherShortcutAtPath:path index:idx];
            });
        }];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Shortcut…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherShortcutAtPath:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Built-in…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherBuiltinFromView:sourceView path:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Group…", @"launcher action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentAddLauncherGroupAtPath:path];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

// Discoverable companion to the {token} syntax: pick a built-in tool and it's added as a
// shortcut whose command is the matching {token}.
- (void)presentAddLauncherBuiltinFromView:(UIView *)sourceView path:(NSArray<NSNumber *> *)path {
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *builtins = [@[
        @{@"name": NSLocalizedString(@"New Terminal", @"built-in launcher shortcut name"), @"command": @""},
        @{@"name": NSLocalizedString(@"Session Shell", @"built-in launcher shortcut name"), @"command": @"{shell}"},
        @{@"name": NSLocalizedString(@"System Console", @"built-in launcher shortcut name"), @"command": @"{console}"},
        @{@"name": NSLocalizedString(@"Web Browser", @"built-in launcher shortcut name"), @"command": @"{browser}"},
        @{@"name": NSLocalizedString(@"Music", @"built-in launcher shortcut name"), @"command": @"{music}"},
        @{@"name": NSLocalizedString(@"Equalizer", @"built-in launcher shortcut name"), @"command": @"{equalizer}"},
        @{@"name": @"MotePad", @"command": @"{motepad}"},
        @{@"name": NSLocalizedString(@"File Manager", @"built-in launcher shortcut name"), @"command": @"{files}"},
        @{@"name": @"Markdown", @"command": @"{markdown}"},
        @{@"name": NSLocalizedString(@"Image Viewer", @"built-in launcher shortcut name"), @"command": @"{imageviewer}"},
        @{@"name": NSLocalizedString(@"Video Player", @"built-in launcher shortcut name"), @"command": @"{videoplayer}"},
        @{@"name": @"Wayland", @"command": @"{display}"},
        @{@"name": NSLocalizedString(@"Clock", @"built-in launcher shortcut name"), @"command": @"{clock}"},
        @{@"name": NSLocalizedString(@"Monitor", @"built-in launcher shortcut name"), @"command": @"{monitor}"},
        @{@"name": NSLocalizedString(@"Networks", @"built-in launcher shortcut name"), @"command": @"{networks}"},
        @{@"name": NSLocalizedString(@"Sound", @"built-in launcher shortcut name"), @"command": @"{sound}"},
        @{@"name": NSLocalizedString(@"Notifications", @"built-in launcher shortcut name"), @"command": @"{notifications}"},
        @{@"name": NSLocalizedString(@"Logs", @"built-in launcher shortcut name"), @"command": @"{logs}"},
        @{@"name": NSLocalizedString(@"Storage", @"built-in launcher shortcut name"), @"command": @"{storage}"},
        @{@"name": NSLocalizedString(@"Boot Images", @"built-in launcher shortcut name"), @"command": @"{images}"},
        @{@"name": NSLocalizedString(@"Themes", @"built-in launcher shortcut name"), @"command": @"{themes}"},
        @{@"name": NSLocalizedString(@"Sessions", @"built-in launcher shortcut name"), @"command": @"{sessions}"},
        @{@"name": NSLocalizedString(@"Diagnostics", @"built-in launcher shortcut name"), @"command": @"{diagnostics}"},
        @{@"name": NSLocalizedString(@"Settings", @"built-in launcher shortcut name"), @"command": @"{settings}"},
    ] mutableCopy];
    if (ISHLLMClientEnabled())
        [builtins addObject:@{@"name": NSLocalizedString(@"LLM Chat", @"built-in launcher shortcut name"), @"command": @"{llm}"}];

    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Add Built-in", @"action sheet title")
                                                         message:NSLocalizedString(@"Open a built-in tool straight from the Launcher.", @"add built-in sheet message")];
    for (NSDictionary<NSString *, NSString *> *builtin in builtins) {
        [sheet addActionWithTitle:builtin[@"name"]
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
                [level addObject:builtin];
            });
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)presentEditLauncherShortcutAtPath:(NSArray<NSNumber *> *)path index:(NSUInteger)index {
    NSArray<NSDictionary<NSString *, id> *> *shortcuts = ISHWorkspaceLauncherArrayAtPath(path);
    if (index >= shortcuts.count)
        return;
    NSDictionary<NSString *, id> *shortcut = shortcuts[index];
    BOOL isGroup = ISHWorkspaceShortcutIsGroup(shortcut);

    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:isGroup ? NSLocalizedString(@"Edit Group", @"alert title") : NSLocalizedString(@"Edit Shortcut", @"alert title")
                                            message:isGroup ? NSLocalizedString(@"Rename, move, or delete this group. Drill into it from the list to edit what's inside.", @"edit launcher group alert message")
                                                             : NSLocalizedString(@"Leave the command blank to just open a terminal.", @"edit shortcut alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = NSLocalizedString(@"Name", @"shortcut name placeholder");
        textField.text = shortcut[@"name"];
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    }];
    if (!isGroup) {
        [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
            textField.placeholder = NSLocalizedString(@"Command (blank for a shell)", @"shortcut command placeholder");
            textField.text = shortcut[@"command"];
            textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
            textField.autocorrectionType = UITextAutocorrectionTypeNo;
        }];
    }
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        NSString *nameField = alert.textFields[0].text ?: @"";
        NSString *command = isGroup ? nil : (alert.textFields[1].text ?: @"");
        // A group has no command, so an unnamed group has no name at all.
        NSString *name = nameField.length > 0 ? nameField : command;
        if (name.length == 0)
            return;
        ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
            if (index >= level.count)
                return;
            if (isGroup)
                level[index] = @{@"name": name, @"children": ISHWorkspaceShortcutChildren(level[index])};
            else
                level[index] = @{@"name": name, @"command": command};
        });
    }]];
    if (index > 0) {
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Move Up", @"alert button to move a shortcut up")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *action) {
            ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
                if (index == 0 || index >= level.count)
                    return;
                [level exchangeObjectAtIndex:index withObjectAtIndex:index - 1];
            });
        }]];
    }
    if (index + 1 < shortcuts.count) {
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Move Down", @"alert button to move a shortcut down")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *action) {
            ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
                if (index + 1 >= level.count)
                    return;
                [level exchangeObjectAtIndex:index withObjectAtIndex:index + 1];
            });
        }]];
    }
    NSString *deleteTitle = isGroup && ISHWorkspaceShortcutChildren(shortcut).count > 0
        ? [NSString stringWithFormat:ISHWorkspaceShortcutChildren(shortcut).count == 1
                                          ? NSLocalizedString(@"Delete Group and %lu Item", @"alert button to delete a launcher group holding one item")
                                          : NSLocalizedString(@"Delete Group and %lu Items", @"alert button to delete a launcher group and its items"),
                                      (unsigned long)ISHWorkspaceShortcutChildren(shortcut).count]
        : NSLocalizedString(@"Delete", @"alert button to delete a shortcut");
    [alert addAction:[UIAlertAction actionWithTitle:deleteTitle
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *action) {
        ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
            if (index < level.count)
                [level removeObjectAtIndex:index];
        });
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

// Resize the open Launcher applet to match its currently displayed content (auto-size) — the
// caller passes the item count for whatever level (root or a drilled-into group) is currently
// on screen, plus whether a "‹ Back" row is showing above it.
- (void)autosizeLauncherWindowForItemCount:(NSUInteger)itemCount showsBackRow:(BOOL)showsBackRow {
    ISHWorkspaceContainedWindowView *window = [self desktopWindowForToolIdentifier:ISHWorkspaceToolLauncherIdentifier];
    if (window == nil)
        return;
    // At the list's own text size, or its scaled rows run past the window.
    CGFloat textScale = 1.0;
    UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:window];
    if ([contentViewController conformsToProtocol:@protocol(WorkspaceTextScalable)])
        textScale = ((id<WorkspaceTextScalable>) contentViewController).workspaceTextScale;
    [self resizeDesktopWindow:window
                       toSize:ISHWorkspaceLauncherContentSizeAtTextScale(itemCount, showsBackRow, textScale)
                     animated:YES];
}

// The root menu's "Save Session". Shares suspendSessionShortcut's save, and
// adds the explanation the Sessions card gets from its own body text: from a
// menu item there is nowhere else to say why nothing happened.
- (void)saveSessionFromRootMenu {
    if (!UserPreferences.shared.shouldSuspendToDisk) {
        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:NSLocalizedString(@"Suspend to Disk is off", @"alert title")
                             message:NSLocalizedString(@"Turn on Suspend to Disk in the iOS Settings app, under Workstation, and this session is saved whenever AOK-Workstation goes to the background -- and comes back on the next launch.", @"alert message when Suspend to Disk is off")
                      preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Open Settings", @"alert button")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *a) {
            [UIApplication openURL:UIApplicationOpenSettingsURLString];
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Not Now", @"alert button")
                                                  style:UIAlertActionStyleCancel
                                                handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    if (self.rootMenuSaveInProgress)
        return;
    // The Wayland desktop and GPU programs cannot be saved: ask first.
    ISHSuspendSessionConfirmGPUThen(self, @"Save", ^(BOOL leaveOutGPU) {
        self.rootMenuSaveInProgress = YES;
        [self showDesktopToastWithText:NSLocalizedString(@"  Saving session…  ", @"toast while saving the session") holdFor:-1.0];
        // Off the main thread; see suspendSessionShortcut for why.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int err = ISHSuspendSessionSaveNow(leaveOutGPU);
            struct checkpoint_status ck;
            checkpoint_get_status(&ck);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.rootMenuSaveInProgress = NO;
                if (err == 0) {
                    [self showDesktopToastWithText:
                        [NSString stringWithFormat:NSLocalizedString(@"  Session saved — %lu processes  ", @"toast after saving the session"), ck.tasks]
                                           holdFor:2.5];
                    return;
                }
                [self hideDesktopToast];
                UIAlertController *alert = [UIAlertController
                    alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"alert title")
                                     message:ck.last_refusal[0] != '\0'
                                             ? @(ck.last_refusal)
                                             : NSLocalizedString(@"AOK-Workstation could not write the session.", @"alert message when saving the session failed")
                              preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                          style:UIAlertActionStyleDefault
                                                        handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
            });
        });
    });
}

- (void)presentDesktopRootMenuFromView:(UIView *)sourceView sourceRect:(CGRect)sourceRect {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Workspace", @"workspace menu title") message:nil];

    [sheet addActionWithTitle:NSLocalizedString(@"New Terminal", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self openDesktopTerminalHerePreferringConsole:NO
                                         reuseExisting:NO
                                       trackPrimaryRole:NO];
    }];
    // Raised from a Terminal window's own menu button: a tab in that window.
    ISHWorkspaceContainedWindowView *menuTerminalWindow = [self terminalWindowForMenuSourceView:sourceView];
    if (menuTerminalWindow != nil) {
        [sheet addActionWithTitle:NSLocalizedString(@"New Tab", @"workspace menu item")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self openNewTerminalTabInWindow:menuTerminalWindow];
        }];
        // A notification when the command in this window's current tab ends.
        Terminal *watchTerminal = menuTerminalWindow.hostedTerminalViewController.terminal;
        if (watchTerminal != nil) {
            NSString *windowTitle = menuTerminalWindow.titleLabel.text ?: @"";
            NSString *itemTitle = ISHNotifyWhenDoneIsArmed(watchTerminal)
                ? NSLocalizedString(@"Cancel Notify When Done", @"workspace menu item: stop waiting for the command to finish")
                : NSLocalizedString(@"Notify When Done", @"workspace menu item: a notification when the command in this terminal finishes");
            [sheet addActionWithTitle:itemTitle
                                style:UIAlertActionStyleDefault
                              handler:^(__unused UIAlertAction *action) {
                ISHNotifyWhenDoneToggle(watchTerminal, windowTitle);
            }];
        }
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Terminal…", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        // Any item that presents another controller (nested sheet, Launcher,
        // Windows, Utilities, Style chooser) must defer to the next runloop:
        // presenting synchronously from a UIAlertAction handler races this
        // sheet's own dismissal and UIKit drops it as "already presenting", so
        // the item silently does nothing. Used to bite only iPad popovers; iOS
        // 27 makes it consistent (iPhone action sheets too).
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentTerminalDockActionsFromView:sourceView];
        });
    }];
    // Snippets are a terminal feature, but in Workspace the terminal's own ways
    // in are both awkward: the long press is on the Paste key, which lives in an
    // accessory bar that needs the keyboard up, and Cmd-J needs a hardware one.
    // The root menu is the surface every Workspace style has and all three ways
    // of raising it -- the desktop long press, the corner button, and a window's
    // own menu button -- land here, so this is the one place that reaches them
    // from anywhere on the desktop.
    [sheet addActionWithTitle:NSLocalizedString(@"Snippets…", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentSnippetsForMenuSourceView:sourceView];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Launcher", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentLauncherFromView:sourceView sourceRect:sourceRect];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Windows", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentIconManagerFromView:sourceView sourceRect:sourceRect];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"New Desktop", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self createNewDesktop];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Utilities…", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentUtilsDockActionsFromView:sourceView];
        });
    }];
    // Suspend to disk, one tap from the root menu. It lives in the Sessions
    // utility as well, but that is five taps deep and nobody found it -- and a
    // feature whose whole job is to be used BEFORE iOS kills the app is not
    // one to go looking for. Always offered, including when the preference is
    // off: that is the only way the menu can say the feature exists.
    // The Wayland desktop full screen, taking its running session along: the
    // way back from the full-screen view's own "Open Workspace".
    [sheet addActionWithTitle:NSLocalizedString(@"Wayland Full Screen", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self showWaylandFullScreen];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Save Session", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self saveSessionFromRootMenu];
        });
    }];
    BOOL autoShowKeyboard = UserPreferences.shared.autoShowKeyboard;
    [sheet addActionWithTitle:[NSString stringWithFormat:NSLocalizedString(@"Auto-Show Keyboard: %@", @"workspace menu item; %@ is On or Off"), autoShowKeyboard ? NSLocalizedString(@"On", @"setting state") : NSLocalizedString(@"Off", @"setting state")]
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        UserPreferences.shared.autoShowKeyboard = !autoShowKeyboard;
        // Re-present so the toggled state is reflected; see the "Terminal…"
        // handler above for why this must defer to the next runloop.
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentDesktopRootMenuFromView:sourceView sourceRect:sourceRect];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Settings", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self openOrFocusWorkspaceToolIdentifier:ISHWorkspaceToolSettingsIdentifier];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Workspace Style…", @"workspace menu item")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentWorkspaceStyleChooserFromView:sourceView];
        });
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];

    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceRect];
}

// Which terminal window a snippet belongs to. Two of the three ways the root
// menu is raised name a window -- a window's own menu button is a subview of it
// -- and a snippet picked there belongs to that window rather than to whatever
// happens to be in front. The desktop long press and the corner button name
// nothing, and then the frontmost terminal window is the only honest answer.
// A non-terminal window's menu button names no terminal either, so it falls
// through to the same place.
- (ISHWorkspaceContainedWindowView *)terminalWindowForMenuSourceView:(UIView *)sourceView {
    for (UIView *view = sourceView; view != nil; view = view.superview) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        return windowView.hostedTerminalViewController != nil ? windowView : nil;
    }
    return nil;
}

- (void)presentSnippetsForMenuSourceView:(UIView *)sourceView {
    ISHWorkspaceContainedWindowView *windowView =
        [self terminalWindowForMenuSourceView:sourceView] ?: [self frontmostDesktopTerminalWindow];
    TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
    // Open the library either way. A desktop with no terminal window on it --
    // every window an applet, or the terminals living inside a guest desktop in
    // the Wayland applet -- still has snippets worth reading and editing, and
    // the first version of this refused with a toast, which from the other side
    // of the screen is a menu item that does nothing. With no terminal the sheet
    // says so in its prompt and a tap opens the snippet instead of inserting it.
    if (terminalViewController != nil) {
        // Bring the target to the front before the sheet covers the desktop. The
        // text is about to appear on that window's command line, and a snippet
        // put into a window the user cannot see is how a command gets run twice.
        [self focusDesktopWindow:windowView];
    }
    // Presented from the Workspace (it is what is on screen) but delegated to
    // the terminal, which is the only thing that knows whether the guest has
    // bracketed paste on and therefore how the text has to be wrapped.
    [ISHSnippetsViewController presentFromViewController:self delegate:terminalViewController];
}

@end
