//
//  LLMChatSettings.m
//  AOK-Workstation
//
//  LLM Settings and the provider picker.
//

#import "AboutViewController.h"
#import "AppDelegate.h"
#import "CurrentRoot.h"
#import "AppGroup.h"
#import "UserPreferences.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "MarkdownRenderer.h"
#import "LLMChatInternal.h"
#import "LLMChatMCP.h"
#import "LLMChatAgent.h"
#import "LLMChatSkills.h"
#if __has_include("libiSH_AOKApp-Swift.h")
#import "libiSH_AOKApp-Swift.h" // AOKFoundationModelsBridge (Swift, iOS 26+ FoundationModels wrapper)
#endif
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include "kernel/init.h" // run_guest_command_capture (guest-shell tool)

@interface UINavigationController (ISHLLMSettingsDismiss)
- (void)ish_dismissLLMSettings;
@end

void ISHConfigureLLMSettingsNavigationController(UINavigationController *navigationController) {
    if (@available(iOS 13.0, *)) {
        navigationController.modalPresentationStyle = UIModalPresentationFormSheet;
    } else {
        navigationController.modalPresentationStyle = UIModalPresentationPageSheet;
    }
    // A modal root has no back button -- it is the root -- so it needs its own
    // dismiss, and a swipe-down nobody knows about does not count. Every LLM
    // modal presentation funnels through here, so installing it once covers
    // all four call sites. Only when the root has not already provided one:
    // LLMSettingsViewController and LLMChatSessionListViewController do.
    UIViewController *root = navigationController.viewControllers.firstObject;
    if (root != nil && root.navigationItem.leftBarButtonItem == nil) {
        root.navigationItem.leftBarButtonItem =
            [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                          target:navigationController
                                                          action:@selector(ish_dismissLLMSettings)];
        root.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the LLM client settings.", @"Accessibility hint for the Done button");
    }
}

@implementation UINavigationController (ISHLLMSettingsDismiss)
- (void)ish_dismissLLMSettings {
    UIViewController *presenter = self.presentingViewController;
    [(presenter ?: self) dismissViewControllerAnimated:YES completion:nil];
}
@end

// Section 1 of LLM Settings. The rows used to be compared as bare integers in
// two long if/else chains; naming them keeps adding a row from silently
// renumbering the ones after it.
typedef NS_ENUM(NSInteger, ISHLLMSettingsRow) {
    ISHLLMSettingsRowDestinations, // "Models": only where the chat's own model button is not at hand
    ISHLLMSettingsRowContextWindow,
    ISHLLMSettingsRowShellTools,
    ISHLLMSettingsRowToolPermissions,
    ISHLLMSettingsRowMCPServers,
    ISHLLMSettingsRowSkills,
    ISHLLMSettingsRowCommandTimeout,
    ISHLLMSettingsRowOutputLimit,
    ISHLLMSettingsRowToolRounds,
    ISHLLMSettingsRowHideThinking,
    ISHLLMSettingsRowCount,
};

@implementation LLMSettingsViewController

// Inset grouped like the pages it opens; a plain table cut its footer to
// one line.
- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"LLM Client", @"LLM settings screen title");
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                                                          target:self
                                                                                          action:@selector(done:)];
    self.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the LLM client settings.", @"Accessibility hint for the Done button");
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.tableView reloadData];
}

- (void)done:(id)sender {
    (void) sender;
    if (self.navigationController.viewControllers.firstObject == self) {
        UIViewController *presenter = self.navigationController.presentingViewController ?: self.presentingViewController;
        if (presenter != nil)
            [presenter dismissViewControllerAnimated:YES completion:nil];
    } else {
        [self.navigationController popViewControllerAnimated:YES];
    }
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void) tableView;
    return 2;
}

// Which model a chat talks to is chosen in one place, the chat's model
// button; opened from the chat, these settings leave it out.
- (NSArray<NSNumber *> *)visibleRows {
    NSMutableArray<NSNumber *> *rows = [NSMutableArray array];
    for (NSInteger row = 0; row < ISHLLMSettingsRowCount; row++) {
        if (row == ISHLLMSettingsRowDestinations && self.hidesModels)
            continue;
        [rows addObject:@(row)];
    }
    return rows;
}

- (ISHLLMSettingsRow)settingsRowAtIndexPath:(NSIndexPath *)indexPath {
    NSArray<NSNumber *> *rows = [self visibleRows];
    return (NSUInteger) indexPath.row < rows.count ? (ISHLLMSettingsRow) rows[(NSUInteger) indexPath.row].integerValue : ISHLLMSettingsRowCount;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void) tableView;
    if (section == 0)
        return 1;
    return (NSInteger) [self visibleRows].count;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void) tableView;
    if (section == 0)
        return nil;
    NSString *thinkingNote = NSLocalizedString(@"Hide Thinking collapses a reasoning model's <think> blocks behind a “Thinking” line in the transcript; tap it to expand or copy the reasoning. The full text is always kept in the saved history.", @"LLM settings footer");
    NSString *models = self.hidesModels
        ? NSLocalizedString(@"Which model a chat talks to is chosen with the chat's model button, next to Chats.", @"LLM settings footer")
        : NSLocalizedString(@"Models lists the saved destinations -- provider, server, model and key -- that chats choose from with their model button.", @"LLM settings footer");
    NSString *footer = [NSString stringWithFormat:NSLocalizedString(@"%@ A chat is summarized when it reaches three quarters of its Context Window. Tools lets the model read, search and edit files and run commands in the AOK-Workstation shell, as Tool Permissions allows (Apple Foundation Models: shell only; Gemini: none). %@ Chats are saved in /AOK/persist/llm-chats.", @"LLM settings footer; each %@ is another footer sentence"), models, thinkingNote];
    NSString *skillsNote = NSLocalizedString(@"Skills gives the model, along with Tools, a list of the skills (folders with a SKILL.md) in .agents/skills or .claude/skills and in /AOK/persist/skills; it reads one when a task matches. /skills in a chat shows them.", @"LLM settings footer sentence");
    return [footer stringByAppendingFormat:@" %@", skillsNote];
}

// At the text size of the Workspace window this page is in; see
// WorkspaceTextScaledPage. Anywhere else the rows are left as they are.
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [self unscaledTableView:tableView cellForRowAtIndexPath:indexPath];
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (UITableViewCell *)unscaledTableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    if (indexPath.section == 0) {
        cell.textLabel.text = NSLocalizedString(@"Back to Chat", @"LLM settings row");
        cell.detailTextLabel.text = NSLocalizedString(@"Done", @"LLM settings row detail");
        cell.accessoryType = UITableViewCellAccessoryNone;
        return cell;
    }
    BOOL onDevice = ISHLLMUsesAppleFoundationModels();
    switch ([self settingsRowAtIndexPath:indexPath]) {
        case ISHLLMSettingsRowDestinations: {
            NSUInteger count = ISHLLMDestinations().count;
            cell.textLabel.text = NSLocalizedString(@"Models", @"LLM settings row");
            cell.detailTextLabel.text = count == 1
                ? ISHLLMDestinationLabel(ISHLLMActiveDestination())
                : [NSString stringWithFormat:NSLocalizedString(@"%@ · %lu saved", @"LLM settings row detail; %@ is the active destination, %lu the number saved"), ISHLLMDestinationLabel(ISHLLMActiveDestination()), (unsigned long) count];
            break;
        }
        case ISHLLMSettingsRowContextWindow:
            cell.textLabel.text = NSLocalizedString(@"Context Window", @"LLM settings row");
            cell.detailTextLabel.text = ISHLLMContextWindowSetting() > 0
                ? [NSString stringWithFormat:NSLocalizedString(@"%@ tokens", @"LLM settings context window value; %@ is a count like 64K"), ISHLLMFormattedTokenCountShort(ISHLLMContextWindowSetting())]
                : NSLocalizedString(@"Automatic", @"LLM settings context window value");
            if (onDevice)
                cell.accessoryType = UITableViewCellAccessoryNone;
            break;
        case ISHLLMSettingsRowShellTools:
            cell.textLabel.text = NSLocalizedString(@"Tools", @"LLM settings row");
            cell.detailTextLabel.text = UserPreferences.shared.llmToolsEnabled ? NSLocalizedString(@"On", @"LLM settings switch state") : NSLocalizedString(@"Off", @"LLM settings switch state");
            cell.accessoryType = UserPreferences.shared.llmToolsEnabled ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
            break;
        case ISHLLMSettingsRowToolPermissions:
            cell.textLabel.text = NSLocalizedString(@"Tool Permissions", @"LLM settings row");
            cell.detailTextLabel.text = [NSString stringWithFormat:NSLocalizedString(@"Edit %@ · Shell %@", @"LLM settings row detail; each %@ is Allow, Ask or Deny"),
                ISHLLMPermissionActionTitle(ISHLLMCategoryAction(ISHLLMToolCategoryEdit)),
                ISHLLMPermissionActionTitle(ISHLLMCategoryAction(ISHLLMToolCategoryShell))];
            break;
        case ISHLLMSettingsRowMCPServers: {
            NSUInteger on = 0, total = ISHLLMMCPServers().count;
            for (NSDictionary *server in ISHLLMMCPServers())
                on += [server[@"enabled"] boolValue];
            cell.textLabel.text = NSLocalizedString(@"MCP Servers", @"LLM settings row");
            cell.detailTextLabel.text = total == 0 ? NSLocalizedString(@"None", @"LLM settings row detail: no MCP servers") : [NSString stringWithFormat:NSLocalizedString(@"%lu on", @"LLM settings row detail: MCP servers enabled"), (unsigned long) on];
            break;
        }
        case ISHLLMSettingsRowSkills:
            cell.textLabel.text = NSLocalizedString(@"Skills", @"LLM settings row: Agent Skills (SKILL.md folders)");
            cell.detailTextLabel.text = ISHLLMSkillsEnabled() ? NSLocalizedString(@"On", @"LLM settings switch state") : NSLocalizedString(@"Off", @"LLM settings switch state");
            cell.accessoryType = ISHLLMSkillsEnabled() ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
            break;
        case ISHLLMSettingsRowCommandTimeout:
            cell.textLabel.text = NSLocalizedString(@"Command Timeout", @"LLM settings row");
            cell.detailTextLabel.text = ISHLLMToolTimeoutTitle(ISHLLMToolTimeoutSeconds());
            break;
        case ISHLLMSettingsRowOutputLimit:
            cell.textLabel.text = NSLocalizedString(@"Output Limit", @"LLM settings row");
            cell.detailTextLabel.text = [NSString stringWithFormat:NSLocalizedString(@"%ld KB", @"LLM settings output limit value"), (long) ISHLLMToolOutputLimitKB()];
            break;
        case ISHLLMSettingsRowToolRounds:
            cell.textLabel.text = NSLocalizedString(@"Tool Call Rounds", @"LLM settings row");
            cell.detailTextLabel.text = [NSString stringWithFormat:@"%ld", (long) ISHLLMToolMaxRounds()];
            break;
        case ISHLLMSettingsRowHideThinking:
            cell.textLabel.text = NSLocalizedString(@"Hide Thinking", @"LLM settings row");
            cell.detailTextLabel.text = UserPreferences.shared.llmHideThinking ? NSLocalizedString(@"On", @"LLM settings switch state") : NSLocalizedString(@"Off", @"LLM settings switch state");
            cell.accessoryType = UserPreferences.shared.llmHideThinking ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
            break;
        case ISHLLMSettingsRowCount:
            break;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 0) {
        [self done:nil];
        return;
    }
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    switch ([self settingsRowAtIndexPath:indexPath]) {
        case ISHLLMSettingsRowDestinations: {
            LLMDestinationListViewController *destinations = [LLMDestinationListViewController new];
            __weak typeof(self) weakSelf = self;
            destinations.destinationsChanged = ^{ [weakSelf.tableView reloadData]; };
            [self.navigationController pushViewController:destinations animated:YES];
            return;
        }
        case ISHLLMSettingsRowCount:
            return;
        case ISHLLMSettingsRowShellTools:
            [self toggleShellToolsFromView:cell];
            return;
        case ISHLLMSettingsRowToolPermissions:
            [self.navigationController pushViewController:[LLMToolPermissionsViewController new] animated:YES];
            return;
        case ISHLLMSettingsRowMCPServers:
            [self.navigationController pushViewController:[LLMMCPServersViewController new] animated:YES];
            return;
        case ISHLLMSettingsRowSkills:
            ISHLLMSetSkillsEnabled(!ISHLLMSkillsEnabled());
            [tableView reloadData];
            return;
        case ISHLLMSettingsRowCommandTimeout:
            [self pickToolTimeoutFromView:cell];
            return;
        case ISHLLMSettingsRowOutputLimit:
            [self pickToolOutputLimitFromView:cell];
            return;
        case ISHLLMSettingsRowToolRounds:
            [self pickToolMaxRoundsFromView:cell];
            return;
        case ISHLLMSettingsRowContextWindow:
            if (!ISHLLMUsesAppleFoundationModels())
                [self pickContextWindowFromView:cell];
            return;
        case ISHLLMSettingsRowHideThinking:
            UserPreferences.shared.llmHideThinking = !UserPreferences.shared.llmHideThinking;
            [tableView reloadData];
            return;
    }
}

- (void)toggleShellToolsFromView:(UIView *)sourceView {
    (void) sourceView;
    if (UserPreferences.shared.llmToolsEnabled) {
        UserPreferences.shared.llmToolsEnabled = NO;
        [self.tableView reloadData];
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Enable tools?", @"alert title")
        message:[NSString stringWithFormat:NSLocalizedString(@"The model will be able to read, search and change files and run shell commands in the AOK-Workstation Linux environment — to work on code, fetch web pages with curl/wget, or run programs. By default it reads files freely and asks you before each edit or command; Tool Permissions changes that. Output is capped at %ld KB and commands are killed after %@ (both adjustable below). Only enable this with a model and server you trust.", @"enable tools alert message; %@ is a duration"),
            (long) ISHLLMToolOutputLimitKB(), ISHLLMToolTimeoutTitle(ISHLLMToolTimeoutSeconds())]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Enable", @"alert button, enable tools") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        UserPreferences.shared.llmToolsEnabled = YES;
        [self.tableView reloadData];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

// Preset pickers for the shell-tool limits. Action sheets need a popover anchor
// on iPad, so both take the tapped cell as the source view.
- (void)pickToolTimeoutFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Command Timeout", @"action sheet title")
        message:NSLocalizedString(@"A command that runs longer than this is killed and its partial output is returned to the model.", @"command timeout action sheet message")];
    NSInteger current = ISHLLMToolTimeoutSeconds();
    for (NSNumber *choice in @[@15, @30, @60, @120, @300, @600, @900]) {
        NSInteger seconds = choice.integerValue;
        NSString *title = ISHLLMToolTimeoutTitle(seconds);
        if (seconds == current)
            title = [title stringByAppendingString:@" ✓"];
        [sheet addActionWithTitle:title style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            UserPreferences.shared.llmToolTimeoutSeconds = seconds;
            [self.tableView reloadData];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)pickToolOutputLimitFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Output Limit", @"action sheet title")
        message:NSLocalizedString(@"Command output beyond this is truncated before being returned to the model. Larger limits use more of the model's context window.", @"output limit action sheet message")];
    NSInteger current = ISHLLMToolOutputLimitKB();
    for (NSNumber *choice in @[@16, @64, @128, @256]) {
        NSInteger kb = choice.integerValue;
        NSString *title = [NSString stringWithFormat:NSLocalizedString(@"%ld KB%@", @"output limit choice; %@ is a checkmark when selected"), (long) kb, kb == current ? @" ✓" : @""];
        [sheet addActionWithTitle:title style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            UserPreferences.shared.llmToolOutputLimitKB = kb;
            [self.tableView reloadData];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)pickContextWindowFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Context Window", @"action sheet title")
        message:NSLocalizedString(@"How many tokens this model can really use. A chat is summarized when it reaches three quarters of it. Automatic takes what the server reports, or assumes 64K when it reports nothing (as proxies often do). Set it lower than the model's advertised window if long chats turn into nonsense.", @"context window action sheet message")];
    NSInteger current = ISHLLMContextWindowSetting();
    NSArray<NSNumber *> *choices = @[@0, @32768, @65536, @131072, @200000, @262144, @1000000];
    for (NSNumber *choice in choices) {
        NSInteger tokens = choice.integerValue;
        NSString *label = tokens == 0 ? NSLocalizedString(@"Automatic", @"context window choice") : ISHLLMFormattedTokenCountShort(tokens);
        [sheet addActionWithTitle:[label stringByAppendingString:tokens == current ? @" ✓" : @""] style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            ISHLLMSetContextWindowSetting(tokens);
            [self.tableView reloadData];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)pickToolMaxRoundsFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Tool Call Rounds", @"action sheet title")
        message:NSLocalizedString(@"A model reply that keeps calling tools without giving a final answer is stopped after this many rounds in a row, so a stuck model can't loop forever. Each round is one request to the model, so higher values let longer multi-step tasks (installing something, then using it) finish without you having to nudge it to continue.", @"tool call rounds action sheet message")];
    NSInteger current = ISHLLMToolMaxRounds();
    for (NSNumber *choice in @[@6, @10, @15, @20, @30, @50]) {
        NSInteger rounds = choice.integerValue;
        NSString *title = [NSString stringWithFormat:@"%ld%@", (long) rounds, rounds == current ? @" ✓" : @""];
        [sheet addActionWithTitle:title style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            UserPreferences.shared.llmToolMaxRounds = rounds;
            [self.tableView reloadData];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

@end
