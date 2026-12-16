//
//  LLMToolPermissionsViewController.m
//  AOK-Workstation
//
//  LLM Settings > Tool Permissions: the category defaults and the shell
//  rules, in the order they are tried.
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

#pragma mark - Tool permissions

// LLM Settings -> Tool Permissions: the three category defaults, then the
// shell rules in the order they are tried (first match wins). See
// LLMChatPermissions.h for what each one means.
typedef NS_ENUM(NSInteger, ISHLLMPermissionsSection) {
    ISHLLMPermissionsSectionCategories,
    ISHLLMPermissionsSectionRules,
    ISHLLMPermissionsSectionActions,
    ISHLLMPermissionsSectionCount,
};

@implementation LLMToolPermissionsViewController

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Tool Permissions", @"tool permissions screen title");
    self.navigationItem.rightBarButtonItem = self.editButtonItem;
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.tableView reloadData];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void) tableView;
    return ISHLLMPermissionsSectionCount;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void) tableView;
    switch ((ISHLLMPermissionsSection) section) {
        case ISHLLMPermissionsSectionCategories: return 4;
        case ISHLLMPermissionsSectionRules: return (NSInteger) ISHLLMShellRules().count + 1;
        case ISHLLMPermissionsSectionActions: return 1;
        case ISHLLMPermissionsSectionCount: break;
    }
    return 0;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void) tableView;
    if (section == ISHLLMPermissionsSectionCategories)
        return NSLocalizedString(@"When the model wants to", @"tool permissions section header");
    if (section == ISHLLMPermissionsSectionRules)
        return NSLocalizedString(@"Shell command rules", @"tool permissions section header");
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void) tableView;
    if (section == ISHLLMPermissionsSectionCategories)
        return NSLocalizedString(@"Allow runs it without asking, Ask shows you each one first, Deny refuses it and tells the model so. File edits outside the chat's working directory always ask unless edits are denied.", @"tool permissions footer");
    if (section == ISHLLMPermissionsSectionRules)
        return NSLocalizedString(@"Each part of a command line (split at ; & | && || and newlines) takes the first rule its text matches, or the Shell Commands setting when none does; the strictest part decides. * matches anything, so \"git status *\" also matches a bare \"git status\". A rule cannot allow a part that writes to a file with > or a line with $( ) or backquotes: those get the Shell Commands setting. Drag to reorder in Edit mode.", @"tool permissions footer");
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    switch ((ISHLLMPermissionsSection) indexPath.section) {
        case ISHLLMPermissionsSectionCategories: {
            ISHLLMToolCategory category = (ISHLLMToolCategory) indexPath.row;
            cell.textLabel.text = ISHLLMToolCategoryTitle(category);
            cell.detailTextLabel.text = ISHLLMPermissionActionTitle(ISHLLMCategoryAction(category));
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            break;
        }
        case ISHLLMPermissionsSectionRules: {
            NSArray<NSDictionary<NSString *, id> *> *rules = ISHLLMShellRules();
            if ((NSUInteger) indexPath.row >= rules.count) {
                cell.textLabel.text = NSLocalizedString(@"Add Rule…", @"tool permissions row");
                cell.textLabel.textColor = self.view.tintColor;
                break;
            }
            NSDictionary<NSString *, id> *rule = rules[(NSUInteger) indexPath.row];
            cell.textLabel.text = rule[kISHLLMShellRulePattern];
            cell.textLabel.font = [UIFont monospacedSystemFontOfSize:UIFont.labelFontSize - 1.0 weight:UIFontWeightRegular];
            cell.detailTextLabel.text = ISHLLMPermissionActionTitle((ISHLLMPermissionAction) [rule[kISHLLMShellRuleAction] integerValue]);
            break;
        }
        case ISHLLMPermissionsSectionActions:
            cell.textLabel.text = NSLocalizedString(@"Restore Default Rules", @"tool permissions row");
            cell.textLabel.textColor = self.view.tintColor;
            break;
        case ISHLLMPermissionsSectionCount:
            break;
    }
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    switch ((ISHLLMPermissionsSection) indexPath.section) {
        case ISHLLMPermissionsSectionCategories: {
            ISHLLMToolCategory category = (ISHLLMToolCategory) indexPath.row;
            [self pickActionWithTitle:ISHLLMToolCategoryTitle(category) current:ISHLLMCategoryAction(category) sourceView:cell handler:^(ISHLLMPermissionAction action) {
                ISHLLMSetCategoryAction(category, action);
            }];
            return;
        }
        case ISHLLMPermissionsSectionRules: {
            NSArray<NSDictionary<NSString *, id> *> *rules = ISHLLMShellRules();
            [self editRuleAtIndex:(NSUInteger) indexPath.row existing:(NSUInteger) indexPath.row < rules.count ? rules[(NSUInteger) indexPath.row] : nil sourceView:cell];
            return;
        }
        case ISHLLMPermissionsSectionActions: {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Restore the default rules?", @"alert title")
                message:NSLocalizedString(@"Your shell command rules are replaced by the defaults, which allow only commands that look at things (ls, cat, git status, ...).", @"restore rules alert message")
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Restore", @"alert button, restore default rules") style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                ISHLLMSetShellRules(nil);
                [self.tableView reloadData];
            }]];
            [self presentViewController:alert animated:YES completion:nil];
            return;
        }
        case ISHLLMPermissionsSectionCount:
            return;
    }
}

- (void)pickActionWithTitle:(NSString *)title current:(ISHLLMPermissionAction)current sourceView:(UIView *)sourceView
                    handler:(void (^)(ISHLLMPermissionAction action))handler {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:title message:nil];
    for (NSNumber *choice in @[@(ISHLLMPermissionAllow), @(ISHLLMPermissionAsk), @(ISHLLMPermissionDeny)]) {
        ISHLLMPermissionAction action = (ISHLLMPermissionAction) choice.integerValue;
        NSString *label = ISHLLMPermissionActionTitle(action);
        if (action == current)
            label = [label stringByAppendingString:@" ✓"];
        [sheet addActionWithTitle:label style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *alertAction) {
            handler(action);
            [self.tableView reloadData];
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

// Pattern first, then what it does: one alert with a text field, then the
// same Allow/Ask/Deny sheet the categories use.
- (void)editRuleAtIndex:(NSUInteger)index existing:(NSDictionary<NSString *, id> *)existing sourceView:(UIView *)sourceView {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:existing != nil ? NSLocalizedString(@"Edit Rule", @"alert title") : NSLocalizedString(@"Add Rule", @"alert title")
        message:NSLocalizedString(@"A command pattern, e.g. \"make *\" or \"rm *\".", @"add rule alert message")
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = existing[kISHLLMShellRulePattern];
        textField.placeholder = @"make *";
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.spellCheckingType = UITextSpellCheckingTypeNo;
        textField.font = [UIFont monospacedSystemFontOfSize:UIFont.labelFontSize weight:UIFontWeightRegular];
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Next", @"alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSString *pattern = [alert.textFields.firstObject.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (pattern.length == 0)
            return;
        ISHLLMPermissionAction current = existing != nil ? (ISHLLMPermissionAction) [existing[kISHLLMShellRuleAction] integerValue] : ISHLLMPermissionAllow;
        [self pickActionWithTitle:pattern current:current sourceView:sourceView handler:^(ISHLLMPermissionAction chosen) {
            NSMutableArray *rules = [ISHLLMShellRules() mutableCopy];
            NSDictionary *rule = @{kISHLLMShellRulePattern: pattern, kISHLLMShellRuleAction: @(chosen)};
            if (existing != nil && index < rules.count)
                rules[index] = rule;
            else
                [rules insertObject:rule atIndex:0]; // new rules win over older ones
            ISHLLMSetShellRules(rules);
        }];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (BOOL)tableView:(UITableView *)tableView canEditRowAtIndexPath:(NSIndexPath *)indexPath {
    (void) tableView;
    return indexPath.section == ISHLLMPermissionsSectionRules && (NSUInteger) indexPath.row < ISHLLMShellRules().count;
}

- (BOOL)tableView:(UITableView *)tableView canMoveRowAtIndexPath:(NSIndexPath *)indexPath {
    return [self tableView:tableView canEditRowAtIndexPath:indexPath];
}

- (NSIndexPath *)tableView:(UITableView *)tableView targetIndexPathForMoveFromRowAtIndexPath:(NSIndexPath *)source
       toProposedIndexPath:(NSIndexPath *)proposed {
    (void) tableView;
    NSInteger last = (NSInteger) ISHLLMShellRules().count - 1;
    if (proposed.section < ISHLLMPermissionsSectionRules)
        return [NSIndexPath indexPathForRow:0 inSection:ISHLLMPermissionsSectionRules];
    if (proposed.section > ISHLLMPermissionsSectionRules || proposed.row > last)
        return [NSIndexPath indexPathForRow:last inSection:ISHLLMPermissionsSectionRules];
    (void) source;
    return proposed;
}

- (void)tableView:(UITableView *)tableView moveRowAtIndexPath:(NSIndexPath *)source toIndexPath:(NSIndexPath *)destination {
    (void) tableView;
    NSMutableArray *rules = [ISHLLMShellRules() mutableCopy];
    NSDictionary *rule = rules[(NSUInteger) source.row];
    [rules removeObjectAtIndex:(NSUInteger) source.row];
    [rules insertObject:rule atIndex:(NSUInteger) destination.row];
    ISHLLMSetShellRules(rules);
}

- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)editingStyle forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (editingStyle != UITableViewCellEditingStyleDelete)
        return;
    NSMutableArray *rules = [ISHLLMShellRules() mutableCopy];
    [rules removeObjectAtIndex:(NSUInteger) indexPath.row];
    ISHLLMSetShellRules(rules);
    [tableView deleteRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationAutomatic];
}

@end
