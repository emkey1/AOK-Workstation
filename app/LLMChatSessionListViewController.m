//
//  LLMChatSessionListViewController.m
//  AOK-Workstation
//
//  The list of saved chats: open, rename, delete and start one.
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

#pragma mark - Chat list

NSString *ISHLLMDestinationNameForID(NSString *destinationID) {
    for (NSDictionary<NSString *, NSString *> *destination in ISHLLMDestinations()) {
        if ([ISHLLMStringValue(destination, kISHLLMDestinationID) isEqualToString:destinationID])
            return ISHLLMDestinationDisplayName(destination);
    }
    return @"";
}

NSString *ISHLLMRelativeDateDescription(double timestamp) {
    if (timestamp <= 0.0)
        return @"";
    // Just written (or a hair in the future, as a save a moment ago can be)
    // reads "in 0 sec." from the formatter.
    NSDate *date = [NSDate dateWithTimeIntervalSince1970:timestamp];
    if (fabs(date.timeIntervalSinceNow) < 10)
        return NSLocalizedString(@"just now", @"chat list: updated moments ago");
    NSRelativeDateTimeFormatter *formatter = [NSRelativeDateTimeFormatter new];
    formatter.unitsStyle = NSRelativeDateTimeFormatterUnitsStyleShort;
    return [formatter localizedStringForDate:date relativeToDate:NSDate.date];
}

@implementation LLMChatSessionListViewController {
    NSArray<NSDictionary<NSString *, id> *> *_sessions;
}

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Chats", @"chat list screen title");
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                                                          target:self
                                                                                          action:@selector(done:)];
    self.navigationItem.rightBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the chats list.", @"Accessibility hint for the Done button");
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCompose
                                                                                          target:self
                                                                                          action:@selector(newChat:)];
    self.navigationItem.leftBarButtonItem.accessibilityLabel = NSLocalizedString(@"New Chat", @"Accessibility label for the compose button");
    self.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Starts a new chat.", @"Accessibility hint for the compose button");
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(reload) name:ISHLLMAgentStateDidChangeNotification object:nil];
    [self reload];
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)reload {
    _sessions = ISHLLMSessionEntriesByRecency();
    [self.tableView reloadData];
}

- (void)done:(id)sender {
    (void) sender;
    [self dismissViewControllerAnimated:YES completion:nil];
}

// An empty session id means "start a new chat" -- the chat view controller
// creates it, so the same busy check and transcript flush apply as when the
// New Chat menu item is used.
- (void)newChat:(id)sender {
    (void) sender;
    void (^selected)(NSString *) = self.sessionSelected;
    [self dismissViewControllerAnimated:YES completion:^{
        if (selected != nil)
            selected(@"");
    }];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void) tableView;
    (void) section;
    return _sessions.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void) tableView;
    (void) section;
    return NSLocalizedString(@"Each chat keeps its own history, destination and system prompt, and keeps working when you switch to another. Chats starting with ↳ are sub-agents' work. Swipe a chat to rename or delete it. Chats are saved in /AOK/persist/llm-chats.", @"chat list footer");
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    NSDictionary<NSString *, id> *entry = _sessions[indexPath.row];
    NSString *title = ISHLLMStringValue(entry, @"title");
    cell.textLabel.text = title.length > 0 ? title : NSLocalizedString(@"New Chat", @"title of a chat that has no name yet");

    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSInteger count = [entry[@"count"] isKindOfClass:NSNumber.class] ? [entry[@"count"] integerValue] : 0;
    [parts addObject:count == 1 ? NSLocalizedString(@"1 message", @"chat list row detail") : [NSString stringWithFormat:NSLocalizedString(@"%ld messages", @"chat list row detail"), (long) count]];
    NSString *when = ISHLLMRelativeDateDescription([entry[@"updated"] isKindOfClass:NSNumber.class] ? [entry[@"updated"] doubleValue] : 0.0);
    if (when.length > 0)
        [parts addObject:when];
    NSString *destination = ISHLLMDestinationNameForID(ISHLLMStringValue(entry, @"destination"));
    if (destination.length > 0)
        [parts addObject:destination];
    if (ISHLLMStringValue(entry, @"system").length > 0)
        [parts addObject:NSLocalizedString(@"system prompt", @"chat list row detail: chat has a system prompt")];
    // What its agent is doing, when it is doing anything.
    ISHLLMAgent *agent = [ISHLLMAgentManager.shared existingAgentForSessionID:ISHLLMStringValue(entry, @"id")];
    BOOL needsApproval = [agent pendingApprovalIncludingSubagents] != nil;
    if (needsApproval)
        [parts insertObject:NSLocalizedString(@"Needs approval", @"chat list row detail") atIndex:0];
    else if (agent.busy)
        [parts insertObject:[NSString stringWithFormat:NSLocalizedString(@"Working: %@", @"chat list row detail; %@ is what the chat is doing"), [agent statusLine].lowercaseString] atIndex:0];
    else if (agent.finishedUnseen)
        [parts insertObject:NSLocalizedString(@"New answer", @"chat list row detail") atIndex:0];
    cell.detailTextLabel.text = [parts componentsJoinedByString:@" · "];
    cell.detailTextLabel.numberOfLines = 1;
    if (@available(iOS 13.0, *))
        cell.detailTextLabel.textColor = needsApproval ? UIColor.systemOrangeColor : (agent.busy ? UIColor.systemBlueColor : UIColor.secondaryLabelColor);
    cell.accessoryType = [ISHLLMStringValue(entry, @"id") isEqualToString:self.currentSessionID]
        ? UITableViewCellAccessoryCheckmark
        : UITableViewCellAccessoryNone;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSString *sessionID = ISHLLMStringValue(_sessions[indexPath.row], @"id");
    void (^selected)(NSString *) = self.sessionSelected;
    [self dismissViewControllerAnimated:YES completion:^{
        if (selected != nil)
            selected(sessionID);
    }];
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tableView trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void) tableView;
    NSDictionary<NSString *, id> *entry = _sessions[indexPath.row];
    NSString *sessionID = ISHLLMStringValue(entry, @"id");
    UIContextualAction *deleteAction = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                              title:NSLocalizedString(@"Delete", @"swipe action, delete chat")
                                                                            handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completion)(BOOL)) {
        NSString *nextSessionID = ISHLLMDeleteSession(sessionID);
        [ISHLLMAgentManager.shared forgetSessionID:sessionID];
        completion(YES);
        [self reload];
        // Deleting the chat that is open leaves the chat view showing content
        // with no file behind it, so hand it the survivor immediately.
        if ([sessionID isEqualToString:self.currentSessionID]) {
            self.currentSessionID = nextSessionID;
            if (self.sessionSelected != nil)
                self.sessionSelected(nextSessionID);
        }
    }];
    UIContextualAction *renameAction = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleNormal
                                                                              title:NSLocalizedString(@"Rename", @"swipe action, rename chat")
                                                                            handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completion)(BOOL)) {
        completion(YES);
        [self renameSessionWithID:sessionID currentTitle:ISHLLMStringValue(entry, @"title")];
    }];
    return [UISwipeActionsConfiguration configurationWithActions:@[deleteAction, renameAction]];
}

- (void)renameSessionWithID:(NSString *)sessionID currentTitle:(NSString *)currentTitle {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Rename Chat", @"alert title") message:nil preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = currentTitle;
        textField.placeholder = NSLocalizedString(@"Chat name", @"rename chat text field placeholder");
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Rename", @"alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSString *title = [alert.textFields.firstObject.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
        BOOL isCustom = title.length > 0;
        if (!isCustom)
            title = ISHLLMSessionTitleFromMessages(ISHLLMLoadSessionMessages(sessionID));
        ISHLLMUpdateSessionEntry(sessionID, @{@"title": title.length > 0 ? title : @"New Chat", @"titleIsCustom": @(isCustom)});
        [self reload];
        // Renaming the open chat has to reach the toolbar label too.
        if ([sessionID isEqualToString:self.currentSessionID] && self.sessionSelected != nil)
            self.sessionSelected(sessionID);
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
