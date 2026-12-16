//
//  WorkspaceToolbar.h
//  AOK-Workstation
//
//  The toolbar row the file manager and the image and Markdown viewers put
//  above their content.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// `items`, left to right, in a horizontal stack centred vertically and 10pt in
// from each side, inside a view the caller adds and sizes (44pt high).
UIView *ISHWorkspaceToolbarView(NSArray<UIView *> *items, CGFloat spacing);
// An SF Symbol button for the row, at least 28pt wide. With no action it does
// nothing on a tap (a button that shows a menu instead).
UIButton *ISHWorkspaceToolbarIconButton(NSString *symbolName, id _Nullable target, SEL _Nullable action);
// A viewer's title in the row: 13pt medium, centred, truncating at the end,
// and the first thing to give way when the row is short of space.
UILabel *ISHWorkspaceToolbarTitleLabel(NSString *text);

NS_ASSUME_NONNULL_END
