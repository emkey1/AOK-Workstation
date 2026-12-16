//
//  AboutPages.h
//  AOK-Workstation
//
//  The pages Settings opens that live in files of their own. Their factories
//  stay in AboutViewController.m, where Settings calls them.
//

#import <UIKit/UIKit.h>
#import "WorkspaceViewController.h"

// DiagnosticsViewController.m
@interface DiagnosticsViewController : UIViewController
@end

// Settings -> Keyboard Toolbar (#609); ToolbarKeysViewController.m.
@interface ISHToolbarKeysViewController : UITableViewController <WorkspaceTextScaledPage>
@end

// DesktopSetupViewController.m
@interface ISHDesktopSetupViewController : UITableViewController <WorkspaceTextScaledPage>
@end
