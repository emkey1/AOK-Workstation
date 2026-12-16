//
//  MotePadFileBrowser.h
//  AOK-Workstation
//
//  MotePad's Open and Save As browser.
//

#import <UIKit/UIKit.h>

// A minimal guest-filesystem browser used for Open and Save As. It walks the guest
// VFS through MotePadDocumentStore (directories first, then files) and either returns
// a chosen file (Open) or a chosen directory + typed filename (Save). Presented inside
// a UINavigationController; descending into a directory pushes a fresh instance.
typedef NS_ENUM(NSInteger, MotePadBrowserMode) {
    MotePadBrowserModeOpen,
    MotePadBrowserModeSave,
};

@interface MotePadFileBrowserViewController : UITableViewController
- (instancetype)initWithMode:(MotePadBrowserMode)mode
                   directory:(NSString *)directory
               suggestedName:(NSString *)suggestedName
                  completion:(void (^)(NSString *selectedGuestPath))completion;
@end
