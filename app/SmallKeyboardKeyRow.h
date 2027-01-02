//
//  SmallKeyboardKeyRow.h
//  AOK-Workstation
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// iPadOS's small floating keyboard (a pinch on the keyboard), and the extra keys
// that go with it. An inputAccessoryView stays at the bottom of the screen, as wide
// as the screen, while that keyboard floats; so the owner takes its row back from
// UIKit and shows it here instead, as a panel as wide as the small keyboard that
// sits on it and follows it.
@interface ISHSmallKeyboardKeyRow : NSObject

// `change` is called on the main thread when -keyboardIsSmall changes. `responder` is
// the view that has the keyboard: having it reload its input views, or take the
// keyboard afresh, is what makes iOS say where the small keyboard is.
- (instancetype)initWithResponder:(UIResponder *)responder change:(void (^)(void))change;

// Watches the keyboard in this window, while the owner has the keyboard; nil stops,
// and takes the panel away. What was last seen is remembered, for every owner, so
// that the next one starts with the right row.
- (void)watchInWindow:(UIWindow *_Nullable)window;

@property (nonatomic, readonly) BOOL keyboardIsSmall;
// An ordinary docked keyboard is on screen in the watched window.
@property (nonatomic, readonly) BOOL keyboardIsDocked;

// The row, resized to fill a panel this high. The same view again only changes the height.
- (void)showRow:(UIView *)row height:(CGFloat)height backgroundColor:(UIColor *)color;
- (BOOL)isShowingRow:(UIView *)row;
- (void)removeRow;

@end

NS_ASSUME_NONNULL_END
