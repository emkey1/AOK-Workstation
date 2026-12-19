#import <UIKit/UIKit.h>

// The padding around a plain button's title and image.
//
// contentEdgeInsets is deprecated since iOS 15 in favour of
// UIButtonConfiguration, and is ignored only on a button that HAS a
// configuration. The buttons that call this have none, on purpose: their
// titles, fonts and backgrounds are set the pre-configuration way, which a
// configured button ignores in turn. Moving one to UIButtonConfiguration means
// moving all of its styling at once, so until then this is the one place the
// deprecated call is made.
static inline void ISHButtonSetContentInsets(UIButton *button, UIEdgeInsets insets) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    button.contentEdgeInsets = insets;
#pragma clang diagnostic pop
}
