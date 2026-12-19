#import <UIKit/UIKit.h>

// A hardware-keyboard command with a title for the shortcut overlay: what
// +keyCommandWithInput:modifierFlags:action:discoverabilityTitle: made, without
// the call iOS 13 deprecated. That method left title empty and set
// discoverabilityTitle, which is exactly what this does.
static inline UIKeyCommand *ISHKeyCommand(NSString *input, UIKeyModifierFlags flags,
                                          SEL action, NSString *title) {
    UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:input modifierFlags:flags action:action];
    command.discoverabilityTitle = title;
    return command;
}
