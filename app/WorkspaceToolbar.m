//
//  WorkspaceToolbar.m
//  AOK-Workstation
//

#import "WorkspaceToolbar.h"

UIView *ISHWorkspaceToolbarView(NSArray<UIView *> *items, CGFloat spacing) {
    UIView *toolbar = [UIView new];
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:items];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisHorizontal;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = spacing;
    [toolbar addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:toolbar.leadingAnchor constant:10],
        [stack.trailingAnchor constraintEqualToAnchor:toolbar.trailingAnchor constant:-10],
        [stack.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
    ]];
    return toolbar;
}

UIButton *ISHWorkspaceToolbarIconButton(NSString *symbolName, id target, SEL action) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    [button setImage:[UIImage systemImageNamed:symbolName] forState:UIControlStateNormal];
    if (action != NULL)
        [button addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    [button.widthAnchor constraintGreaterThanOrEqualToConstant:28].active = YES;
    return button;
}

UILabel *ISHWorkspaceToolbarTitleLabel(NSString *text) {
    UILabel *label = [UILabel new];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightMedium];
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    label.textAlignment = NSTextAlignmentCenter;
    label.text = text;
    [label setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    return label;
}
