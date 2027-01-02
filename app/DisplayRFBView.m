#import "DisplayRFBView.h"
#import "BarButton.h"
#import "SmallKeyboardKeyRow.h"
#import "UserPreferences.h"
#import <GameController/GameController.h>
#include <stdatomic.h>
#include "fs/virtgpu.h"

NS_ASSUME_NONNULL_BEGIN

@interface DisplayRFBView ()
- (void)directFrameArrivedWithWidth:(uint32_t)width height:(uint32_t)height;
- (void)directFramesEnded;
@end

// Takes wl-present's frames on the guest thread presenting them, so it holds
// no strong reference to the view (whose last release there would run UIKit
// teardown off the main thread): the frames go into a texture of its own, and
// the view is told on the main thread.
@interface DisplayDirectFrames : NSObject {
  @public
    id<MTLDevice> _device;
    id<MTLCommandQueue> _queue;     // the view's: drawing then follows each blit
    id<MTLTexture> _Nullable _texture;  // @synchronized(self)
    uint32_t _display;
    atomic_bool _visible;
}
@property (weak, nullable) DisplayRFBView *view;
@end

@implementation DisplayDirectFrames

- (id<MTLTexture> _Nullable)texture {
    @synchronized (self) {
        return _texture;
    }
}

- (BOOL)presentFrame:(const struct virtgpu_frame *)frame {
    if (!atomic_load(&_visible))
        return NO;
    if (frame->width == 0 || frame->height == 0 || frame->width > 16384 || frame->height > 16384 ||
            frame->stride < frame->width * 4 || (size_t) frame->stride * frame->height > frame->size)
        return NO;
    // The shared memory itself, no copy: page-aligned and whole pages (see
    // struct virtgpu_frame), and alive until this returns.
    id<MTLBuffer> buffer = [_device newBufferWithBytesNoCopy:frame->pixels
                                                      length:frame->size
                                                     options:MTLResourceStorageModeShared
                                                 deallocator:nil];
    if (buffer == nil)
        return NO;
    id<MTLTexture> texture;
    BOOL whole = NO;
    @synchronized (self) {
        if (_texture == nil || _texture.width != frame->width || _texture.height != frame->height) {
            MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                                    width:frame->width
                                                                                                   height:frame->height
                                                                                                mipmapped:NO];
            descriptor.usage = MTLTextureUsageShaderRead;
            descriptor.storageMode = MTLStorageModePrivate;
            _texture = [_device newTextureWithDescriptor:descriptor];
            whole = YES;
        }
        texture = _texture;
    }
    if (texture == nil)
        return NO;
    NSUInteger x = 0, y = 0, w = frame->width, h = frame->height;
    if (!whole && frame->damage_width > 0 && frame->damage_height > 0 &&
            frame->damage_x >= 0 && frame->damage_y >= 0 &&
            (uint32_t) frame->damage_x < frame->width && (uint32_t) frame->damage_y < frame->height) {
        x = (NSUInteger) frame->damage_x;
        y = (NSUInteger) frame->damage_y;
        w = MIN((NSUInteger) frame->damage_width, frame->width - x);
        h = MIN((NSUInteger) frame->damage_height, frame->height - y);
    }
    id<MTLCommandBuffer> commandBuffer = [_queue commandBuffer];
    id<MTLBlitCommandEncoder> blit = [commandBuffer blitCommandEncoder];
    [blit copyFromBuffer:buffer
            sourceOffset:y * frame->stride + x * 4
       sourceBytesPerRow:frame->stride
     sourceBytesPerImage:frame->stride * h
              sourceSize:MTLSizeMake(w, h, 1)
               toTexture:texture
        destinationSlice:0
        destinationLevel:0
       destinationOrigin:MTLOriginMake(x, y, 0)];
    [blit endEncoding];
    [commandBuffer commit];
    [commandBuffer waitUntilCompleted];
    if (commandBuffer.status != MTLCommandBufferStatusCompleted)
        return NO; // e.g. the app went to the background: GPU work is refused there
    uint32_t width = frame->width, height = frame->height;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.view directFrameArrivedWithWidth:width height:height];
    });
    return YES;
}

- (void)clipboardText:(NSString *)text {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.view.rfbClient deliverServerCutText:text];
    });
}

- (void)presenterGone {
    @synchronized (self) {
        _texture = nil;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.view directFramesEnded];
    });
}

@end

// virtgpu_present_fn; ctx is a DisplayDirectFrames the hook's registration
// holds a reference to.
static int display_direct_frame(const struct virtgpu_frame *frame, void *ctx) {
    DisplayDirectFrames *sink = (__bridge DisplayDirectFrames *) ctx;
    // A guest thread has no pool of its own: without one, every Metal object
    // made here would live until the thread exits.
    @autoreleasepool {
        if (frame == NULL) {
            [sink presenterGone];
            return 0;
        }
        return [sink presentFrame:frame] ? 0 : 1;
    }
}

static void display_direct_clipboard(const char *text, size_t len, void *ctx) {
    DisplayDirectFrames *sink = (__bridge DisplayDirectFrames *) ctx;
    @autoreleasepool {
        NSString *string = [[NSString alloc] initWithBytes:text length:len encoding:NSUTF8StringEncoding];
        if (string != nil)
            [sink clipboardText:string];
    }
}

static const struct virtgpu_present_ops display_direct_ops = {
    .frame = display_direct_frame,
    .clipboard = display_direct_clipboard,
};

@interface DisplayRFBView () <MTKViewDelegate, UIKeyInput>
// The texture the source has already uploaded this frame; what a mirror draws.
@property (nonatomic, readonly, nullable) id<MTLTexture> framebufferTexture;
- (void)drawTexture:(nullable id<MTLTexture>)texture;
- (void)adoptCursorStateFromMirrorSource;
// Shared body of both public initializers; nil source means "not a mirror".
- (instancetype)initWithFrame:(CGRect)frameRect mirrorSource:(nullable DisplayRFBView *)sourceView;
@end

@implementation DisplayRFBView {
    id<MTLCommandQueue> _commandQueue;
    id<MTLRenderPipelineState> _pipelineState;
    id<MTLTexture> _Nullable _texture;
    DisplayDirectFrames *_Nullable _direct;
    uint32_t _directWidth, _directHeight;
    BOOL _hasCursor;    // the RFB server gave a cursor shape to overlay
    BOOL _textureStale; // _texture missed updates while direct frames showed
    NSMutableArray<UIKeyCommand *> *_Nullable _keyCommands;
    OptionMapping _keyCommandsOptionMapping; // what _keyCommands was built for
    // Hardware keys held down, by HID usage, with the keysym each went down
    // as: its release sends the same keysym whatever the modifiers are by then.
    NSMutableDictionary<NSNumber *, NSNumber *> *_Nullable _heldKeys;

    UIImageView *_Nullable _cursorView;
    CGSize _cursorImageSize;
    CGPoint _cursorHotspot;
    CGPoint _lastPointerViewPoint; // last touch location, in this view's own coordinate space
    BOOL _havePointerPoint;        // ...once there has been one

    // Touchpad mode (UserPreferences displayTouchpadMode, GH #628): fingers
    // move the pointer from where it is instead of putting it under them.
    // One gesture runs from the first finger down to the last one up.
    NSMutableArray<UITouch *> *_Nullable _tpTouches; // fingers down now
    CGPoint _tpLastCentroid;         // where their centre was at the last event
    NSTimeInterval _tpLastEventTime; // ...and when
    NSTimeInterval _tpBeganAt;       // the first finger's touch-down
    CGFloat _tpTravel;               // how far the centre has moved, in points
    NSUInteger _tpMaxFingers;        // the most fingers down at once
    BOOL _tpDragArmed;               // began right after a tap: moving it drags
    BOOL _tpDragging;                // the left button is held for that drag
    NSTimeInterval _tpLastTapAt;     // when the last one-finger tap ended
    CGFloat _tpScrollX, _tpScrollY;  // two-finger travel not yet sent as wheel steps
    // Fingers as the pointer (Touchpad Mode off). The press waits a moment
    // after touch-down, so that a second finger can make it a scroll instead
    // of a click on whatever lay under the first: see -pointerFingersDown:.
    NSMutableArray<UITouch *> *_ptTouches; // fingers down, first first
    CGPoint _ptStart;                // where the first one touched
    BOOL _ptPressed;                 // the left button has been sent down
    BOOL _ptScrolling;               // a second finger came: this gesture scrolls
    NSUInteger _ptPressGeneration;   // invalidates a scheduled press
    CGPoint _ptLastCentroid;         // the fingers' centre at the last event
    CGFloat _ptScrollX, _ptScrollY;  // travel not yet sent as wheel steps
    CGFloat _wheelX, _wheelY;        // the same, for a trackpad's or mouse's scrolling
    // The same position in framebuffer coordinates. A mirror has no pointer
    // input of its own and a different size, so this is what it scales into
    // its own bounds to place the cursor overlay.
    CGPoint _lastPointerFramebufferPoint;
    CGSize _lastLaidOutSize; // for sizeDidChange

    // Accessory key strip shown above/instead of the soft keyboard (the Display
    // surface is its own first responder, so TerminalViewController's bar never
    // applies here). Modifier keys latch one-shot: they hold their keysym down
    // until the next key/character is sent, then release.
    UIInputView *_Nullable _accessoryBar;
    UIStackView *_Nullable _accessoryKeyStack; // externally-hosted equivalent of _accessoryBar; see -accessoryKeyStack
    NSArray<BarButton *> *_Nullable _accessoryModifierKeys;
    // Last value -inputAccessoryView would have returned nil-ness for, so
    // -hardwareKeyboardDidChange: can tell a real change from a no-op one.
    // See that method for why this matters.
    BOOL _accessoryBarHidden;
    // The same row, on iPadOS's small floating keyboard.
    ISHSmallKeyboardKeyRow *_Nullable _smallKeyboardKeyRow;
    NSLayoutConstraint *_Nullable _accessoryBarBottomConstraint;
}

- (instancetype)initWithFrame:(CGRect)frameRect {
    return [self initWithFrame:frameRect mirrorSource:nil];
}

- (instancetype)initWithFrame:(CGRect)frameRect mirroringSourceView:(DisplayRFBView *)sourceView {
    return [self initWithFrame:frameRect mirrorSource:sourceView];
}

- (instancetype)initWithFrame:(CGRect)frameRect mirrorSource:(nullable DisplayRFBView *)sourceView {
    // The mirror must render on the SAME device as its source, or the source's
    // texture is not legal to sample from here.
    id<MTLDevice> device = sourceView != nil ? sourceView.device : MTLCreateSystemDefaultDevice();
    self = [super initWithFrame:frameRect device:device];
    if (self != nil) {
        _mirrorSourceView = sourceView;
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.delegate = self;
        // Fully on-demand rendering: draw only when a frame actually
        // arrived, not on a continuous display-link tick. setNeedsDisplay
        // coalesces any calls that land within the same vsync window into a
        // single -drawInMTKView:, which is the mechanism by which this
        // should beat noVNC's per-rect canvas putImageData in a WebView.
        self.enableSetNeedsDisplay = YES;
        self.paused = YES;
        self.framebufferOnly = YES;
        self.backgroundColor = UIColor.blackColor;
        self.layer.cornerRadius = 10.0;
        self.layer.masksToBounds = YES;
        // Two fingers scroll in both modes, and a touchpad's right-click
        // takes two, so the second finger has to be delivered.
        self.multipleTouchEnabled = YES;
        // Without this, iOS reserves space above the accessory bar for its own
        // (never-shown, since we have no text field) predictive-text strip
        // whenever a hardware keyboard is attached, leaving a visible gap
        // between the accessory bar and the true bottom edge (same fix as
        // TerminalView.m, discovered independently here).
        self.inputAssistantItem.leadingBarButtonGroups = @[];
        self.inputAssistantItem.trailingBarButtonGroups = @[];
        // Trackpad/mouse movement without a button held never generates
        // touch events at all (only click-and-drag does, via iPadOS's
        // touch-compatibility synthesis) -- this is the only way to track
        // the remote cursor to plain hover movement.
        [self addGestureRecognizer:[[UIHoverGestureRecognizer alloc] initWithTarget:self action:@selector(handleHover:)]];
        // A trackpad's two-finger scroll and a mouse's wheel arrive as neither
        // touches nor hover: only a pan recogniser that allows scrolling sees
        // them. This one takes no touches at all, so it never competes with
        // the fingers above.
        UIPanGestureRecognizer *wheel = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleScroll:)];
        wheel.allowedScrollTypesMask = UIScrollTypeMaskAll;
        wheel.allowedTouchTypes = @[];
        wheel.cancelsTouchesInView = NO;
        [self addGestureRecognizer:wheel];

        // The accessory strip is suppressed while a hardware keyboard is attached and
        // the user asked for that (Settings -> External Keyboard); connect/disconnect
        // has to re-evaluate it or the decision goes stale (same lesson as the
        // terminal's bar, GH #520).
        if (@available(iOS 14.0, *)) {
            [NSNotificationCenter.defaultCenter addObserver:self
                                                   selector:@selector(hardwareKeyboardDidChange:)
                                                       name:GCKeyboardDidConnectNotification
                                                     object:nil];
            [NSNotificationCenter.defaultCenter addObserver:self
                                                   selector:@selector(hardwareKeyboardDidChange:)
                                                       name:GCKeyboardDidDisconnectNotification
                                                     object:nil];
        }

        _commandQueue = [device newCommandQueue];
        id<MTLLibrary> library = [device newDefaultLibrary];
        id<MTLFunction> vertexFn = [library newFunctionWithName:@"display_rfb_vertex"];
        id<MTLFunction> fragmentFn = [library newFunctionWithName:@"display_rfb_fragment"];
        // A nil function here (e.g. DisplayRFBShaders.metal not actually
        // compiled into this bundle's default.metallib) produces an invalid
        // MTLRenderPipelineDescriptor -- Metal API Validation treats that as
        // a hard abort, not a graceful nil+error return, so this must be
        // caught before ever calling newRenderPipelineStateWithDescriptor:.
        if (vertexFn != nil && fragmentFn != nil) {
            MTLRenderPipelineDescriptor *pipelineDescriptor = [MTLRenderPipelineDescriptor new];
            pipelineDescriptor.vertexFunction = vertexFn;
            pipelineDescriptor.fragmentFunction = fragmentFn;
            pipelineDescriptor.colorAttachments[0].pixelFormat = self.colorPixelFormat;
            NSError *error = nil;
            _pipelineState = [device newRenderPipelineStateWithDescriptor:pipelineDescriptor error:&error];
        }
        if (sourceView != nil) {
            // Purely a rendering surface: it lives on a non-interactive scene
            // that can never be key, so it can neither be first responder nor
            // receive touches -- and letting it try would only compete with
            // the source view for the pointer state they share.
            self.userInteractionEnabled = NO;
            // Rounded corners make sense inside a Workspace window; on a
            // display filled edge-to-edge they would just notch the desktop.
            self.layer.cornerRadius = 0.0;
            [self adoptCursorStateFromMirrorSource];
        }
    }
    return self;
}

// What a mirror draws: whatever this view is showing now -- the GPU's direct
// frames while they come, the RFB client's framebuffer otherwise.
- (nullable id<MTLTexture>)framebufferTexture {
    if (_directFrames)
        return [_direct texture];
    return _texture;
}

#pragma mark - MTKViewDelegate

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void) view;
    (void) size;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    // The cursor overlay is placed in view coordinates scaled from the
    // framebuffer, so a size change (a resized Workspace window, or a mirror
    // taking on the external display's geometry) invalidates its frame.
    [self repositionCursor];
    if (!CGSizeEqualToSize(self.bounds.size, _lastLaidOutSize)) {
        _lastLaidOutSize = self.bounds.size;
        if (self.sizeDidChange != nil)
            self.sizeDidChange();
    }
}

- (void)drawInMTKView:(MTKView *)view {
    DisplayRFBView *mirrorSource = self.mirrorSourceView;
    if (mirrorSource != nil) {
        // Draw the source's texture as-is. No client read and -- crucially --
        // no acknowledge: the source owns that handshake, and a second
        // acknowledge would release the client to overwrite its buffer while
        // the source was still uploading out of it.
        [self drawTexture:mirrorSource.framebufferTexture];
        return;
    }
    if (_directFrames) {
        // An update already on its way when VNC was paused: dropped, but
        // acknowledged, since the client reads nothing more (clipboard,
        // cursor shapes) until it is.
        [_rfbClient acknowledgeFramebufferRead];
        id<MTLTexture> texture = [_direct texture];
        if (texture != nil) {
            [self drawTexture:texture];
            // The same frame on the second screen, now, for the reasons given
            // below the RFB upload.
            [self.mirrorView draw];
        }
        return;
    }
    DisplayRFBClient *client = _rfbClient;
    uint16_t width = client.framebufferWidth;
    uint16_t height = client.framebufferHeight;
    const uint8_t *bytes = client.framebufferBytes;
    if (client == nil || width == 0 || height == 0 || bytes == NULL)
        return;

    [self ensureTextureWithWidth:width height:height];

    // Upload only what actually changed -- client.dirtyRect is the bounding
    // box of every rect in the completed update, which for typical "mostly
    // static desktop, small localized change" traffic (cursor blink, a text
    // cursor, a small window redraw) is far smaller than the full
    // framebuffer. bytesPerRow stays the FULL row stride even though we're
    // uploading a sub-region -- replaceRegion reads regionWidth*4 bytes per
    // row and advances by bytesPerRow between rows, so this reads a strided
    // sub-rectangle straight out of the full buffer with no extra copy.
    CGRect dirty = CGRectIntegral(CGRectIntersection(client.dirtyRect, CGRectMake(0, 0, width, height)));
    if (_textureStale) {
        _textureStale = NO;
        dirty = CGRectMake(0, 0, width, height);
    }
    if (CGRectIsNull(dirty) || CGRectIsEmpty(dirty)) {
        // Nothing in the texture actually changed (e.g. an update that was
        // purely a cursor rect, handled separately as an overlay) -- no GPU
        // work needed, just keep the RFB pull loop going.
        [client acknowledgeFramebufferRead];
        return;
    }
    size_t stride = (size_t) width * 4;
    NSUInteger originX = (NSUInteger) dirty.origin.x;
    NSUInteger originY = (NSUInteger) dirty.origin.y;
    const uint8_t *regionStart = bytes + (size_t) originY * stride + (size_t) originX * 4;
    MTLRegion region = MTLRegionMake2D(originX, originY, (NSUInteger) dirty.size.width, (NSUInteger) dirty.size.height);
    [_texture replaceRegion:region mipmapLevel:0 withBytes:regionStart bytesPerRow:stride];
    // Safe the instant replaceRegion returns: Metal has its own copy of the
    // pixel data by then, so the client can start overwriting its buffer
    // with the next update immediately -- no need to wait for the encode/
    // present below to actually finish on the GPU.
    [client acknowledgeFramebufferRead];
    [self drawTexture:_texture];
    // Same frame, second screen -- drawn synchronously, NOT via setNeedsDisplay.
    // The two views share one texture, and the acknowledge above has already
    // released the client to send the next update: a mirror that waited for its own
    // vsync would sample a texture that was already part-way into the following
    // frame, which tears visibly (seen as a sheared image on a full-framebuffer
    // update). Encoding here keeps its frame identical to the one just drawn
    // locally.
    //
    // Through -draw, not -drawTexture: directly. An MTKView replaces its
    // currentDrawable only at the end of -draw, so a mirror that was handed
    // frames any other way presented its first drawable again and again: the
    // external display showed the frame from the moment it connected and never
    // another (GH #540, iPhone 16 Plus on 564). -draw runs the mirror's own
    // -drawInMTKView:, which samples this view's texture, now.
    [self.mirrorView draw];
}

- (void)drawTexture:(nullable id<MTLTexture>)texture {
    if (_pipelineState == nil || texture == nil)
        return; // shader pipeline failed to build; keep the RFB session alive without rendering

    id<CAMetalDrawable> drawable = self.currentDrawable;
    MTLRenderPassDescriptor *pass = self.currentRenderPassDescriptor;
    if (drawable == nil || pass == nil)
        return;
    id<MTLCommandBuffer> commandBuffer = [_commandQueue commandBuffer];
    id<MTLRenderCommandEncoder> encoder = [commandBuffer renderCommandEncoderWithDescriptor:pass];
    [encoder setRenderPipelineState:_pipelineState];
    [encoder setFragmentTexture:texture atIndex:0];
    [encoder drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
    [encoder endEncoding];
    [commandBuffer presentDrawable:drawable];
    [commandBuffer commit];
}

- (void)ensureTextureWithWidth:(uint16_t)width height:(uint16_t)height {
    if (_texture != nil && _texture.width == width && _texture.height == height)
        return;
    MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                            width:width
                                                                                           height:height
                                                                                        mipmapped:NO];
    descriptor.usage = MTLTextureUsageShaderRead;
    descriptor.storageMode = MTLStorageModeShared;
    _texture = [self.device newTextureWithDescriptor:descriptor];
}

#pragma mark - Direct frames

- (void)startDirectFramesForDisplay:(uint32_t)display {
    if (_direct != nil && _direct->_display == display)
        return;
    [self stopDirectFrames];
    DisplayDirectFrames *sink = [DisplayDirectFrames new];
    sink->_device = self.device;
    sink->_queue = _commandQueue;
    sink->_display = display;
    atomic_init(&sink->_visible, [self directVisible]);
    sink.view = self;
    _direct = sink;
    virtgpu_set_present_hook(display, &display_direct_ops, (__bridge_retained void *) sink);
    // Per scene: this app adopts UIScene, and one window may go to the
    // background while another stays.
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(directVisibilityChanged:)
                                               name:UISceneDidEnterBackgroundNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(directVisibilityChanged:)
                                               name:UISceneWillEnterForegroundNotification object:nil];
}

- (void)stopDirectFrames {
    if (_direct == nil)
        return;
    [self detachDirectFrames];
    [self directFramesEnded];
}

- (void)detachDirectFrames {
    DisplayDirectFrames *sink = _direct;
    _direct = nil;
    [NSNotificationCenter.defaultCenter removeObserver:self name:UISceneDidEnterBackgroundNotification object:nil];
    [NSNotificationCenter.defaultCenter removeObserver:self name:UISceneWillEnterForegroundNotification object:nil];
    // Waits out a frame in progress; after it, nothing calls the sink again.
    virtgpu_clear_present_hook(sink->_display, (__bridge void *) sink);
    CFRelease((__bridge CFTypeRef) sink);
}

// Nobody sees frames with this window in the background (and Metal refuses
// the work when the whole app is): wl-present is told so, and captures less
// often.
- (BOOL)directVisible {
    UIWindowScene *scene = self.window.windowScene;
    return scene != nil && scene.activationState != UISceneActivationStateBackground;
}

- (void)directVisibilityChanged:(NSNotification *)note {
    if (_direct == nil || note.object != self.window.windowScene)
        return;
    BOOL background = [note.name isEqualToString:UISceneDidEnterBackgroundNotification];
    atomic_store(&_direct->_visible, !background);
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    if (_direct != nil)
        atomic_store(&_direct->_visible, [self directVisible]);
}

- (void)directFrameArrivedWithWidth:(uint32_t)width height:(uint32_t)height {
    if (_direct == nil)
        return; // stopped since
    _directWidth = width;
    _directHeight = height;
    if (!_directFrames) {
        _directFrames = YES;
        _rfbClient.framebufferUpdatesPaused = YES;
        _cursorView.hidden = YES;
        [self.mirrorView adoptCursorStateFromMirrorSource];
    }
    [self setNeedsDisplay];
}

- (void)directFramesEnded {
    if (!_directFrames)
        return;
    _directFrames = NO;
    _textureStale = YES;
    _rfbClient.framebufferUpdatesPaused = NO;
    if (_hasCursor) {
        _cursorView.hidden = NO;
        [self repositionCursor];
    }
    [self.mirrorView adoptCursorStateFromMirrorSource];
    [self setNeedsDisplay];
}

// The desktop's size in pixels: the direct frames' while they come, the RFB
// client's otherwise.
- (CGSize)desktopPixelSize {
    if (_directFrames && _directWidth != 0)
        return CGSizeMake(_directWidth, _directHeight);
    return CGSizeMake(_rfbClient.framebufferWidth, _rfbClient.framebufferHeight);
}

- (void)dealloc {
    if (_direct != nil)
        [self detachDirectFrames];
}

#pragma mark - Pointer input

static BOOL DisplayHardwareKeyboardAttached(void) {
    if (@available(iOS 14.0, *))
        return GCKeyboard.coalescedKeyboard != nil;
    return NO;
}

- (void)takeKeyboardFocusIfWanted {
    if (self.isFirstResponder)
        return;
    // Not under the on-screen gamepad: the software keyboard covers its
    // sticks and d-pad, which then take no touches at all. A hardware
    // keyboard covers nothing.
    if (DisplayHardwareKeyboardAttached() ||
            (UserPreferences.shared.autoShowKeyboard && !self.keyboardPutAway &&
             !UserPreferences.shared.displayGamepad))
        [self becomeFirstResponder];
}

// A touch is a click in the desktop, not a request to type: it takes focus
// only for a hardware keyboard's keys. Taking it otherwise brings up the
// software keyboard, which on an iPad with no keyboard came back on every
// click, Auto-Show or not. The software keyboard comes from Auto-Show when
// the display opens, or from the menu's Show Keyboard.
- (void)takeKeyboardFocusFromTouch {
    if (!self.isFirstResponder && DisplayHardwareKeyboardAttached())
        [self becomeFirstResponder];
}

// Three kinds of touch: fingers in Touchpad Mode (the touchpad* methods),
// fingers as the pointer (the pointerFingers* methods), and the rest -- a
// pencil, or a trackpad's or mouse's click -- which point at what they touch,
// one at a time, as they always have.
- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *_Nullable)event {
    [self takeKeyboardFocusFromTouch];
    NSSet<UITouch *> *fingers = [self touchpadFingersIn:touches];
    if (fingers.count != 0)
        [self touchpadFingersDown:fingers];
    NSSet<UITouch *> *rest = [self touches:touches without:fingers];
    NSSet<UITouch *> *pointing = [self pointerFingersIn:rest];
    if (pointing.count != 0)
        [self pointerFingersDown:pointing];
    rest = [self touches:rest without:pointing];
    if (rest.count != 0)
        [self sendPointerEventFromTouches:rest down:YES];
}

- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *_Nullable)event {
    NSSet<UITouch *> *fingers = [self touchpadFingersIn:touches];
    if (fingers.count != 0)
        [self touchpadFingersMoved];
    NSSet<UITouch *> *rest = [self touches:touches without:fingers];
    NSSet<UITouch *> *pointing = [self pointerFingersIn:rest];
    if (pointing.count != 0)
        [self pointerFingersMoved];
    rest = [self touches:rest without:pointing];
    if (rest.count != 0)
        [self sendPointerEventFromTouches:rest down:YES];
}

- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *_Nullable)event {
    [self touchesFinished:touches cancelled:NO];
}

- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *_Nullable)event {
    [self touchesFinished:touches cancelled:YES];
}

- (void)touchesFinished:(NSSet<UITouch *> *)touches cancelled:(BOOL)cancelled {
    NSSet<UITouch *> *fingers = [self touchpadFingersIn:touches];
    if (fingers.count != 0)
        [self touchpadFingersUp:fingers cancelled:cancelled];
    NSSet<UITouch *> *rest = [self touches:touches without:fingers];
    NSSet<UITouch *> *pointing = [self pointerFingersIn:rest];
    if (pointing.count != 0)
        [self pointerFingersUp:pointing cancelled:cancelled];
    rest = [self touches:rest without:pointing];
    if (rest.count != 0)
        [self sendPointerEventFromTouches:rest down:NO];
}

#pragma mark - Touchpad mode

// RFB's button mask: bits 0-2 are the left, middle and right buttons; 3 and 4
// are one step of the wheel up and down, 5 and 6 left and right.
enum {
    DisplayButtonLeft = 0x01,
    DisplayButtonMiddle = 0x02,
    DisplayButtonRight = 0x04,
    DisplayWheelUp = 0x08,
    DisplayWheelDown = 0x10,
    DisplayWheelLeft = 0x20,
    DisplayWheelRight = 0x40,
};

// How a gesture is read. Points are this view's.
static const CGFloat DisplayTouchpadTapSlop = 8.0;         // a tap moves less than this...
static const NSTimeInterval DisplayTouchpadTapTime = 0.35; // ...and is over within this
static const NSTimeInterval DisplayTouchpadDragWindow = 0.30; // a touch this soon after a tap drags
static const CGFloat DisplayTouchpadWheelStep = 14.0;      // two-finger travel per wheel step

// The pointer's travel for a finger's: one for one when slow, so a target can
// be approached exactly, and up to three times as far when fast, so the
// screen can be crossed in a stroke.
static CGFloat DisplayTouchpadGain(CGFloat pointsPerSecond) {
    const CGFloat slow = 120.0, fast = 1400.0;
    if (pointsPerSecond <= slow)
        return 1.0;
    if (pointsPerSecond >= fast)
        return 3.0;
    return 1.0 + 2.0 * (pointsPerSecond - slow) / (fast - slow);
}

// Fingers are touchpad input while the preference is on. A mouse or a
// trackpad's pointer already is one, and a pencil points at what it touches:
// both stay as they were.
- (NSSet<UITouch *> *)touchpadFingersIn:(NSSet<UITouch *> *)touches {
    if (!UserPreferences.shared.displayTouchpadMode && _tpTouches.count == 0)
        return [NSSet set];
    NSMutableSet<UITouch *> *fingers = [NSMutableSet set];
    for (UITouch *touch in touches) {
        if (touch.type == UITouchTypeDirect || [_tpTouches containsObject:touch])
            [fingers addObject:touch];
    }
    return fingers;
}

- (NSSet<UITouch *> *)touches:(NSSet<UITouch *> *)touches without:(NSSet<UITouch *> *)fingers {
    NSMutableSet<UITouch *> *rest = [touches mutableCopy];
    [rest minusSet:fingers];
    return rest;
}

- (CGPoint)touchpadCentroid {
    CGPoint sum = CGPointZero;
    for (UITouch *touch in _tpTouches) {
        CGPoint p = [touch locationInView:self];
        sum.x += p.x;
        sum.y += p.y;
    }
    NSUInteger n = MAX((NSUInteger) 1, _tpTouches.count);
    return CGPointMake(sum.x / n, sum.y / n);
}

// Where the pointer is, for a gesture that moves it from there: where the
// last event of any kind left it, or the middle of the desktop before any.
- (CGPoint)touchpadPointer {
    if (!_havePointerPoint)
        return CGPointMake(CGRectGetMidX(self.bounds), CGRectGetMidY(self.bounds));
    return _lastPointerViewPoint;
}

- (void)touchpadSendButtons:(uint8_t)buttons {
    [self sendPointerEventAtViewPoint:[self touchpadPointer] buttonMask:buttons];
}

- (void)touchpadClick:(uint8_t)button {
    uint8_t held = _tpDragging ? DisplayButtonLeft : 0;
    [self touchpadSendButtons:held | button];
    [self touchpadSendButtons:held];
}

- (void)touchpadFingersDown:(NSSet<UITouch *> *)fingers {
    if (_tpTouches == nil)
        _tpTouches = [NSMutableArray array];
    NSTimeInterval now = fingers.anyObject.timestamp;
    BOOL first = _tpTouches.count == 0;
    for (UITouch *touch in fingers) {
        if (![_tpTouches containsObject:touch])
            [_tpTouches addObject:touch];
    }
    if (first) {
        _tpBeganAt = now;
        _tpTravel = 0;
        _tpMaxFingers = 0;
        _tpScrollX = _tpScrollY = 0;
        _tpDragging = NO;
        // Tap, then touch again at once and move: the second touch drags
        // with the button held, as a laptop's touchpad has it.
        _tpDragArmed = _tpLastTapAt != 0 && now - _tpLastTapAt < DisplayTouchpadDragWindow;
    }
    _tpMaxFingers = MAX(_tpMaxFingers, _tpTouches.count);
    // A finger joining moves the centre without anything having moved.
    _tpLastCentroid = [self touchpadCentroid];
    _tpLastEventTime = now;
}

- (void)touchpadFingersMoved {
    if (_tpTouches.count == 0)
        return;
    CGPoint centroid = [self touchpadCentroid];
    NSTimeInterval now = _tpTouches.lastObject.timestamp;
    for (UITouch *touch in _tpTouches)
        now = MAX(now, touch.timestamp);
    CGFloat dx = centroid.x - _tpLastCentroid.x;
    CGFloat dy = centroid.y - _tpLastCentroid.y;
    CGFloat distance = hypot(dx, dy);
    if (distance == 0)
        return;
    NSTimeInterval elapsed = now - _tpLastEventTime;
    _tpLastCentroid = centroid;
    _tpLastEventTime = now;
    BOOL wasStill = _tpTravel < DisplayTouchpadTapSlop;
    _tpTravel += distance;

    if (_tpMaxFingers >= 2) {
        // Two fingers scroll, and the content follows them: down the screen
        // is toward the top of the document, which is the wheel turned up.
        _tpScrollX += dx;
        _tpScrollY += dy;
        [self sendWheelForTravelX:&_tpScrollX y:&_tpScrollY step:DisplayTouchpadWheelStep
                      atViewPoint:[self touchpadPointer] held:_tpDragging ? DisplayButtonLeft : 0];
        return;
    }

    // Within a tap's slop nothing moves, so that a tap lands where the
    // pointer was and not a few pixels off it.
    if (_tpTravel < DisplayTouchpadTapSlop)
        return;
    if (wasStill) {
        if (_tpDragArmed && !_tpDragging) {
            _tpDragging = YES;
            [self touchpadSendButtons:DisplayButtonLeft];
        }
        // The slop itself is not travel: start from here.
        return;
    }
    CGFloat gain = DisplayTouchpadGain(elapsed > 0 ? distance / elapsed : 0);
    CGPoint pointer = [self touchpadPointer];
    pointer.x = MAX(0.0, MIN(CGRectGetWidth(self.bounds) - 1, pointer.x + dx * gain));
    pointer.y = MAX(0.0, MIN(CGRectGetHeight(self.bounds) - 1, pointer.y + dy * gain));
    [self sendPointerEventAtViewPoint:pointer buttonMask:_tpDragging ? DisplayButtonLeft : 0];
}

- (void)touchpadFingersUp:(NSSet<UITouch *> *)fingers cancelled:(BOOL)cancelled {
    NSTimeInterval now = fingers.anyObject.timestamp;
    for (UITouch *touch in fingers)
        [_tpTouches removeObject:touch];
    if (_tpTouches.count != 0) {
        _tpLastCentroid = [self touchpadCentroid];
        return;
    }
    // The last finger is up: the gesture is over.
    if (_tpDragging) {
        _tpDragging = NO;
        [self touchpadSendButtons:0];
        _tpLastTapAt = 0;
        return;
    }
    BOOL tap = !cancelled && _tpTravel < DisplayTouchpadTapSlop && now - _tpBeganAt < DisplayTouchpadTapTime;
    if (!tap) {
        _tpLastTapAt = 0;
        return;
    }
    if (_tpMaxFingers >= 3) {
        [self touchpadClick:DisplayButtonMiddle];
        _tpLastTapAt = 0;
    } else if (_tpMaxFingers == 2) {
        [self touchpadClick:DisplayButtonRight];
        _tpLastTapAt = 0;
    } else {
        // One finger: a click where the pointer is. A second tap right after
        // it is a second click (a double click); a touch that moves is a drag.
        [self touchpadClick:DisplayButtonLeft];
        _tpLastTapAt = now;
    }
}

// Wheel steps for scrolled travel, at a point, with any button held. Travel
// is the content's: down the screen is toward the top of the document, which
// is the wheel turned up. What is left over waits for the next event.
- (void)sendWheelForTravelX:(CGFloat *)travelX y:(CGFloat *)travelY step:(CGFloat)step
                atViewPoint:(CGPoint)point held:(uint8_t)held {
    while (fabs(*travelY) >= step) {
        BOOL down = *travelY > 0;
        [self sendPointerEventAtViewPoint:point buttonMask:held | (down ? DisplayWheelUp : DisplayWheelDown)];
        [self sendPointerEventAtViewPoint:point buttonMask:held];
        *travelY -= down ? step : -step;
    }
    while (fabs(*travelX) >= step) {
        BOOL right = *travelX > 0;
        [self sendPointerEventAtViewPoint:point buttonMask:held | (right ? DisplayWheelLeft : DisplayWheelRight)];
        [self sendPointerEventAtViewPoint:point buttonMask:held];
        *travelX -= right ? step : -step;
    }
}

#pragma mark - Fingers as the pointer

// How long a still finger waits before it presses. Long enough for a second
// finger landing with it to be seen -- two fingers never land in the same
// instant -- and short enough not to be felt in a click or a drag.
static const NSTimeInterval DisplayPointerPressDelay = 0.08;

- (NSSet<UITouch *> *)pointerFingersIn:(NSSet<UITouch *> *)touches {
    NSMutableSet<UITouch *> *fingers = [NSMutableSet set];
    for (UITouch *touch in touches) {
        if (touch.type == UITouchTypeDirect || [_ptTouches containsObject:touch])
            [fingers addObject:touch];
    }
    return fingers;
}

- (CGPoint)pointerCentroid {
    CGPoint sum = CGPointZero;
    for (UITouch *touch in _ptTouches) {
        CGPoint p = [touch locationInView:self];
        sum.x += p.x;
        sum.y += p.y;
    }
    NSUInteger n = MAX((NSUInteger) 1, _ptTouches.count);
    return CGPointMake(sum.x / n, sum.y / n);
}

// The first finger moves the pointer to itself at once, so the desktop's
// hover follows it, and presses a moment later: sooner if it moves (a drag,
// pressed where it began) or lifts (a click). A second finger before then
// makes the gesture a scroll, at where the first one touched.
- (void)pointerFingersDown:(NSSet<UITouch *> *)fingers {
    if (_ptTouches == nil)
        _ptTouches = [NSMutableArray array];
    BOOL first = _ptTouches.count == 0;
    for (UITouch *touch in fingers) {
        if (![_ptTouches containsObject:touch])
            [_ptTouches addObject:touch];
    }
    if (first) {
        _ptStart = [_ptTouches.firstObject locationInView:self];
        _ptPressed = NO;
        _ptScrolling = _ptTouches.count >= 2;
        _ptScrollX = _ptScrollY = 0;
        [self sendPointerEventAtViewPoint:_ptStart buttonMask:0];
        if (!_ptScrolling) {
            NSUInteger generation = ++_ptPressGeneration;
            __weak typeof(self) weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (DisplayPointerPressDelay * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [weakSelf pointerPressIfStill:generation];
            });
        }
    } else if (!_ptPressed) {
        // Not pressed yet: no click has reached the desktop, so this can
        // still be a scroll. (Once pressed, a second finger is ignored and
        // the first one goes on dragging.)
        _ptScrolling = YES;
        _ptPressGeneration++;
    }
    _ptLastCentroid = [self pointerCentroid];
}

- (void)pointerPressIfStill:(NSUInteger)generation {
    if (generation != _ptPressGeneration || _ptPressed || _ptScrolling || _ptTouches.count == 0)
        return;
    _ptPressed = YES;
    [self sendPointerEventAtViewPoint:_ptStart buttonMask:DisplayButtonLeft];
}

- (void)pointerFingersMoved {
    if (_ptTouches.count == 0)
        return;
    if (_ptScrolling) {
        CGPoint centroid = [self pointerCentroid];
        _ptScrollX += centroid.x - _ptLastCentroid.x;
        _ptScrollY += centroid.y - _ptLastCentroid.y;
        _ptLastCentroid = centroid;
        [self sendWheelForTravelX:&_ptScrollX y:&_ptScrollY step:DisplayTouchpadWheelStep
                      atViewPoint:_ptStart held:0];
        return;
    }
    CGPoint p = [_ptTouches.firstObject locationInView:self];
    if (!_ptPressed) {
        // Within a tap's slop the finger has not moved: wait for the press.
        if (hypot(p.x - _ptStart.x, p.y - _ptStart.y) < DisplayTouchpadTapSlop)
            return;
        _ptPressed = YES;
        _ptPressGeneration++;
        [self sendPointerEventAtViewPoint:_ptStart buttonMask:DisplayButtonLeft];
    }
    [self sendPointerEventAtViewPoint:p buttonMask:DisplayButtonLeft];
}

- (void)pointerFingersUp:(NSSet<UITouch *> *)fingers cancelled:(BOOL)cancelled {
    UITouch *leader = _ptTouches.firstObject;
    CGPoint leaderPoint = leader != nil ? [leader locationInView:self] : _ptStart;
    for (UITouch *touch in fingers)
        [_ptTouches removeObject:touch];
    if (_ptTouches.count != 0) {
        _ptLastCentroid = [self pointerCentroid];
        return;
    }
    // The last finger is up: the gesture is over.
    _ptPressGeneration++;
    if (_ptScrolling) {
        _ptScrolling = NO;
        return;
    }
    if (_ptPressed) {
        _ptPressed = NO;
        [self sendPointerEventAtViewPoint:leaderPoint buttonMask:0];
    } else if (!cancelled) {
        // Lifted before the press came: a click, where it touched.
        [self sendPointerEventAtViewPoint:_ptStart buttonMask:DisplayButtonLeft];
        [self sendPointerEventAtViewPoint:_ptStart buttonMask:0];
    }
}

- (void)sendPointerEventFromTouches:(NSSet<UITouch *> *)touches down:(BOOL)down {
    UITouch *touch = touches.anyObject;
    if (touch == nil)
        return;
    [self sendPointerEventAtViewPoint:[touch locationInView:self] buttonMask:down ? 0x01 : 0x00];
}

// Shared by both actual touch (finger down/drag) and hover (trackpad/mouse
// moved without a button held -- see -handleHover: below). Without the
// hover path, a connected trackpad/mouse only ever updates the remote
// pointer on click-and-drag (iPadOS synthesizes touch events for that), so
// just moving the pointer around does nothing at all -- the remote cursor
// sits wherever the last click left it instead of tracking live movement.
- (void)sendPointerEventAtViewPoint:(CGPoint)point buttonMask:(uint8_t)buttonMask {
    CGSize desktop = [self desktopPixelSize];
    uint16_t fbWidth = (uint16_t) desktop.width;
    uint16_t fbHeight = (uint16_t) desktop.height;
    if (_rfbClient == nil || fbWidth == 0 || fbHeight == 0)
        return;
    CGSize viewSize = self.bounds.size;
    if (viewSize.width <= 0 || viewSize.height <= 0)
        return;
    CGFloat scaleX = (CGFloat) fbWidth / viewSize.width;
    CGFloat scaleY = (CGFloat) fbHeight / viewSize.height;
    uint16_t x = (uint16_t) MAX(0.0, MIN((CGFloat) (fbWidth - 1), point.x * scaleX));
    uint16_t y = (uint16_t) MAX(0.0, MIN((CGFloat) (fbHeight - 1), point.y * scaleY));
    [_rfbClient sendPointerEventAtX:x y:y buttonMask:buttonMask];
    _lastPointerViewPoint = point;
    _havePointerPoint = YES;
    _lastPointerFramebufferPoint = CGPointMake(x, y);
    [self repositionCursor];
    [self.mirrorView repositionCursor];
}

- (void)handleHover:(UIHoverGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateChanged && recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self sendPointerEventAtViewPoint:[recognizer locationInView:self] buttonMask:0x00];
}

// A trackpad's scroll or a mouse's wheel (the recogniser takes no touches).
// iPadOS has already applied the scrolling direction set in Settings, so the
// translation is the content's movement, as the fingers' is.
static const CGFloat DisplayWheelStep = 10.0; // points of scrolling per wheel step

- (void)handleScroll:(UIPanGestureRecognizer *)recognizer {
    if (recognizer.state == UIGestureRecognizerStateBegan)
        _wheelX = _wheelY = 0;
    if (recognizer.state != UIGestureRecognizerStateBegan && recognizer.state != UIGestureRecognizerStateChanged)
        return;
    CGPoint t = [recognizer translationInView:self];
    [recognizer setTranslation:CGPointZero inView:self];
    _wheelX += t.x;
    _wheelY += t.y;
    CGPoint at = _havePointerPoint ? _lastPointerViewPoint : [recognizer locationInView:self];
    [self sendWheelForTravelX:&_wheelX y:&_wheelY step:DisplayWheelStep atViewPoint:at held:0];
}

#pragma mark - Cursor overlay

// RFB doesn't push cursor position, only shape/hotspot (via the Cursor
// pseudo-encoding) -- position is tracked here from the same touch-driven
// pointer events we send to the server, so the overlay follows wherever we
// last told the server the pointer is.

- (UIImageView *)cursorView {
    if (_cursorView == nil) {
        _cursorView = [[UIImageView alloc] initWithFrame:CGRectZero];
        _cursorView.hidden = YES;
        _cursorView.userInteractionEnabled = NO; // never steals touches meant for the desktop
        [self addSubview:_cursorView];
    }
    return _cursorView;
}

- (void)updateCursorWithWidth:(uint16_t)width height:(uint16_t)height
                      hotspotX:(uint16_t)hotspotX hotspotY:(uint16_t)hotspotY bgra:(NSData *)bgra {
    if (width == 0 || height == 0) {
        _hasCursor = NO;
        _cursorView.hidden = YES;
        return;
    }
    if (bgra.length != (NSUInteger) width * height * 4)
        return;
    CGColorSpaceRef colorSpace = CGColorSpaceCreateDeviceRGB();
    CGDataProviderRef provider = CGDataProviderCreateWithCFData((__bridge CFDataRef) bgra);
    CGImageRef image = CGImageCreate(width, height, 8, 32, (size_t) width * 4, colorSpace,
                                      (CGBitmapInfo) kCGBitmapByteOrder32Little | (CGBitmapInfo) kCGImageAlphaPremultipliedFirst,
                                      provider, NULL, false, kCGRenderingIntentDefault);
    CGColorSpaceRelease(colorSpace);
    CGDataProviderRelease(provider);
    if (image == NULL)
        return;
    self.cursorView.image = [UIImage imageWithCGImage:image];
    CGImageRelease(image);
    _cursorImageSize = CGSizeMake(width, height);
    _cursorHotspot = CGPointMake(hotspotX, hotspotY);
    _hasCursor = YES;
    // Direct frames have it drawn in -- the source's, for a mirror, whose own
    // view never receives any.
    DisplayRFBView *shown = self.mirrorSourceView ?: self;
    self.cursorView.hidden = shown->_directFrames;
    [self repositionCursor];
    // The shape only changes occasionally, so a mirror that missed the last
    // one would sit cursorless until the pointer happened to enter something
    // that changes it -- hand every update straight on.
    [self.mirrorView updateCursorWithWidth:width height:height hotspotX:hotspotX hotspotY:hotspotY bgra:bgra];
}

// A mirror created mid-session missed every cursor update so far; copy the
// current shape over rather than waiting for the next one.
- (void)adoptCursorStateFromMirrorSource {
    DisplayRFBView *source = self.mirrorSourceView;
    if (source == nil || source->_cursorView == nil || source->_cursorView.image == nil)
        return;
    self.cursorView.image = source->_cursorView.image;
    _cursorImageSize = source->_cursorImageSize;
    _cursorHotspot = source->_cursorHotspot;
    self.cursorView.hidden = source->_cursorView.hidden;
    [self repositionCursor];
}

- (void)repositionCursor {
    if (_cursorView == nil || _cursorView.hidden)
        return;
    DisplayRFBView *source = self.mirrorSourceView ?: self;
    CGSize desktop = [source desktopPixelSize];
    uint16_t fbWidth = (uint16_t) desktop.width;
    uint16_t fbHeight = (uint16_t) desktop.height;
    CGSize viewSize = self.bounds.size;
    if (fbWidth == 0 || fbHeight == 0 || viewSize.width <= 0 || viewSize.height <= 0)
        return;
    CGFloat scaleX = viewSize.width / (CGFloat) fbWidth;
    CGFloat scaleY = viewSize.height / (CGFloat) fbHeight;
    // Locally the touch point is used directly, which is finer-grained than
    // the integer framebuffer coordinate it was quantized to. A mirror has no
    // touch of its own, so it scales that framebuffer coordinate into its own
    // (differently sized) bounds instead.
    CGPoint pointer = source == self
        ? _lastPointerViewPoint
        : CGPointMake(source->_lastPointerFramebufferPoint.x * scaleX,
                      source->_lastPointerFramebufferPoint.y * scaleY);
    CGSize viewImageSize = CGSizeMake(_cursorImageSize.width * scaleX, _cursorImageSize.height * scaleY);
    CGPoint origin = CGPointMake(pointer.x - _cursorHotspot.x * scaleX,
                                  pointer.y - _cursorHotspot.y * scaleY);
    _cursorView.frame = CGRectMake(origin.x, origin.y, viewImageSize.width, viewImageSize.height);
}

#pragma mark - Keyboard input

- (BOOL)canBecomeFirstResponder {
    return YES;
}

- (BOOL)hasText {
    return YES;
}

// Smart punctuation/autocorrect must be off, exactly like TerminalView: the
// iOS keyboard otherwise rewrites what the user typed BEFORE it reaches
// -insertText: -- most damagingly "--" becomes an em-dash (U+2014), which has
// no Latin-1 keysym and silently vanished in the guest, so any --long-option
// typed into the Wayland desktop lost its dashes ("systemctl enable --now"
// arrived as "enable now"). A lone "-" was never converted, which made the
// symptom look bizarrely selective.
- (UITextSmartDashesType)smartDashesType {
    return UITextSmartDashesTypeNo;
}
- (UITextSmartQuotesType)smartQuotesType {
    return UITextSmartQuotesTypeNo;
}
- (UITextSmartInsertDeleteType)smartInsertDeleteType {
    return UITextSmartInsertDeleteTypeNo;
}
- (UITextAutocapitalizationType)autocapitalizationType {
    return UITextAutocapitalizationTypeNone;
}
- (UITextAutocorrectionType)autocorrectionType {
    return UITextAutocorrectionTypeNo;
}
// Apparently required on iOS 15+ in addition to autocorrectionType (same
// note as TerminalView): https://stackoverflow.com/a/72359764
- (UITextSpellCheckingType)spellCheckingType {
    return UITextSpellCheckingTypeNo;
}
// Follow the app theme like the terminal does, so the soft keyboard matches
// the accessory strip's key styling.
- (UIKeyboardAppearance)keyboardAppearance {
    return UserPreferences.shared.keyboardAppearance;
}

- (void)insertText:(NSString *)text {
    if (_rfbClient == nil)
        return;
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar ch = [text characterAtIndex:i];
        // Typographic characters the iOS text system can still hand us even
        // with the smart-punctuation traits off (dictation, pasted-by-iOS
        // autofill, a hardware keyboard's Option layer): fold them back to
        // the ASCII the guest can actually type. An em-dash reconstructs the
        // "--" it was made from.
        if (ch == 0x2014 /* em-dash */) {
            [_rfbClient sendKeyEvent:'-' down:YES];
            [_rfbClient sendKeyEvent:'-' down:NO];
            [_rfbClient sendKeyEvent:'-' down:YES];
            [_rfbClient sendKeyEvent:'-' down:NO];
            continue;
        }
        if (ch == 0x2013 /* en-dash */)
            ch = '-';
        else if (ch == 0x2018 || ch == 0x2019) /* curly single quotes */
            ch = '\'';
        else if (ch == 0x201C || ch == 0x201D) /* curly double quotes */
            ch = '"';
        else if (ch == 0x00A0) /* non-breaking space */
            ch = ' ';
        // Latin-1 keysyms are the code point; every other character is the
        // Unicode keysym 0x01000000 + it, which the desktop's presenter gives a
        // key of its own (kernel/native_wlpresent.c). A character outside the
        // BMP comes as a surrogate pair.
        uint32_t cp = ch;
        if (CFStringIsSurrogateHighCharacter(ch) && i + 1 < text.length &&
                CFStringIsSurrogateLowCharacter([text characterAtIndex:i + 1]))
            cp = (uint32_t) CFStringGetLongCharacterForSurrogatePair(ch, [text characterAtIndex:++i]);
        // A control character is no keysym: it goes as its key. Sent as one,
        // "\t" was keysym 0x09, which the presenter lent a spare key written
        // [ 0x9 ], and xkb reads a bare 0-9 as the digit: on the Mac, where
        // Tab arrives here as "\t", every Tab typed a 9 (2026-12-05).
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
            [self sendControlCharacter:cp];
            continue;
        }
        uint32_t keysym = cp <= 0xFF ? cp : 0x01000000u + cp;
        [_rfbClient sendKeyEvent:keysym down:YES];
        [_rfbClient sendKeyEvent:keysym down:NO];
    }
    [self releaseLatchedAccessoryModifiers];
}

// Return, Tab, Esc and Backspace as their keys; Control-A to Control-Z as
// Control and the letter; any other control character is dropped.
- (void)sendControlCharacter:(uint32_t)cp {
    uint32_t keysym = 0;
    switch (cp) {
        case '\n': case '\r': keysym = 0xFF0D; break; // Return
        case '\t': keysym = 0xFF09; break;            // Tab
        case 0x1B: keysym = 0xFF1B; break;            // Escape
        case 0x08: case 0x7F: keysym = 0xFF08; break; // BackSpace
    }
    if (keysym != 0) {
        [_rfbClient sendKeyEvent:keysym down:YES];
        [_rfbClient sendKeyEvent:keysym down:NO];
        return;
    }
    if (cp >= 0x01 && cp <= 0x1A) {
        static const uint32_t keysymControlL = 0xFFE3;
        uint32_t letter = 'a' + cp - 1;
        [_rfbClient sendKeyEvent:keysymControlL down:YES];
        [_rfbClient sendKeyEvent:letter down:YES];
        [_rfbClient sendKeyEvent:letter down:NO];
        [_rfbClient sendKeyEvent:keysymControlL down:NO];
    }
}

- (void)deleteBackward {
    if (_rfbClient == nil)
        return;
    [_rfbClient sendKeyEvent:0xFF08 down:YES]; // BackSpace
    [_rfbClient sendKeyEvent:0xFF08 down:NO];
    [self releaseLatchedAccessoryModifiers];
}

#pragma mark - Hardware keyboard

// A hardware keyboard's keys go to the guest as they are pressed and released,
// modifiers included: a game reads a held arrow as movement, Ctrl alone as fire
// and Shift alone as run, none of which -insertText: or a key command can say
// (each sends a press and its release at once, and neither sees a bare
// modifier). The presses are not passed on, so neither of those paths sees
// them too. Command chords stay with iPadOS and Workspace.

static uint32_t DisplayRFBKeysymForHIDUsage(UIKeyboardHIDUsage usage) {
    switch (usage) {
        case UIKeyboardHIDUsageKeyboardReturnOrEnter: return 0xFF0D;
        case UIKeyboardHIDUsageKeypadEnter: return 0xFF8D;
        case UIKeyboardHIDUsageKeyboardEscape: return 0xFF1B;
        case UIKeyboardHIDUsageKeyboardDeleteOrBackspace: return 0xFF08;
        case UIKeyboardHIDUsageKeyboardTab: return 0xFF09;
        case UIKeyboardHIDUsageKeyboardCapsLock: return 0xFFE5;
        case UIKeyboardHIDUsageKeyboardDeleteForward: return 0xFFFF;
        case UIKeyboardHIDUsageKeyboardInsert: return 0xFF63;
        case UIKeyboardHIDUsageKeyboardHome: return 0xFF50;
        case UIKeyboardHIDUsageKeyboardEnd: return 0xFF57;
        case UIKeyboardHIDUsageKeyboardPageUp: return 0xFF55;
        case UIKeyboardHIDUsageKeyboardPageDown: return 0xFF56;
        case UIKeyboardHIDUsageKeyboardLeftArrow: return 0xFF51;
        case UIKeyboardHIDUsageKeyboardUpArrow: return 0xFF52;
        case UIKeyboardHIDUsageKeyboardRightArrow: return 0xFF53;
        case UIKeyboardHIDUsageKeyboardDownArrow: return 0xFF54;
        case UIKeyboardHIDUsageKeyboardLeftControl: return 0xFFE3;
        case UIKeyboardHIDUsageKeyboardRightControl: return 0xFFE4;
        case UIKeyboardHIDUsageKeyboardLeftShift: return 0xFFE1;
        case UIKeyboardHIDUsageKeyboardRightShift: return 0xFFE2;
        case UIKeyboardHIDUsageKeyboardLeftAlt: return 0xFFE9;
        case UIKeyboardHIDUsageKeyboardRightAlt: return 0xFFEA;
        default: break;
    }
    if (usage >= UIKeyboardHIDUsageKeyboardF1 && usage <= UIKeyboardHIDUsageKeyboardF12)
        return 0xFFBE + (uint32_t) (usage - UIKeyboardHIDUsageKeyboardF1);
    return 0;
}

static BOOL DisplayRFBUsageIsModifier(UIKeyboardHIDUsage usage) {
    return usage >= UIKeyboardHIDUsageKeyboardLeftControl && usage <= UIKeyboardHIDUsageKeyboardRightGUI;
}

// The keysym a key goes down as. Printable keys go as the character they make
// with the modifiers held -- the uppercase letter or "!" with Shift -- since the
// compositor presses a key at the level that makes the keysym it is sent, and
// lifts the held modifiers when that level does not match: a lowercase letter
// under Alt+Shift reached labwc as a bare letter. With Control or Option held, the character iOS
// reports is a control code or an Option-layer symbol, so take the key's plain
// character and apply Shift to letters only.
//
// Except an Option-layer symbol that is ASCII: on most keyboards other than
// the US one, Option is how { [ ] } @ $ | \ are typed (Option+8 is { on a
// Danish one), and a US keyboard's Option layer has no ASCII at all. That goes
// as the symbol, with *option set so the Alt held for Option is not applied to
// it -- unless Option is set to be Meta, which keeps it Alt.
static uint32_t DisplayRFBKeysymForKey(UIKey *key, BOOL *option) {
    *option = NO;
    uint32_t keysym = DisplayRFBKeysymForHIDUsage(key.keyCode);
    if (keysym != 0)
        return keysym;
    UIKeyModifierFlags flags = key.modifierFlags;
    if ((flags & UIKeyModifierAlternate) && !(flags & UIKeyModifierControl) &&
            UserPreferences.shared.optionMapping != OptionMapEsc) {
        NSString *typed = key.characters, *plain = key.charactersIgnoringModifiers;
        if (typed.length == 1 && ![typed isEqualToString:plain]) {
            unichar ch = [typed characterAtIndex:0];
            if (ch > 0x20 && ch < 0x7F) {
                *option = YES;
                return ch;
            }
        }
    }
    BOOL plain = !(flags & (UIKeyModifierControl | UIKeyModifierAlternate));
    NSString *text = plain ? key.characters : key.charactersIgnoringModifiers;
    if (text.length != 1)
        return 0;
    unichar ch = [text characterAtIndex:0];
    if (!plain && (flags & UIKeyModifierShift) && ch >= 'a' && ch <= 'z')
        ch -= 'a' - 'A';
    if (ch < 0x20 || ch == 0x7F)
        return 0;
    // Latin-1 keysyms are the code point; the rest are 0x01000000 + it.
    return ch <= 0xFF ? (uint32_t) ch : 0x01000000u + ch;
}

- (BOOL)forwardPresses:(NSSet<UIPress *> *)presses down:(BOOL)down {
    if (_rfbClient == nil)
        return NO;
    BOOL all = YES;
    for (UIPress *press in presses) {
        UIKey *key = press.key;
        if (key == nil || (key.modifierFlags & UIKeyModifierCommand) ||
            key.keyCode == UIKeyboardHIDUsageKeyboardLeftGUI || key.keyCode == UIKeyboardHIDUsageKeyboardRightGUI) {
            all = NO;
            continue;
        }
        NSNumber *usage = @(key.keyCode);
        if (down) {
            BOOL option;
            uint32_t keysym = DisplayRFBKeysymForKey(key, &option);
            if (keysym == 0) {
                all = NO;
                continue;
            }
            if (_heldKeys == nil)
                _heldKeys = [NSMutableDictionary new];
            _heldKeys[usage] = @(keysym);
            [_rfbClient sendKeyEvent:keysym down:YES option:option];
            if (!DisplayRFBUsageIsModifier(key.keyCode))
                [self releaseLatchedAccessoryModifiers];
        } else {
            NSNumber *keysym = _heldKeys[usage];
            if (keysym == nil) {
                all = NO;
                continue;
            }
            [_heldKeys removeObjectForKey:usage];
            [_rfbClient sendKeyEvent:keysym.unsignedIntValue down:NO];
        }
    }
    return all;
}

// Anything still held goes up: focus moving away mid-press would otherwise
// leave a key down in the guest (a game running forever).
- (void)releaseHeldKeys {
    NSDictionary<NSNumber *, NSNumber *> *held = _heldKeys;
    _heldKeys = nil;
    if (_rfbClient == nil)
        return;
    for (NSNumber *keysym in held.allValues)
        [_rfbClient sendKeyEvent:keysym.unsignedIntValue down:NO];
}

- (void)pressesBegan:(NSSet<UIPress *> *)presses withEvent:(nullable UIPressesEvent *)event {
    if (![self forwardPresses:presses down:YES])
        [super pressesBegan:presses withEvent:event];
}

- (void)pressesEnded:(NSSet<UIPress *> *)presses withEvent:(nullable UIPressesEvent *)event {
    if (![self forwardPresses:presses down:NO])
        [super pressesEnded:presses withEvent:event];
}

- (void)pressesCancelled:(NSSet<UIPress *> *)presses withEvent:(nullable UIPressesEvent *)event {
    if (![self forwardPresses:presses down:NO])
        [super pressesCancelled:presses withEvent:event];
}

- (BOOL)resignFirstResponder {
    [self releaseHeldKeys];
    BOOL resigned = [super resignFirstResponder];
    if (resigned)
        [self placeAccessoryBarOnSmallKeyboard];
    return resigned;
}

// The Mac ("Designed for iPad") does not bring a hardware key here through
// -pressesBegan:. Measured 2026-12-05 on a MacBook Air, in Workspace and full
// screen alike: Tab arrived at -insertText: as "\t", the arrows arrived
// nowhere, and letters came through -insertText:. Key commands do arrive
// there, as the terminal's do, so on the Mac the keys -insertText: cannot say
// go by key command, as every key did before f7e61956d. A key command sends
// the press and its release at once, so a game on the Mac sees no held arrow;
// the iPad keeps -pressesBegan: and its held keys.
static BOOL DisplayRFBKeysNeedKeyCommands(void) {
    NSProcessInfo *info = NSProcessInfo.processInfo;
    return info.isiOSAppOnMac || info.isMacCatalystApp;
}

- (nullable NSArray<UIKeyCommand *> *)keyCommands {
    OptionMapping optionMapping = UserPreferences.shared.optionMapping;
    if (_keyCommands != nil && _keyCommandsOptionMapping == optionMapping)
        return _keyCommands;
    _keyCommands = [NSMutableArray new];
    _keyCommandsOptionMapping = optionMapping;
    if (DisplayRFBKeysNeedKeyCommands())
        [self addMacKeyCommands];
    // Cmd+= / Cmd++ / Cmd+- / Cmd+0: the Apple-conventional zoom chords.
    // Terminal apps in the guest only understand the Ctrl forms (foot's
    // font-increase/decrease/reset are Control+equal/plus/minus/0), so these
    // wrap the key in a guest Ctrl press. Deliberately NOT extended to
    // Cmd+<letter>: translating Cmd+C into guest Ctrl+C would turn a reflexive
    // "copy" into SIGINT. On the iPad every other key reaches the guest
    // through -pressesBegan: as it is pressed and released; a key command here
    // would take its press first.
    static const char *commandZoomKeys = "=+-0";
    for (size_t i = 0; commandZoomKeys[i] != '\0'; i++) {
        NSString *key = [NSString stringWithFormat:@"%c", commandZoomKeys[i]];
        UIKeyCommand *zoomCommand = [UIKeyCommand keyCommandWithInput:key
                                                        modifierFlags:UIKeyModifierCommand
                                                               action:@selector(handleZoomKeyCommand:)];
        if (@available(iOS 15, *))
            zoomCommand.wantsPriorityOverSystemBehavior = YES;
        [_keyCommands addObject:zoomCommand];
    }
    return _keyCommands;
}

// The Mac's key commands: each sends its key, with Control, Option (as Alt)
// and Shift held as the command says, as one press and release.
- (void)addMacKeyCommands {
    static const UIKeyModifierFlags mixes[] = {
        0, UIKeyModifierShift, UIKeyModifierControl, UIKeyModifierAlternate,
        UIKeyModifierShift | UIKeyModifierControl, UIKeyModifierShift | UIKeyModifierAlternate,
        UIKeyModifierControl | UIKeyModifierAlternate,
        UIKeyModifierShift | UIKeyModifierControl | UIKeyModifierAlternate,
    };
    // Keys with no character, under every mix of Shift, Control and Option:
    // word moves and selection in programs, and the desktop's Ctrl+Alt+Left/
    // Right (switch desktops). Not Control+Tab or Control+Shift+Tab, which
    // cycle Workspace's windows; Cmd chords stay with Workspace too.
    NSArray<NSArray *> *specials = @[
        @[UIKeyInputUpArrow, @0xFF52], @[UIKeyInputDownArrow, @0xFF54],
        @[UIKeyInputLeftArrow, @0xFF51], @[UIKeyInputRightArrow, @0xFF53],
        @[UIKeyInputHome, @0xFF50], @[UIKeyInputEnd, @0xFF57],
        @[UIKeyInputPageUp, @0xFF55], @[UIKeyInputPageDown, @0xFF56],
        @[UIKeyInputEscape, @0xFF1B], @[@"\t", @0xFF09],
        @[UIKeyInputF1, @0xFFBE], @[UIKeyInputF2, @0xFFBF], @[UIKeyInputF3, @0xFFC0],
        @[UIKeyInputF4, @0xFFC1], @[UIKeyInputF5, @0xFFC2], @[UIKeyInputF6, @0xFFC3],
        @[UIKeyInputF7, @0xFFC4], @[UIKeyInputF8, @0xFFC5], @[UIKeyInputF9, @0xFFC6],
        @[UIKeyInputF10, @0xFFC7], @[UIKeyInputF11, @0xFFC8], @[UIKeyInputF12, @0xFFC9],
    ];
    for (NSArray *special in specials) {
        for (size_t i = 0; i < sizeof(mixes) / sizeof(mixes[0]); i++) {
            if ([special[0] isEqualToString:@"\t"] && (mixes[i] & UIKeyModifierControl))
                continue;
            [self addMacKeyWithInput:special[0] keysym:[special[1] unsignedIntValue] modifierFlags:mixes[i]];
        }
    }
    // Control with a character: -insertText: never sees these. With Shift
    // too for letters, foot's copy and paste (Control+Shift+C and V).
    static const char *controlKeys = "abcdefghijklmnopqrstuvwxyz0123456789-=[]\\;',./`+_ ";
    for (size_t i = 0; controlKeys[i] != '\0'; i++) {
        char ch = controlKeys[i];
        NSString *input = [NSString stringWithFormat:@"%c", ch];
        [self addMacKeyWithInput:input keysym:(uint32_t) ch modifierFlags:UIKeyModifierControl];
        if (ch >= 'a' && ch <= 'z')
            [self addMacKeyWithInput:input keysym:(uint32_t) ch
                       modifierFlags:UIKeyModifierControl | UIKeyModifierShift];
    }
    // Control+Option: the desktop's Ctrl+Alt+1-4 (go to that desktop) and
    // whatever programs bind there.
    static const char *controlOptionKeys = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (size_t i = 0; controlOptionKeys[i] != '\0'; i++)
        [self addMacKeyWithInput:[NSString stringWithFormat:@"%c", controlOptionKeys[i]]
                          keysym:(uint32_t) controlOptionKeys[i]
                   modifierFlags:UIKeyModifierControl | UIKeyModifierAlternate];
    // Option alone types its layer through -insertText: ({ [ @ on many
    // keyboards), unless Option is set to be Meta, as the iPad's keys do.
    if (_keyCommandsOptionMapping == OptionMapEsc) {
        static const char *metaKeys = "abcdefghijklmnopqrstuvwxyz0123456789-=[]\\;',./`";
        for (size_t i = 0; metaKeys[i] != '\0'; i++) {
            char ch = metaKeys[i];
            NSString *input = [NSString stringWithFormat:@"%c", ch];
            [self addMacKeyWithInput:input keysym:(uint32_t) ch modifierFlags:UIKeyModifierAlternate];
            if (ch >= 'a' && ch <= 'z')
                [self addMacKeyWithInput:input keysym:(uint32_t) ch
                           modifierFlags:UIKeyModifierAlternate | UIKeyModifierShift];
        }
    }
    // Option+Return, the window manager's new-terminal binding.
    [self addMacKeyWithInput:@"\r" keysym:0xFF0D modifierFlags:UIKeyModifierAlternate];
}

- (void)addMacKeyWithInput:(NSString *)input keysym:(uint32_t)keysym modifierFlags:(UIKeyModifierFlags)flags {
    UIKeyCommand *command = [UIKeyCommand commandWithTitle:@""
                                                      image:nil
                                                     action:@selector(handleMacKeyCommand:)
                                                      input:input
                                              modifierFlags:flags
                                               propertyList:@(keysym)];
    if (@available(iOS 15, *))
        command.wantsPriorityOverSystemBehavior = YES;
    [_keyCommands addObject:command];
}

- (void)handleMacKeyCommand:(UIKeyCommand *)command {
    NSNumber *keysymNumber = command.propertyList;
    if (![keysymNumber isKindOfClass:NSNumber.class] || _rfbClient == nil)
        return;
    UIKeyModifierFlags flags = command.modifierFlags;
    uint32_t keysym = keysymNumber.unsignedIntValue;
    // A key alone takes a modifier latched on the bar, as a typed one does; a
    // chord lets it go first, so the chord's own does not stack on it.
    if (flags == 0) {
        [_rfbClient sendKeyEvent:keysym down:YES];
        [_rfbClient sendKeyEvent:keysym down:NO];
        [self releaseLatchedAccessoryModifiers];
        return;
    }
    [self releaseLatchedAccessoryModifiers];
    // A letter under Shift goes as the uppercase keysym: the compositor presses
    // a key at the level that makes the keysym it is sent, and a lowercase one
    // lifted Shift (see DisplayRFBKeysymForKey).
    if ((flags & UIKeyModifierShift) && keysym >= 'a' && keysym <= 'z')
        keysym -= 'a' - 'A';
    uint32_t modifiers[3];
    int count = 0;
    if (flags & UIKeyModifierControl)
        modifiers[count++] = 0xFFE3; // Control_L
    if (flags & UIKeyModifierAlternate)
        modifiers[count++] = 0xFFE9; // Alt_L
    if (flags & UIKeyModifierShift)
        modifiers[count++] = 0xFFE1; // Shift_L
    for (int i = 0; i < count; i++)
        [_rfbClient sendKeyEvent:modifiers[i] down:YES];
    [_rfbClient sendKeyEvent:keysym down:YES];
    [_rfbClient sendKeyEvent:keysym down:NO];
    for (int i = count - 1; i >= 0; i--)
        [_rfbClient sendKeyEvent:modifiers[i] down:NO];
}

- (void)handleZoomKeyCommand:(UIKeyCommand *)command {
    NSString *input = command.input;
    if (input.length == 0 || _rfbClient == nil)
        return;
    // Release any bar-latched modifier first so this chord's own wrap doesn't
    // stack on (and then half-release) an already-held modifier.
    [self releaseLatchedAccessoryModifiers];
    static const uint32_t keysymControlL = 0xFFE3;
    uint32_t keysym = (uint32_t) [input characterAtIndex:0];
    [_rfbClient sendKeyEvent:keysymControlL down:YES];
    [_rfbClient sendKeyEvent:keysym down:YES];
    [_rfbClient sendKeyEvent:keysym down:NO];
    [_rfbClient sendKeyEvent:keysymControlL down:NO];
}

#pragma mark - Accessory key strip

// Keysyms for the bar's keys. Super_L is included because Wayland compositors
// (labwc, sway alternates) bind menus/shortcuts to Super, which no iOS soft
// keyboard can produce at all.
static const uint32_t kKeysymEscape = 0xFF1B;
static const uint32_t kKeysymTab = 0xFF09;
static const uint32_t kKeysymControlL = 0xFFE3;
static const uint32_t kKeysymAltL = 0xFFE9;
static const uint32_t kKeysymSuperL = 0xFFEB;
static const uint32_t kKeysymLeft = 0xFF51;
static const uint32_t kKeysymUp = 0xFF52;
static const uint32_t kKeysymDown = 0xFF54;
static const uint32_t kKeysymRight = 0xFF53;

static const CGFloat kAccessoryBarHeight = 56; // the 44-point keys and 6 each side

- (UIView *_Nullable)inputAccessoryView {
    // Externally hosted (standalone Display mode): the owner places
    // -accessoryKeyStack itself and manages its visibility -- handing a real
    // accessory view to UIKit's keyboard host too would fight that placement.
    if (self.accessoryBarExternallyHosted)
        return nil;
    if (@available(iOS 14.0, *)) {
        if (GCKeyboard.coalescedKeyboard != nil && UserPreferences.shared.hideExtraKeysWithExternalKeyboard)
            return nil;
    }
    if ([self accessoryBarGoesOnSmallKeyboard])
        return nil;
    return [self accessoryBar];
}

// iPadOS's small floating keyboard is up, or was when a keyboard last was: UIKit
// would leave the row at the bottom of the screen, so it goes onto that keyboard.
- (BOOL)accessoryBarGoesOnSmallKeyboard {
    return _smallKeyboardKeyRow.keyboardIsSmall && !self.accessoryBarExternallyHosted &&
        !DisplayHardwareKeyboardAttached();
}

- (void)placeAccessoryBarOnSmallKeyboard {
    [_smallKeyboardKeyRow watchInWindow:self.isFirstResponder ? self.window : nil];
    BOOL onSmallKeyboard = self.isFirstResponder && [self accessoryBarGoesOnSmallKeyboard];
    // As in -[TerminalViewController _setKeyRowInTwoLines:]: it can keep the safe area
    // of the bottom of the screen, and the panel's height is fixed.
    if (!onSmallKeyboard)
        [_smallKeyboardKeyRow removeRow];
    _accessoryBarBottomConstraint.active = !onSmallKeyboard;
    if (onSmallKeyboard) {
        [_smallKeyboardKeyRow showRow:[self accessoryBar] height:kAccessoryBarHeight
                      backgroundColor:UIColor.clearColor]; // the row has a band of its own
        _accessoryBarBottomConstraint.active = NO; // had the row only just been made
    }
}

- (void)smallKeyboardChanged {
    if (!self.isFirstResponder)
        return;
    // Out of the panel before UIKit is given it, and into it only once UIKit has let go.
    if (![self accessoryBarGoesOnSmallKeyboard]) {
        [_smallKeyboardKeyRow removeRow];
        _accessoryBarBottomConstraint.active = YES;
    }
    [self reloadInputViews];
    [self placeAccessoryBarOnSmallKeyboard];
}

- (BOOL)becomeFirstResponder {
    if (_smallKeyboardKeyRow == nil) {
        __weak typeof(self) weakSelf = self;
        _smallKeyboardKeyRow = [[ISHSmallKeyboardKeyRow alloc] initWithResponder:self change:^{
            [weakSelf smallKeyboardChanged];
        }];
    }
    BOOL became = [super becomeFirstResponder];
    if (became)
        [self placeAccessoryBarOnSmallKeyboard];
    return became;
}

- (void)hardwareKeyboardDidChange:(NSNotification *)notification {
    // GCKeyboard notifications are not guaranteed to arrive on the main queue.
    dispatch_async(dispatch_get_main_queue(), ^{
        // Externally hosted: the owner observes the same notifications and
        // toggles the strip's visibility itself; reloadInputViews would only
        // churn the (nil) inputAccessoryView.
        if (self.accessoryBarExternallyHosted)
            return;
        BOOL hidden = NO;
        if (@available(iOS 14.0, *)) {
            hidden = GCKeyboard.coalescedKeyboard != nil && UserPreferences.shared.hideExtraKeysWithExternalKeyboard;
        }
        // Bluetooth keyboards nap and reconnect on keypress -- observed to
        // coincide with exactly the moment a user starts typing/interacting,
        // which fires GCKeyboardDidConnectNotification again even though the
        // keyboard was already connected and -inputAccessoryView's return
        // value hasn't actually changed. Unconditionally reloading on every
        // one of those was visibly yanking the accessory bar to a different
        // resting position (and dragging the menu pip's covered-state
        // tracking along with it) for no reason. Mirrors the exact guard
        // TerminalViewController's _updateStyleFromPreferences: already has
        // (only reload when inputAccessoryView would actually differ).
        if (hidden == self->_accessoryBarHidden)
            return;
        self->_accessoryBarHidden = hidden;
        if (self.isFirstResponder)
            [self reloadInputViews];
        [self placeAccessoryBarOnSmallKeyboard];
    });
}

- (UIView *_Nullable)hostedAccessoryBar {
    return self.isFirstResponder && !self.accessoryBarExternallyHosted && _accessoryBar.window != nil
        ? _accessoryBar : nil;
}

- (UIInputView *)accessoryBar {
    if (_accessoryBar != nil)
        return _accessoryBar;

    UIInputView *bar = [[UIInputView alloc] initWithFrame:CGRectMake(0, 0, 0, kAccessoryBarHeight)
                                           inputViewStyle:UIInputViewStyleKeyboard];
    bar.allowsSelfSizing = YES;
    bar.translatesAutoresizingMaskIntoConstraints = YES;
    bar.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

    // An opaque band behind the keys. UIInputView's own background lets the
    // desktop show through, and the dark appearance's keys are only 30% white:
    // over a light window their white text all but disappeared. It is a subview
    // rather than the bar's backgroundColor, which the keyboard material covers.
    // Chosen once, like the keys' own appearance, so the two always match.
    UIView *band = [[UIView alloc] initWithFrame:bar.bounds];
    band.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    band.userInteractionEnabled = NO;
    band.backgroundColor = UserPreferences.shared.keyboardAppearance == UIKeyboardAppearanceLight
        ? [UIColor colorWithRed:209/255. green:212/255. blue:217/255. alpha:1]
        : [UIColor colorWithWhite:0.11 alpha:1]; // as DisplayViewController's own strip
    [bar addSubview:band];

    UIStackView *stack = [self _buildAccessoryKeyStack];
    [bar addSubview:stack];
    // Pinned to the input view's safe-area guide so the keys stay clear of the home
    // indicator when the bar sits alone at the bottom (hardware keyboard attached);
    // allowsSelfSizing lets these constraints determine the bar's height. This
    // self-sizing behavior is specific to a REAL inputAccessoryView being
    // hosted by UIKit's keyboard window -- see -accessoryKeyStack for the
    // externally-hosted equivalent, which does NOT reuse this container.
    _accessoryBarBottomConstraint = [stack.bottomAnchor constraintEqualToAnchor:bar.safeAreaLayoutGuide.bottomAnchor constant:-6];
    NSArray<NSLayoutConstraint *> *stackConstraints = @[
        [stack.leadingAnchor constraintEqualToAnchor:bar.safeAreaLayoutGuide.leadingAnchor constant:8],
        [stack.trailingAnchor constraintEqualToAnchor:bar.safeAreaLayoutGuide.trailingAnchor constant:-8],
        [stack.topAnchor constraintEqualToAnchor:bar.safeAreaLayoutGuide.topAnchor constant:6],
        _accessoryBarBottomConstraint,
        [stack.heightAnchor constraintEqualToConstant:44],
    ];
    [NSLayoutConstraint activateConstraints:stackConstraints];

    _accessoryBar = bar;
    return bar;
}

// The button row alone, no container -- shared by -accessoryBar (embedded in
// a real UIInputView, pinned to ITS safeAreaLayoutGuide, self-sized via
// allowsSelfSizing) and -accessoryKeyStack (embedded directly by the owner
// when externally hosted, with no self-sizing trick involved: allowsSelfSizing
// and safeAreaLayoutGuide-driven implicit-height layout are UIInputView/real-
// accessory-hosting behaviors that don't apply to a view added as a plain
// subview -- reusing that same UIInputView as a dangling ordinary subview
// left its height ambiguous, which is what silently broke touch delivery to
// DisplayRFBView underneath it (2026-07-24, see project notes) once it
// stopped being an actual inputAccessoryView. The externally-hosted path
// gets an unambiguous, fully-constrained layout instead (see the owner's
// container setup).
//
// Known minor limitation: this creates a SEPARATE set of buttons (and
// overwrites _accessoryModifierKeys) each time it's called for a NEW
// container. DisplayViewController now toggles between -accessoryBar and
// -accessoryKeyStack live as a hardware keyboard connects/disconnects, so
// after both have been built at least once, _accessoryModifierKeys always
// points at whichever was built LAST, not necessarily whichever is
// currently visible -- a modifier key's latched/highlighted visual state
// could theoretically go stale across a mode switch that happens to land
// mid-latch. Cosmetic only (the RFB modifier keysym itself isn't affected,
// since -releaseLatchedAccessoryModifiers releases by iterating whatever
// _accessoryModifierKeys currently points to); not fixed here to avoid
// scope creep on top of the presentation-mode fix this comment lives next
// to. Fix properly by tracking modifier keys per-stack if this is ever
// visibly hit.
- (UIStackView *)_buildAccessoryKeyStack {
    BarButton *ctrlKey = [self accessoryModifierKeyWithTitle:@"ctrl" label:NSLocalizedString(@"Control", @"Accessibility label for the Control key on the Wayland keyboard bar") keysym:kKeysymControlL];
    BarButton *altKey = [self accessoryModifierKeyWithTitle:@"alt" label:NSLocalizedString(@"Alt", @"Accessibility label for the Alt key on the Wayland keyboard bar") keysym:kKeysymAltL];
    BarButton *superKey = [self accessoryModifierKeyWithTitle:@"❖" label:NSLocalizedString(@"Super", @"Accessibility label for the Super (Windows/logo) key on the Wayland keyboard bar") keysym:kKeysymSuperL];
    _accessoryModifierKeys = @[ctrlKey, altKey, superKey];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self accessoryKeyWithTitle:@"esc" label:NSLocalizedString(@"Escape", @"Accessibility label for the Escape key") keysym:kKeysymEscape],
        [self accessoryKeyWithTitle:@"⇥" label:NSLocalizedString(@"Tab", @"Accessibility label for the Tab key") keysym:kKeysymTab],
        ctrlKey,
        altKey,
        superKey,
        [self accessoryKeyWithTitle:@"←" label:NSLocalizedString(@"Left arrow", @"Accessibility label for an arrow key") keysym:kKeysymLeft],
        [self accessoryKeyWithTitle:@"↑" label:NSLocalizedString(@"Up arrow", @"Accessibility label for an arrow key") keysym:kKeysymUp],
        [self accessoryKeyWithTitle:@"↓" label:NSLocalizedString(@"Down arrow", @"Accessibility label for an arrow key") keysym:kKeysymDown],
        [self accessoryKeyWithTitle:@"→" label:NSLocalizedString(@"Right arrow", @"Accessibility label for an arrow key") keysym:kKeysymRight],
    ]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisHorizontal;
    stack.distribution = UIStackViewDistributionFillEqually;
    stack.spacing = 6;
    return stack;
}

- (UIStackView *)accessoryKeyStack {
    if (_accessoryKeyStack != nil)
        return _accessoryKeyStack;
    _accessoryKeyStack = [self _buildAccessoryKeyStack];
    return _accessoryKeyStack;
}

// BarButton does its setup in awakeFromNib (it has only ever been built from the
// terminal storyboard); replicate that configuration for programmatic use.
- (BarButton *)accessoryKeyBaseWithTitle:(NSString *)title label:(NSString *)label keysym:(uint32_t)keysym {
    BarButton *key = [BarButton buttonWithType:UIButtonTypeCustom];
    [key setTitle:title forState:UIControlStateNormal];
    key.titleLabel.font = [UIFont systemFontOfSize:18];
    key.layer.cornerRadius = 5;
    key.layer.shadowOffset = CGSizeMake(0, 1);
    key.layer.shadowOpacity = 0.4;
    key.layer.shadowRadius = 0;
    key.accessibilityLabel = label;
    key.accessibilityTraits |= UIAccessibilityTraitKeyboardKey;
    key.tag = (NSInteger) keysym;
    key.keyAppearance = UserPreferences.shared.keyboardAppearance;
    return key;
}

- (BarButton *)accessoryKeyWithTitle:(NSString *)title label:(NSString *)label keysym:(uint32_t)keysym {
    BarButton *key = [self accessoryKeyBaseWithTitle:title label:label keysym:keysym];
    [key addTarget:self action:@selector(accessoryKeyPressed:) forControlEvents:UIControlEventPrimaryActionTriggered];
    return key;
}

- (BarButton *)accessoryModifierKeyWithTitle:(NSString *)title label:(NSString *)label keysym:(uint32_t)keysym {
    BarButton *key = [self accessoryKeyBaseWithTitle:title label:label keysym:keysym];
    key.toggleable = YES;
    [key addTarget:self action:@selector(accessoryModifierToggled:) forControlEvents:UIControlEventPrimaryActionTriggered];
    return key;
}

- (void)accessoryKeyPressed:(BarButton *)sender {
    if (_rfbClient == nil)
        return;
    uint32_t keysym = (uint32_t) sender.tag;
    // Any latched modifiers are still held down here, so this composes with them
    // (Ctrl then Left = Ctrl+Left); they release afterwards, one-shot.
    [_rfbClient sendKeyEvent:keysym down:YES];
    [_rfbClient sendKeyEvent:keysym down:NO];
    [self releaseLatchedAccessoryModifiers];
}

- (void)accessoryModifierToggled:(BarButton *)sender {
    if (_rfbClient == nil)
        return;
    BOOL latch = !sender.selected;
    sender.selected = latch;
    [_rfbClient sendKeyEvent:(uint32_t) sender.tag down:latch];
}

// One-shot semantics (matching the terminal bar's Control key): the latched
// modifier keysyms stay held in the RFB session until the next real key or
// character goes through, then release. Also called from the hardware-keyboard
// combo handlers so a latched bar modifier can't linger under a hardware chord.
- (void)releaseLatchedAccessoryModifiers {
    for (BarButton *key in _accessoryModifierKeys) {
        if (!key.selected)
            continue;
        key.selected = NO;
        [_rfbClient sendKeyEvent:(uint32_t) key.tag down:NO];
    }
}

@end

NS_ASSUME_NONNULL_END
