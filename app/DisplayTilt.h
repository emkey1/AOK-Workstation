//
//  DisplayTilt.h
//  AOK-Workstation
//
//  Tilt steering for the on-screen gamepad: the device's tilt, away from the
//  way it was held when steering began, as the left stick. Pure arithmetic,
//  header-only, so tests/unit/display_tilt_test.c checks it on a Mac;
//  DisplayGamepadView feeds it CoreMotion's gravity.
//
//  Gravity is CoreMotion's, in the device's frame and in g: x toward the
//  right edge and y toward the top edge as the device stands in portrait, z
//  out of the screen. Lying face up it is (0, 0, -1).
//
//  The tilt is measured from a centre, not from lying flat: by default the
//  screen's top edge lifted 30 degrees toward the player, as a device is held
//  to play, and the player can set their own (display_tilt_centre_degrees of
//  how they hold it now). The centre is an angle about the screen's horizontal
//  axis only, so level side to side is always straight ahead, and the same
//  angle serves every orientation. The current gravity is turned
//  by the rotation that takes the reference to straight down; what it then
//  has across the screen is the tilt. That stays sound at any holding angle,
//  where angles computed from the raw components would swing wildly near
//  upright.
//

#ifndef DISPLAY_TILT_H
#define DISPLAY_TILT_H

#include <math.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} display_tilt_vec;

// The interface orientations, with UIInterfaceOrientation's values, so the
// app passes its own straight through.
enum {
    DISPLAY_TILT_PORTRAIT = 1,
    DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN = 2,
    DISPLAY_TILT_LANDSCAPE_LEFT = 3,   // the device's top edge on the right
    DISPLAY_TILT_LANDSCAPE_RIGHT = 4,  // the device's top edge on the left
};

// The tilt that pushes the stick all the way: about 20 degrees.
#define DISPLAY_TILT_FULL 0.34
// The centre's default angle: the top edge lifted this far from flat.
#define DISPLAY_TILT_DEFAULT_CENTRE_DEGREES 30.0
// The angles a centre may have: from the top edge dipped a little to upright.
#define DISPLAY_TILT_MIN_CENTRE_DEGREES (-45.0)
#define DISPLAY_TILT_MAX_CENTRE_DEGREES 90.0
// The tilt the stick ignores, so a steady hand reads as centred: about 2
// degrees. Past it the stick starts from zero rather than jumping.
#define DISPLAY_TILT_DEAD 0.035

// A device-frame vector in the screen's frame for ORIENTATION: x toward the
// screen's right edge, y toward its top edge, z unchanged.
static inline display_tilt_vec display_tilt_to_screen(display_tilt_vec d, int orientation) {
    switch (orientation) {
        case DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN: return (display_tilt_vec){-d.x, -d.y, d.z};
        case DISPLAY_TILT_LANDSCAPE_LEFT: return (display_tilt_vec){d.y, -d.x, d.z};
        case DISPLAY_TILT_LANDSCAPE_RIGHT: return (display_tilt_vec){-d.y, d.x, d.z};
        default: return d;
    }
}

// The inverse: a screen-frame vector in the device's frame.
static inline display_tilt_vec display_tilt_to_device(display_tilt_vec s, int orientation) {
    switch (orientation) {
        case DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN: return (display_tilt_vec){-s.x, -s.y, s.z};
        case DISPLAY_TILT_LANDSCAPE_LEFT: return (display_tilt_vec){-s.y, s.x, s.z};
        case DISPLAY_TILT_LANDSCAPE_RIGHT: return (display_tilt_vec){s.y, -s.x, s.z};
        default: return s;
    }
}

static inline double display_tilt_clamp_centre(double degrees) {
    if (!(degrees >= DISPLAY_TILT_MIN_CENTRE_DEGREES))  // NaN too
        return degrees > DISPLAY_TILT_MAX_CENTRE_DEGREES ? DISPLAY_TILT_MAX_CENTRE_DEGREES
                                                        : DISPLAY_TILT_MIN_CENTRE_DEGREES;
    return degrees > DISPLAY_TILT_MAX_CENTRE_DEGREES ? DISPLAY_TILT_MAX_CENTRE_DEGREES : degrees;
}

// The gravity, in the device's frame, of a device held at the centre DEGREES
// (the screen's top edge lifted that far from flat) with the screen in
// ORIENTATION: the reference display_tilt_axes measures from.
static inline display_tilt_vec display_tilt_centre(double degrees, int orientation) {
    double t = display_tilt_clamp_centre(degrees) * M_PI / 180.0;
    display_tilt_vec s = {0, -sin(t), -cos(t)};
    return display_tilt_to_device(s, orientation);
}

// The centre a device at gravity G is held at, with the screen in
// ORIENTATION: how far its top edge is lifted from flat, in degrees, within
// the centre's limits. How it leans side to side does not count.
static inline double display_tilt_centre_degrees(display_tilt_vec g, int orientation) {
    display_tilt_vec s = display_tilt_to_screen(g, orientation);
    if (fabs(s.y) < 1e-9 && fabs(s.z) < 1e-9)
        return DISPLAY_TILT_DEFAULT_CENTRE_DEGREES;  // on its side: no angle to take
    double a = atan2(-s.y, -s.z) * 180.0 / M_PI;
    // Past the limits, the nearer one going round: tipped back beyond upright,
    // or face down, is upright.
    double back = (DISPLAY_TILT_MAX_CENTRE_DEGREES + DISPLAY_TILT_MIN_CENTRE_DEGREES + 360.0) / 2;
    if (a < back - 360.0)
        a += 360.0;
    return display_tilt_clamp_centre(a);
}

// Which of the stick's axes tilt drives the other way round, for players
// who find the default backwards: tipping the right edge down steers right,
// and tipping the top edge away pushes up, unless reversed here.
enum {
    DISPLAY_TILT_REVERSE_X = 1,     // left and right
    DISPLAY_TILT_REVERSE_Y = 2,     // up and down
};

// X and Y with the axes REVERSE names turned round.
static inline void display_tilt_reverse(int reverse, int32_t *x, int32_t *y) {
    if (reverse & DISPLAY_TILT_REVERSE_X)
        *x = -*x;
    if (reverse & DISPLAY_TILT_REVERSE_Y)
        *y = -*y;
}

// The stick for gravity G, measured from the reference gravity REF, with the
// screen in ORIENTATION: *X right-positive and *Y down-positive (Linux's
// axes, and UIKit's), each -32767..32767, inside the unit circle.
static inline void display_tilt_axes(display_tilt_vec g, display_tilt_vec ref,
                                     int orientation, int32_t *x, int32_t *y) {
    double rl = sqrt(ref.x * ref.x + ref.y * ref.y + ref.z * ref.z);
    double gl = sqrt(g.x * g.x + g.y * g.y + g.z * g.z);
    *x = *y = 0;
    if (rl < 1e-6 || gl < 1e-6)
        return;
    display_tilt_vec a = {ref.x / rl, ref.y / rl, ref.z / rl};
    display_tilt_vec v = {g.x / gl, g.y / gl, g.z / gl};

    // Turn v by the rotation taking a to b = (0, 0, -1) (Rodrigues):
    // k = a x b, c = a . b, v' = v + k x v + k x (k x v) / (1 + c).
    double c = -a.z;
    display_tilt_vec r;
    if (c < -0.9999) {
        // a is straight up (face down): any half turn will do; about x.
        r.x = v.x;
        r.y = -v.y;
        r.z = -v.z;
    } else {
        display_tilt_vec k = {-a.y, a.x, 0};
        display_tilt_vec kv = {k.y * v.z - k.z * v.y, k.z * v.x - k.x * v.z, k.x * v.y - k.y * v.x};
        display_tilt_vec kkv = {k.y * kv.z - k.z * kv.y, k.z * kv.x - k.x * kv.z, k.x * kv.y - k.y * kv.x};
        double f = 1.0 / (1.0 + c);
        r.x = v.x + kv.x + kkv.x * f;
        r.y = v.y + kv.y + kkv.y * f;
        r.z = v.z + kv.z + kkv.z * f;
    }

    // r's x and y are along the device's edges; the screen's right and down
    // depend on how the interface stands. Gravity leaning toward an edge is
    // that edge tipping down, which pushes the stick that way.
    display_tilt_vec rs = display_tilt_to_screen(r, orientation);
    double sx = rs.x, sy = -rs.y;

    double len = sqrt(sx * sx + sy * sy);
    if (len <= DISPLAY_TILT_DEAD)
        return;
    double m = (len - DISPLAY_TILT_DEAD) / (DISPLAY_TILT_FULL - DISPLAY_TILT_DEAD);
    if (m > 1.0)
        m = 1.0;
    *x = (int32_t) lround(sx / len * m * 32767);
    *y = (int32_t) lround(sy / len * m * 32767);
}

#endif
