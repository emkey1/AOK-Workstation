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
//  The tilt is measured from a reference, the gravity when steering began,
//  not from lying flat: an iPad held at 45 degrees in the hands, or standing
//  upright, steers the same as one on a table. The current gravity is turned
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
// The tilt the stick ignores, so a steady hand reads as centred: about 2
// degrees. Past it the stick starts from zero rather than jumping.
#define DISPLAY_TILT_DEAD 0.035

// The stick for gravity G, steering having begun at gravity REF, with the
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
    double sx, sy;
    switch (orientation) {
        case DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN: sx = -r.x; sy = r.y; break;
        case DISPLAY_TILT_LANDSCAPE_LEFT: sx = r.y; sy = r.x; break;
        case DISPLAY_TILT_LANDSCAPE_RIGHT: sx = -r.y; sy = -r.x; break;
        default: sx = r.x; sy = -r.y; break;
    }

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
