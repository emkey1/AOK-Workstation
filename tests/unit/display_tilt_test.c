// app/DisplayTilt.h: tilt steering's gravity-to-stick arithmetic.
//
// What is load-bearing:
//   - tipping an edge down pushes the stick toward that edge, in every
//     interface orientation (landscape swaps and flips the device's axes);
//   - the tilt is measured from how the device was held when steering began,
//     so an iPad held upright steers like one lying flat -- turning it like a
//     steering wheel is a push right, not noise from angles near upright;
//   - a steady hand is centred (dead zone), a steep tilt is full and no more.
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include "DisplayTilt.h"

static int failures;

static void expect(const char *name, int ok, int32_t x, int32_t y) {
    printf("%s: %s (x %d, y %d)\n", name, ok ? "PASS" : "FAIL", x, y);
    if (!ok)
        failures++;
}

#define DEG (M_PI / 180.0)
static const display_tilt_vec flat = {0, 0, -1};

static void axes(display_tilt_vec g, display_tilt_vec ref, int o, int32_t *x, int32_t *y) {
    display_tilt_axes(g, ref, o, x, y);
}

int main(void) {
    int32_t x, y;
    double s10 = sin(10 * DEG), c10 = cos(10 * DEG);
    // 10 degrees, past the dead zone, short of full.
    int32_t ten = (int32_t) lround((s10 - DISPLAY_TILT_DEAD) / (DISPLAY_TILT_FULL - DISPLAY_TILT_DEAD) * 32767);

    axes(flat, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("level_is_centred", x == 0 && y == 0, x, y);

    axes((display_tilt_vec){s10, 0, -c10}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("portrait_right_edge_down_is_right", abs(x - ten) <= 2 && y == 0, x, y);

    axes((display_tilt_vec){0, s10, -c10}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("portrait_top_edge_down_is_up", x == 0 && abs(y + ten) <= 2, x, y);

    axes((display_tilt_vec){-s10, 0, -c10}, flat, DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN, &x, &y);
    expect("upside_down_screen_right_down_is_right", abs(x - ten) <= 2 && y == 0, x, y);

    // Landscape right: the device's top edge is on the screen's left, so the
    // screen's right edge is the device's bottom edge.
    axes((display_tilt_vec){0, -s10, -c10}, flat, DISPLAY_TILT_LANDSCAPE_RIGHT, &x, &y);
    expect("landscape_right_screen_right_down_is_right", abs(x - ten) <= 2 && y == 0, x, y);
    // ... and the screen's top edge is the device's right edge.
    axes((display_tilt_vec){s10, 0, -c10}, flat, DISPLAY_TILT_LANDSCAPE_RIGHT, &x, &y);
    expect("landscape_right_screen_top_down_is_up", x == 0 && abs(y + ten) <= 2, x, y);

    axes((display_tilt_vec){0, s10, -c10}, flat, DISPLAY_TILT_LANDSCAPE_LEFT, &x, &y);
    expect("landscape_left_screen_right_down_is_right", abs(x - ten) <= 2 && y == 0, x, y);
    axes((display_tilt_vec){-s10, 0, -c10}, flat, DISPLAY_TILT_LANDSCAPE_LEFT, &x, &y);
    expect("landscape_left_screen_top_down_is_up", x == 0 && abs(y + ten) <= 2, x, y);

    // Held upright in portrait, facing the user, then turned 10 degrees like
    // a steering wheel (clockwise: the right edge goes down).
    display_tilt_vec upright = {0, -1, 0};
    axes((display_tilt_vec){s10, -c10, 0}, upright, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("upright_wheel_turn_is_right", abs(x - ten) <= 2 && y == 0, x, y);
    // ... and its top tipped 10 degrees away.
    axes((display_tilt_vec){0, -c10, -s10}, upright, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("upright_top_away_is_up", x == 0 && abs(y + ten) <= 2, x, y);

    // Held at 45 degrees, the usual way in two hands: a wheel turn reads as
    // it does lying flat.
    double s45 = sin(45 * DEG), c45 = cos(45 * DEG);
    display_tilt_vec held = {0, -s45, -c45};
    axes(held, held, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("held_at_45_is_centred", x == 0 && y == 0, x, y);
    // Turned 10 degrees about the screen's normal.
    axes((display_tilt_vec){s45 * s10, -s45 * c10, -c45}, held, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("held_at_45_turn_is_right", x > 0 && abs(y) < ten / 10, x, y);

    // Face down, the one reference with no unique rotation to "down".
    display_tilt_vec down = {0, 0, 1};
    axes(down, down, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("face_down_level_is_centred", x == 0 && y == 0, x, y);
    axes((display_tilt_vec){s10, 0, c10}, down, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("face_down_tilt_moves", abs(x - ten) <= 2 && y == 0, x, y);

    double s1 = sin(1 * DEG), c1 = cos(1 * DEG);
    axes((display_tilt_vec){s1, s1, -c1}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("small_tilt_is_dead_zone", x == 0 && y == 0, x, y);

    axes((display_tilt_vec){sin(45 * DEG), 0, -cos(45 * DEG)}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("steep_tilt_is_full_and_no_more", x == 32767 && y == 0, x, y);
    axes((display_tilt_vec){0.5, 0.5, -0.7071}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("diagonal_stays_in_circle",
           (double) x * x + (double) y * y <= 32767.0 * 32767.0 + 70000 && x > 20000 && y < -20000, x, y);

    // CoreMotion's gravity is not exactly 1 g long.
    axes((display_tilt_vec){0.97 * s10, 0, -0.97 * c10}, (display_tilt_vec){0, 0, -0.97}, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("length_does_not_matter", abs(x - ten) <= 2 && y == 0, x, y);

    axes((display_tilt_vec){0, 0, 0}, flat, DISPLAY_TILT_PORTRAIT, &x, &y);
    expect("no_reading_is_centred", x == 0 && y == 0, x, y);

    printf("%s\n", failures ? "FAILED" : "all passed");
    return failures ? 1 : 0;
}
