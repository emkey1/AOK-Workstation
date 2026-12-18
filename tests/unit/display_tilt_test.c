// app/DisplayTilt.h: tilt steering's gravity-to-stick arithmetic.
//
// What is load-bearing:
//   - tipping an edge down pushes the stick toward that edge, in every
//     interface orientation (landscape swaps and flips the device's axes);
//   - the tilt is measured from a reference, so an iPad held upright steers
//     like one lying flat -- turning it like a steering wheel is a push right,
//     not noise from angles near upright;
//   - the reference is a centre angle, the top edge lifted 30 degrees by
//     default, the same in every orientation: held that way is straight
//     ahead, lying flat is a push; and the angle the player sets as their
//     centre is how far the top edge is lifted, whatever the side lean;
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

    // The screen frame and back, in every orientation.
    int orients[4] = {DISPLAY_TILT_PORTRAIT, DISPLAY_TILT_PORTRAIT_UPSIDE_DOWN,
                      DISPLAY_TILT_LANDSCAPE_LEFT, DISPLAY_TILT_LANDSCAPE_RIGHT};
    const char *oname[4] = {"portrait", "upside_down", "landscape_left", "landscape_right"};
    char name[96];
    for (int i = 0; i < 4; i++) {
        display_tilt_vec v = {0.1, 0.2, 0.3};
        display_tilt_vec w = display_tilt_to_device(display_tilt_to_screen(v, orients[i]), orients[i]);
        snprintf(name, sizeof name, "%s_screen_frame_round_trip", oname[i]);
        expect(name, fabs(w.x - v.x) < 1e-12 && fabs(w.y - v.y) < 1e-12 && fabs(w.z - v.z) < 1e-12, 0, 0);
    }

    double t = DISPLAY_TILT_DEFAULT_CENTRE_DEGREES * DEG;
    for (int i = 0; i < 4; i++) {
        int o = orients[i];
        display_tilt_vec centre = display_tilt_centre(DISPLAY_TILT_DEFAULT_CENTRE_DEGREES, o);
        // Held at the default centre is straight ahead.
        axes(centre, centre, o, &x, &y);
        snprintf(name, sizeof name, "%s_held_at_default_centre_is_centred", oname[i]);
        expect(name, x == 0 && y == 0, x, y);
        // The centre's gravity leans toward the screen's bottom edge.
        display_tilt_vec cs = display_tilt_to_screen(centre, o);
        snprintf(name, sizeof name, "%s_centre_lifts_the_top_edge", oname[i]);
        expect(name, fabs(cs.x) < 1e-12 && fabs(cs.y + sin(t)) < 1e-12 && fabs(cs.z + cos(t)) < 1e-12, 0, 0);
        // Lying flat is the top edge 30 degrees down from the centre: up, full.
        axes(flat, centre, o, &x, &y);
        snprintf(name, sizeof name, "%s_flat_is_a_push_up", oname[i]);
        expect(name, x == 0 && y == -32767, x, y);
        // From the centre, the screen's right edge dipped 10 degrees: gravity
        // gains cos(30) sin(10) across the screen, and that is the push.
        display_tilt_vec rs = {cos(t) * s10, -sin(t), -cos(t) * c10};
        int32_t lean = (int32_t) lround((cos(t) * s10 - DISPLAY_TILT_DEAD) / (DISPLAY_TILT_FULL - DISPLAY_TILT_DEAD) * 32767);
        axes(display_tilt_to_device(rs, o), centre, o, &x, &y);
        snprintf(name, sizeof name, "%s_right_edge_down_from_centre_is_right", oname[i]);
        expect(name, abs(x - lean) < lean / 50 && abs(y) < lean / 10, x, y);
        // Setting the centre takes the angle the device is held at.
        double c50 = cos(50 * DEG), sn50 = sin(50 * DEG), c5 = cos(5 * DEG), sn5 = sin(5 * DEG);
        display_tilt_vec held50 = display_tilt_to_device((display_tilt_vec){c50 * sn5, -sn50, -c50 * c5}, o);
        double d = display_tilt_centre_degrees(held50, o);
        snprintf(name, sizeof name, "%s_set_centre_takes_the_lift_not_the_lean", oname[i]);
        expect(name, fabs(d - 50) < 0.5, (int32_t) lround(d * 10), 0);
        // ... and a centre set that way is straight ahead held that way.
        display_tilt_vec c = display_tilt_centre(d, o);
        display_tilt_vec level50 = display_tilt_to_device((display_tilt_vec){0, -sn50, -c50}, o);
        axes(level50, c, o, &x, &y);
        snprintf(name, sizeof name, "%s_set_centre_is_centred", oname[i]);
        expect(name, x == 0 && y == 0, x, y);
    }
    // Lying flat is a centre of 0; face down or tipped back past upright is
    // upright at most; on its side there is no lift to take.
    expect("flat_centre_is_0", fabs(display_tilt_centre_degrees(flat, DISPLAY_TILT_PORTRAIT)) < 1e-9, 0, 0);
    expect("face_down_centre_is_upright",
           display_tilt_centre_degrees(down, DISPLAY_TILT_PORTRAIT) == DISPLAY_TILT_MAX_CENTRE_DEGREES, 0, 0);
    expect("on_its_side_keeps_the_default",
           display_tilt_centre_degrees((display_tilt_vec){1, 0, 0}, DISPLAY_TILT_PORTRAIT) == DISPLAY_TILT_DEFAULT_CENTRE_DEGREES, 0, 0);
    display_tilt_vec over = display_tilt_centre(200, DISPLAY_TILT_PORTRAIT), up90 = display_tilt_centre(90, DISPLAY_TILT_PORTRAIT);
    expect("centre_is_clamped", fabs(over.y - up90.y) < 1e-12 && fabs(over.z - up90.z) < 1e-12, 0, 0);
    display_tilt_vec nan_c = display_tilt_centre(NAN, DISPLAY_TILT_PORTRAIT);
    expect("nan_centre_is_a_number", !isnan(nan_c.y) && !isnan(nan_c.z), 0, 0);

    // Reversed axes: the push the other way on the axis named, the other
    // axis untouched, in every orientation (reversal follows the screen, not
    // the device).
    for (int i = 0; i < 4; i++) {
        int o = orients[i];
        display_tilt_vec centre = display_tilt_centre(DISPLAY_TILT_DEFAULT_CENTRE_DEGREES, o);
        display_tilt_vec rs = {cos(t) * s10, -sin(t), -cos(t) * c10};
        int32_t nx, ny;
        axes(display_tilt_to_device(rs, o), centre, o, &nx, &ny);
        int32_t rx = nx, ry = ny;
        display_tilt_reverse(DISPLAY_TILT_REVERSE_X, &rx, &ry);
        snprintf(name, sizeof name, "%s_reverse_x_steers_left", oname[i]);
        expect(name, rx == -nx && ry == ny && rx < 0, rx, ry);
        // Flat from the 30 degree centre: up, full; reversed, down.
        int32_t fx, fy;
        axes(flat, centre, o, &fx, &fy);
        display_tilt_reverse(DISPLAY_TILT_REVERSE_Y, &fx, &fy);
        snprintf(name, sizeof name, "%s_reverse_y_flat_is_down", oname[i]);
        expect(name, fx == 0 && fy == 32767, fx, fy);
        rx = nx; ry = ny;
        display_tilt_reverse(DISPLAY_TILT_REVERSE_X | DISPLAY_TILT_REVERSE_Y, &rx, &ry);
        snprintf(name, sizeof name, "%s_reverse_both", oname[i]);
        expect(name, rx == -nx && ry == -ny, rx, ry);
        rx = nx; ry = ny;
        display_tilt_reverse(0, &rx, &ry);
        snprintf(name, sizeof name, "%s_reverse_none_is_unchanged", oname[i]);
        expect(name, rx == nx && ry == ny, rx, ry);
    }

    printf("%s\n", failures ? "FAILED" : "all passed");
    return failures ? 1 : 0;
}
