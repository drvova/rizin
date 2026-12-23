// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

bool test_rgb_tostring(void) {
	char *s = rz_cons_rgb_tostring(255, 0, 0);
	mu_assert_notnull(s, "Red string not null");
	mu_assert_streq_free(s, "red", "RGB to string Red");
	s = rz_cons_rgb_tostring(0, 255, 0);
	mu_assert_notnull(s, "Green string not null");
	mu_assert_streq_free(s, "green", "RGB to string Green");
	mu_end;
}

bool test_rgb_str(void) {
	char buf[128];
	RzColor color = { 0 };
	color.r = 255;
	color.g = 255;
	color.b = 255;
	color.a = 255;

	RzCons *c = rz_cons_new();
	rz_cons_rgb_str(c, buf, sizeof(buf), &color);

	mu_assert_streq(buf, "", "Disabled color mode");

	c->context->color_mode = COLOR_MODE_16M;
	rz_cons_rgb_str(c, buf, sizeof(buf), &color);
	mu_assert_streq(buf, "\x1b[38;2;255;255;255m", "16M color mode");

	rz_cons_free(c);
	mu_end;
}

bool test_rgb_256(void) {
	static const struct {
		ut8 r, g, b;
		const char *expected;
	} cases[] = {
		{ 0xff, 0x00, 0x00, "\x1b[38;5;196m" },
		{ 0xff, 0xff, 0x01, "\x1b[38;5;226m" },
		{ 0xff, 0x80, 0x40, "\x1b[38;5;215m" },
		{ 0xfe, 0xfe, 0xfe, "\x1b[38;5;255m" },
		{ 0x01, 0x01, 0x01, "\x1b[38;5;232m" },
	};
	RzColor color = { 0 };
	color.a = ALPHA_FG;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		color.r = cases[i].r;
		color.g = cases[i].g;
		color.b = cases[i].b;
		char *str = rz_cons_rgb_str_mode(COLOR_MODE_256, NULL, 0, &color);
		mu_assert_streq_free(str, cases[i].expected, "color of the cube or the greys");
	}
	mu_end;
}

bool test_rgb_small_buffer(void) {
	const RzColor reset = RzColor_NULL;
	for (size_t size = 0; size <= sizeof(Color_RESET); size++) {
		// The allocation has the exact size for ASan
		char *str = malloc(RZ_MAX(size, 1));
		*str = 'x';
		mu_assert_ptreq(rz_cons_rgb_str_mode(COLOR_MODE_16, str, size, &reset), str, "returns the buffer");
		if (size) {
			mu_assert_streq(str, size < sizeof(Color_RESET) ? "" : Color_RESET, "reset is complete or empty");
		} else {
			mu_assert_eq(*str, 'x', "an empty buffer is unchanged");
		}
		free(str);
	}
	mu_end;
}

bool test_rgb_attributes(void) {
	RzColor color = RzColor_RED;
	char str[32];
	memset(str, 'x', sizeof(str));
	color.attr = RZ_CONS_ATTR_BOLD | RZ_CONS_ATTR_BLINK;
	mu_assert_streq(rz_cons_rgb_str_mode(COLOR_MODE_16, str, sizeof(str), &color), "\x1b[1;5;31m", "two attributes");
	memset(str, 'x', sizeof(str));
	color.attr = 0xff;
	mu_assert_streq(rz_cons_rgb_str_mode(COLOR_MODE_16, str, sizeof(str), &color), "\x1b[1;2;3;4;5;31m", "ignore unknown attributes");
	mu_end;
}

bool test_rgb_parse_text_behind(void) {
	ut8 r = 1, g = 1, b = 1;
	mu_assert_eq(rz_cons_rgb_parse("\x1b[31mred; x", &r, &g, &b, NULL), 1, "color before a semicolon");
	mu_assert_eq(r, 127, "red");
	mu_assert_eq(g, 0, "green");
	mu_assert_eq(b, 0, "blue");
	mu_assert_eq(rz_cons_rgb_parse("\x1b[38;2;1m;2;3", &r, &g, &b, NULL), 0, "incomplete color");
	mu_assert_eq(rz_cons_rgb_parse("\x1b[48;2;1;2;3m;", &r, &g, &b, NULL), 1, "complete color");
	mu_assert_eq(r, 1, "red");
	mu_assert_eq(g, 2, "green");
	mu_assert_eq(b, 3, "blue");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rgb_tostring);
	mu_run_test(test_rgb_str);
	mu_run_test(test_rgb_256);
	mu_run_test(test_rgb_small_buffer);
	mu_run_test(test_rgb_attributes);
	mu_run_test(test_rgb_parse_text_behind);
	return tests_passed != tests_run;
}

mu_main(all_tests)
