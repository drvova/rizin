// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

bool test_pal_set_get(void) {
	RzCons *cons = rz_cons_new();

	RzColor c = rz_cons_pal_get(cons, "comment");

	rz_cons_pal_set(cons, "comment", "blue");
	c = rz_cons_pal_get(cons, "comment");
	rz_cons_pal_set(cons, "comment", "rgb:102030");
	c = rz_cons_pal_get(cons, "comment");
	mu_assert_eq(c.r, 0x10, "Red component");
	mu_assert_eq(c.g, 0x20, "Green component");
	mu_assert_eq(c.b, 0x30, "Blue component");

	rz_cons_free(cons);
	mu_end;
}

bool test_pal_update_event(void) {
	RzCons *cons = rz_cons_new();
	cons->context->color_mode = COLOR_MODE_256;

	rz_cons_pal_set(cons, "comment", "red");
	rz_cons_pal_update_event(cons);

	const char *s = cons->context->pal.comment;
	mu_assert_notnull(s, "Printable palette should be populated");
	mu_assert_true(strlen(s) > 0, "Should have color code");

	rz_cons_free(cons);
	mu_end;
}

bool test_pal_parse(void) {
	RzCons *cons = rz_cons_new();
	RzColor c = { 0 };
	rz_cons_pal_parse(cons, "red", &c);

	memset(&c, 0, sizeof(c));
	rz_cons_pal_parse(cons, "#112233 bold", &c);
	mu_assert_eq(c.r, 0x11, "Hex Red");

	rz_cons_free(cons);
	mu_end;
}

bool test_pal_json_css(void) {
	RzCons *cons = rz_cons_new();

	PJ *pj = pj_new();
	rz_cons_pal_list_as_json(cons, pj);
	const char *s = pj_string(pj);
	mu_assert_notnull(s, "JSON palette");
	mu_assert_true(strstr(s, "\"comment\":") != NULL, "JSON contains comment");
	mu_assert_true(strstr(s, "\"prompt\":") != NULL, "JSON contains prompt");
	pj_free(pj);

	rz_cons_pal_list_as_css(cons, NULL);

	rz_cons_free(cons);
	mu_end;
}

bool test_pal_index(void) {
	RzCons *cons = rz_cons_new();
	RzColor first = rz_cons_pal_get(cons, rz_cons_pal_get_name(cons, 0));
	RzColor c = rz_cons_pal_get_i(cons, 0);
	mu_assert_memeq((const ut8 *)&c, (const ut8 *)&first, sizeof(c), "color at index 0");

	const RzColor none = RzColor_NULL;
	const int invalid[] = { -1, INT_MIN, rz_cons_pal_len(), INT_MAX };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid); i++) {
		c = rz_cons_pal_get_i(cons, invalid[i]);
		mu_assert_memeq((const ut8 *)&c, (const ut8 *)&none, sizeof(c), "no color at an invalid index");
		mu_assert_null(rz_cons_pal_get_name(cons, invalid[i]), "no name at an invalid index");
	}
	rz_cons_free(cons);
	mu_end;
}

bool test_pal_foreground_and_background(void) {
	RzCons *cons = rz_cons_new();
	cons->context->color_mode = COLOR_MODE_16;
	static const struct {
		const char *value;
		const char *expected;
	} cases[] = {
		{ "red blue", Color_BGBLUE Color_RED },
		{ "blue red", Color_BGRED Color_BLUE },
		{ "red gray", Color_BGGRAY Color_RED },
		{ "bwhite bred", Color_BBGRED Color_BWHITE },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_cons_pal_set(cons, "comment", cases[i].value);
		rz_cons_pal_update_event(cons);
		mu_assert_streq(cons->context->pal.comment, cases[i].expected, cases[i].value);
	}
	rz_cons_free(cons);
	mu_end;
}

bool test_pal_rainbow(void) {
	RzCons *cons = rz_cons_new();
	cons->context->color_mode = COLOR_MODE_16M;
	rz_cons_pal_update_event(cons);
	mu_assert_null(rz_cons_rainbow_get(cons, -1, 10, false), "negative index");
	mu_assert_null(rz_cons_rainbow_get(cons, 10, 10, false), "index behind the end");
	char *color = rz_cons_rainbow_get(cons, 0, -1, false);
	mu_assert_notnull(color, "first color");
	free(color);
	// The product of the index and the number of colors exceeds an int
	color = rz_cons_rainbow_get(cons, INT_MAX - 1, INT_MAX, false);
	char *last = rz_cons_rainbow_get(cons, cons->context->pal.rainbow_sz - 1, -1, false);
	mu_assert_streq_free(color, last, "last color of a large range");
	free(last);
	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_pal_set_get);
	mu_run_test(test_pal_update_event);
	mu_run_test(test_pal_parse);
	mu_run_test(test_pal_json_css);
	mu_run_test(test_pal_index);
	mu_run_test(test_pal_foreground_and_background);
	mu_run_test(test_pal_rainbow);
	return tests_passed != tests_run;
}

mu_main(all_tests)
