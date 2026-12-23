// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

bool test_canvas_new_free(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(10, 5, cons);
	mu_assert_notnull(c, "Canvas should be created");
	mu_assert_eq(c->w, 10, "Width should be 10");
	mu_assert_eq(c->h, 5, "Height should be 5");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_write_tostring(void) {
	RzCons *cons = rz_cons_new();

	RzConsCanvas *c = rz_cons_canvas_new(10, 3, cons);
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "Hello");
	rz_cons_canvas_gotoxy(c, 2, 1);
	rz_cons_canvas_write(c, "World");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "Hello\n  World\n", "Canvas content check");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_resize(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 2, cons);
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "Hi");

	bool ret = rz_cons_canvas_resize(c, 10, 4);
	mu_assert_true(ret, "Resize should succeed");
	mu_assert_eq(c->w, 10, "New width 10");
	mu_assert_eq(c->h, 4, "New height 4");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "\n\n\n", "Canvas cleared after resize");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_gotoxy_bounds(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(10, 5, cons);
	bool ret;

	ret = rz_cons_canvas_gotoxy(c, 0, 0);
	mu_assert_true(ret, "0,0 is valid");

	ret = rz_cons_canvas_gotoxy(c, 9, 4);
	mu_assert_true(ret, "9,4 is valid");

	ret = rz_cons_canvas_gotoxy(c, 10, 0);
	mu_assert_false(ret, "10,0 is OOB x");

	ret = rz_cons_canvas_gotoxy(c, 0, 5);
	mu_assert_false(ret, "0,5 is OOB y");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_fill(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	rz_cons_canvas_fill(c, 1, 1, 3, 3, 'X');
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "\n XXX\n XXX\n XXX\n", "Canvas fill square");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_box(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	rz_cons_canvas_box(c, 0, 0, 5, 5, "");
	char *res = rz_cons_canvas_to_string(c);
	// Default box (ASCII)
	// .---.
	// |   |
	// |   |
	// |   |
	// `---'
	mu_assert_notnull(res, "Box string should not be null");
	mu_assert_streq_free(res, ".---.\n|   |\n|   |\n|   |\n`---'", "Box 5x5 content");

	rz_cons_canvas_resize(c, 3, 3);
	rz_cons_canvas_box(c, 0, 0, 3, 3, "");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Box resized string should not be null");
	mu_assert_streq_free(res, ".-.\n| |\n`-'", "Box 3x3 content");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_lines(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	RzCanvasLineStyle style = { LINE_NONE, LINE_NOSYM_HORIZ, DOT_STYLE_NORMAL };

	// Diagonal line (0,0) to (3,3)
	rz_cons_canvas_line_diagonal(cons, c, 0, 0, 3, 3, &style);
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Diagonal line string should not be null");
	// Expected based on actual run:
	mu_assert_streq_free(res, "-\n \\\n  \\\n\n   |", "Diagonal line 3x3");

	// Square line
	rz_cons_canvas_resize(c, 3, 3);
	rz_cons_canvas_line_square(cons, c, 0, 0, 2, 2, &style);
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Square line string should not be null");
	// Expected:
	// Row 0: -
	// Row 1: '-.
	// Row 2:   |
	mu_assert_streq_free(res, "-\n'-.\n  |", "Square line content");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

static void write_at(RzConsCanvas *c, int x, int y, const char *s) {
	rz_cons_canvas_gotoxy(c, x, y);
	rz_cons_canvas_write(c, s);
}

bool test_canvas_utf8(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 1, cons);
	write_at(c, 0, 0, "│││││││");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "│││││", "cut at the width");
	write_at(c, 0, 0, "abcdefghij");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "abcde", "multibyte characters replaced");
	write_at(c, 1, 0, "│││");
	rz_cons_canvas_clear(c);
	write_at(c, 0, 0, "abcdefghij");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "abcde", "width after clearing");
	rz_cons_canvas_free(c);

	// The lead byte of these characters is also the code of a corner.
	c = rz_cons_canvas_new(8, 1, cons);
	write_at(c, 0, 0, "Привет" RUNECODESTR_CORNER_TR);
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "Привет┐", "cyrillic");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_fullwidth(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(6, 1, cons);
	write_at(c, 0, 0, "日本語");
	write_at(c, 2, 0, "ab");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "日ab語", "character replaced");
	write_at(c, 1, 0, "cde");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), " cde語", "second half replaced");
	write_at(c, 0, 0, "vwxyz");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "vwxyz", "first half replaced");
	write_at(c, 1, 0, "日本語");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "v日本", "last one does not fit");
	write_at(c, 0, 0, "uvwxyz");
	write_at(c, 1, 0, "日本語" Color_GREEN "a");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "u日本", "nothing behind the one which does not fit");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_attributes(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(6, 2, cons);
	c->color = 1;
	write_at(c, 0, 1, Color_RED "red");
	write_at(c, 0, 0, Color_GREEN "ab\n");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), Color_GREEN "ab" Color_RESET "\n" Color_RED "red",
		"text before a newline has its color");
	rz_cons_canvas_clear(c);
	write_at(c, 0, 1, Color_RED "red");
	write_at(c, 0, 0, Color_GREEN "abcdef\n");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), Color_GREEN "abcdef\n" Color_RED "red", "next line has its color");
	rz_cons_canvas_clear(c);
	write_at(c, 0, 1, "red");
	write_at(c, 0, 0, Color_GREEN "abcdef\n");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), Color_GREEN "abcdef\n" Color_RESET "red", "color ends with the line");
	rz_cons_canvas_clear(c);
	write_at(c, 3, 0, Color_RED "red");
	write_at(c, 0, 0, Color_GREEN "abc\n");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), Color_GREEN "abc" Color_RED "red\n", "text behind has its color");
	rz_cons_canvas_free(c);

	// More attributes than the text of the canvas has room for.
	c = rz_cons_canvas_new(3, 1, cons);
	c->color = 1;
	char attr[401];
	for (int i = 0; i < 40; i++) {
		rz_str_ncpy(attr + i * 10, "\x1b[38;5;11m", 11);
	}
	for (int i = 0; i < 3; i++) {
		write_at(c, i, 0, attr);
		c->x = i;
		rz_cons_canvas_write(c, "x");
	}
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_eq(strlen(res), 3 * 401, "long attributes");
	free(res);
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_incomplete_sequence(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 1, cons);
	// Exact size, so that a sanitizer finds reads behind the terminator.
	char *text = strdup("ab\x1b[31");
	write_at(c, 0, 0, text);
	free(text);
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "ab", "no text of the sequence");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_box_arguments(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(6, 3, cons);
	rz_cons_canvas_box(c, 0, 0, -1, 3, "");
	mu_assert_streq_free(rz_cons_canvas_to_string(c), "\n\n", "negative width");
	rz_cons_canvas_box(c, 0, 0, 6, 3, NULL);
	mu_assert_streq_free(rz_cons_canvas_to_string(c), ".----.\n|    |\n`----'", "without color");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_canvas_utf8);
	mu_run_test(test_canvas_fullwidth);
	mu_run_test(test_canvas_attributes);
	mu_run_test(test_canvas_incomplete_sequence);
	mu_run_test(test_canvas_box_arguments);
	mu_run_test(test_canvas_new_free);
	mu_run_test(test_canvas_write_tostring);
	mu_run_test(test_canvas_resize);
	mu_run_test(test_canvas_gotoxy_bounds);
	mu_run_test(test_canvas_fill);
	mu_run_test(test_canvas_box);
	mu_run_test(test_canvas_lines);
	return tests_passed != tests_run;
}

mu_main(all_tests)
