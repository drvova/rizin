// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_util/rz_print.h>
#include "minunit.h"

#define TRUE_COLOR "\x1b[38;2;255;255;255;48;2;255;255;255m"

static RzPrint *plain_print(void) {
	RzPrint *p = rz_print_new();
	p->flags = RZ_PRINT_FLAGS_OFFSET;
	return p;
}

// Copy to a heap buffer of the exact size, so that ASAN sees reads behind it.
static ut8 *exact_copy(const char *bytes, size_t len) {
	return rz_mem_dup(bytes, len);
}

static bool test_print_layout(void) {
	const size_t ptr = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzPrint, pava), ptr + sizeof(RzIOBind), "pava");
	mu_assert_eq(rz_offsetof(RzPrint, coreb), 2 * ptr + sizeof(RzIOBind), "coreb");
	const size_t cfmt = 2 * ptr + sizeof(RzIOBind) + sizeof(RzCoreBind);
	mu_assert_eq(rz_offsetof(RzPrint, cfmt), cfmt, "cfmt");
	if (ptr == 8) {
		mu_assert_eq(sizeof(RzCoreBind), 27 * ptr, "core bind size");
		mu_assert_eq(rz_offsetof(RzIOBind, is_valid_offset), 27 * ptr, "is_valid_offset");
		mu_assert_eq(rz_offsetof(RzIOBind, addr_is_mapped), 28 * ptr, "addr_is_mapped");
		mu_assert_eq(rz_offsetof(RzIOBind, p2v), 33 * ptr, "p2v");
		mu_assert_eq(rz_offsetof(RzPrint, write), cfmt + 48, "write");
		mu_assert_eq(rz_offsetof(RzPrint, scr_prompt), cfmt + 80, "scr_prompt");
		mu_assert_eq(rz_offsetof(RzPrint, big_endian), cfmt + 104, "big_endian");
		mu_assert_eq(rz_offsetof(RzPrint, cur), cfmt + 124, "cur");
		mu_assert_eq(rz_offsetof(RzPrint, zoom), cfmt + 168, "zoom");
		mu_assert_eq(rz_offsetof(RzPrint, cons), cfmt + 232, "cons");
		mu_assert_eq(rz_offsetof(RzPrint, consbind), cfmt + 240, "consbind");
		mu_assert_eq(rz_offsetof(RzPrint, esc_bslash), cfmt + 328, "esc_bslash");
		mu_assert_eq(rz_offsetof(RzPrint, strconv_mode), cfmt + 336, "strconv_mode");
		mu_assert_eq(rz_offsetof(RzPrint, row_offsets), cfmt + 352, "row_offsets");
		mu_assert_eq(rz_offsetof(RzPrint, screen_bounds), cfmt + 368, "screen_bounds");
		mu_assert_eq(rz_offsetof(RzPrint, colorize_opts), cfmt + 384, "colorize_opts");
		mu_assert_eq(sizeof(RzPrint), cfmt + 400, "size");
		mu_assert_eq(rz_offsetof(RzConsContext, intr), 1056, "intr");
		mu_assert_eq(sizeof(RzConsGrep), 1024, "grep size");
		mu_assert_eq(rz_offsetof(RzConsContext, pal), 1784, "pal");
		mu_assert_eq(rz_offsetof(RzConsPrintablePalette, meta), 60 * ptr, "meta");
		mu_assert_eq(sizeof(RzConsPrintablePalette), 78 * ptr, "palette size");
		mu_assert_eq(sizeof(RzAsmToken), 32, "token size");
		mu_assert_eq(sizeof(RzAsmTokenString), 24, "token string size");
	}
	mu_end;
}

static bool test_print_cursor(void) {
	RzPrint *p = plain_print();
	mu_assert_false(rz_print_have_cursor(p, 0, 1), "disabled");
	mu_assert_eq(rz_print_get_cursor(p), 0, "disabled");
	rz_print_set_cursor(p, true, -1, 5);
	mu_assert_eq(rz_print_get_cursor(p), 5, "position");
	mu_assert_true(rz_print_have_cursor(p, 4, 2), "last byte");
	mu_assert_true(rz_print_have_cursor(p, 5, 2), "first byte");
	mu_assert_false(rz_print_have_cursor(p, 4, 1), "before");
	mu_assert_false(rz_print_have_cursor(p, 6, 4), "after");
	mu_assert_true(rz_print_cursor_pointer(p, 2, 4), "pointer");
	mu_assert_false(rz_print_cursor_pointer(p, 1, 4), "pointer before");

	// The selection is inclusive and may be reversed.
	rz_print_set_cursor(p, true, 8, 5);
	mu_assert_true(rz_print_have_cursor(p, 8, 1), "last selected");
	mu_assert_true(rz_print_have_cursor(p, 0, 100), "around the selection");
	mu_assert_false(rz_print_have_cursor(p, 9, 3), "behind the selection");
	mu_assert_false(rz_print_cursor_pointer(p, 8, 1), "only the cursor");

	mu_assert_false(rz_print_have_cursor(p, 6, 0), "no bytes");
	mu_assert_false(rz_print_have_cursor(p, 6, -1), "negative length");
	mu_assert_false(rz_print_cursor_pointer(p, 6, 0), "pointer, no bytes");
	mu_assert_false(rz_print_cursor_pointer(p, 5, -1), "pointer, negative length");
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexpair(void) {
	RzPrint *p = plain_print();
	mu_assert_streq_free(rz_print_hexpair(p, "0011", -1), "0011", "plain");
	p->bytespace = 1;
	mu_assert_streq_free(rz_print_hexpair(p, "00.11", -1), "00 . 11 ", "spaces");
	p->bytespace = 0;
	// An odd number of digits must not skip the terminator.
	char *odd = (char *)exact_copy("abc", 4);
	mu_assert_streq_free(rz_print_hexpair(p, odd, -1), "abc", "odd length");
	free(odd);

	p->flags = RZ_PRINT_FLAGS_COLOR;
	mu_assert_streq_free(rz_print_hexpair(p, "007fff41ee", -1),
		Color_GREEN "00" Color_YELLOW "7f" Color_RED "ff" Color_WHITE "41" Color_WHITE "ee" Color_RESET, "colors");
	mu_assert_streq_free(rz_print_hexpair(p, "00zz00", -1), Color_GREEN "00" Color_RESET, "invalid pair");

	// Long colors of the palette, printed twice for each pair.
	RzConsContext *context = RZ_NEW0(RzConsContext);
	RzCons *cons = RZ_NEW0(RzCons);
	cons->context = context;
	context->pal.b0x00 = TRUE_COLOR;
	p->cons = cons;
	p->resetbg = false;
	rz_print_set_cursor(p, true, 0, 15);
	RzStrBuf expected;
	rz_strbuf_init(&expected);
	for (int i = 0; i < 16; i++) {
		rz_strbuf_appendf(&expected, "%s" Color_INVERT TRUE_COLOR "00", i ? TRUE_COLOR : Color_WHITE);
	}
	rz_strbuf_append(&expected, Color_RESET_NOBG);
	mu_assert_streq_free(rz_print_hexpair(p, "00000000000000000000000000000000", 0),
		rz_strbuf_get(&expected), "long colors");
	rz_strbuf_fini(&expected);
	free(cons);
	free(context);
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexdump(void) {
	RzPrint *p = plain_print();
	const ut8 *text = (const ut8 *)"0123456789abcdefXYZ\x01";
	mu_assert_streq_free(rz_print_hexdump_str(p, 0x10, text, 20, 16, 1, 1),
		"0x00000010  3031 3233 3435 3637 3839 6162 6364 6566  0123456789abcdef\n"
		"0x00000020  5859 5a01                                XYZ.\n",
		"bytes");
	mu_assert_streq_free(rz_print_hexdump_str(p, 0x10, text, 20, 32, 4, 1),
		"0x00000010  0x33323130 0x37363534 0x62613938 0x66656463  0123456789abcdef\n"
		"0x00000020  0x015a5958                                   XYZ.\n",
		"words");
	rz_print_set_flags(p, RZ_PRINT_FLAGS_OFFSET | RZ_PRINT_FLAGS_HEADER);
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, text, 3, 16, 1, 1),
		"- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF\n"
		"0x00000000  3031 32                                  012\n",
		"header");
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexdump_compact(void) {
	// The columns behind the data must stay empty.
	RzPrint *p = plain_print();
	p->flags |= RZ_PRINT_FLAGS_COMPACT;
	ut8 *data = exact_copy("\x01\x02\x03\x04\x05\x06\x07\x08", 8);
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, data, 8, -8, 8, 1),
		"0x00000000      578437695752307201  ........\n", "8 byte integers");
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, data, 8, -1, 1, 1),
		"0x00000000    1    2    3    4    5    6    7    8  ........\n", "1 byte integers");
	free(data);
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexdump_sparse(void) {
	RzPrint *p = plain_print();
	p->flags |= RZ_PRINT_FLAGS_SPARSE | RZ_PRINT_FLAGS_NONASCII;
	p->cols = 4;
	// The last row is shorter than the others.
	ut8 *data = calloc(1, 26);
	data[22] = 1;
	mu_assert_streq_free(rz_print_hexdump_str(p, 0x100, data, 26, 16, 1, 1),
		"0x00000100  0000 0000  \n"
		" ...\n"
		"0x0000010c  0000 0000  \n"
		"0x00000110  0000 0000  \n"
		"0x00000114  0000 0100  \n"
		"0x00000118  0000       \n",
		"offsets behind skipped rows");
	free(data);
	rz_print_free(p);
	mu_end;
}

static int flag_size(void *user, ut64 addr) {
	return addr % 16 == 0 ? *(int *)user : -1;
}

static bool test_print_hexdump_stride(void) {
	RzPrint *p = plain_print();
	const ut8 *text = (const ut8 *)"0123456789abcdefghijklmnopqrstuv";
	p->cols = 4;
	p->stride = 8;
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, text, 24, 16, 1, 1),
		"0x00000000  3031 3233  0123\n"
		"0x00000008  3839 6162  89ab\n"
		"0x00000010  6768 696a  ghij\n",
		"offsets of the rows");

	// A row which is cut by a flag must not move the next one backwards.
	int size = 3;
	p->user = &size;
	p->offsize = flag_size;
	p->flags |= RZ_PRINT_FLAGS_ALIGN;
	p->cols = 16;
	p->stride = 13;
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, text, 5, 16, 1, 1),
		"0x00000000  3031 32                                  012\n"
		"0x00000003  3334                                     34\n",
		"aligned to a flag");
	rz_print_free(p);
	mu_end;
}

static int change_settings(void *user, const char *format, ...) {
	RzPrint *p = user;
	p->flags = RZ_PRINT_FLAGS_NONHEX;
	p->stride = 1;
	return 0;
}

static bool test_print_hexdump_command(void) {
	// Settings changed by the command only apply to the next dump.
	RzPrint *p = plain_print();
	p->cols = 4;
	p->cfmt = "x";
	p->coreb.core = p;
	p->coreb.cmdf = change_settings;
	rz_print_set_cursor(p, true, -1, 1);
	mu_assert_streq_free(rz_print_hexdump_str(p, 0, (const ut8 *)"01234567", 8, 16, 1, 1),
		"0x00000000  30" Color_INVERT "31" Color_INVERT_RESET " 3233  0" Color_INVERT "1" Color_INVERT_RESET "23\n"
		" ______________|\n| cmd.hexcursor = x\n"
		"0x00000004  3435 3637  4567\n",
		"settings of the dump");
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexdump_segments(void) {
	RzPrint *p = plain_print();
	p->flags |= RZ_PRINT_FLAGS_SEGOFF;
	mu_assert_streq_free(rz_print_hexdump_str(p, 0x12345, (const ut8 *)"AB", 2, 16, 1, 1),
		"1000:2345  4142                                     AB\n", "segment");
	p->seggrn = 68;
	mu_assert_streq_free(rz_print_hexdump_str(p, 0x12345, (const ut8 *)"AB", 2, 16, 1, 1),
		"0000:2345  4142                                     AB\n", "granularity out of range");
	rz_print_free(p);
	mu_end;
}

static bool test_print_hexdiff(void) {
	RzPrint *p = plain_print();
	const ut8 *a = (const ut8 *)"abc", *b = (const ut8 *)"aXc";
	mu_assert_streq_free(rz_print_hexdiff_str(p, 0, a, 0x10, b, 3, false),
		"0x00000000 616263 abc !\n", "one column");
	rz_print_set_cursor(p, true, -1, 1);
	mu_assert_streq_free(rz_print_hexdiff_str(p, 0, a, 0x10, b, 3, true),
		"0x00000000 61" Color_INVERT "62" Color_INVERT_RESET "63 a" Color_INVERT "b" Color_INVERT_RESET "c"
		" ! 0x00000010 61" Color_INVERT "58" Color_INVERT_RESET "63 a" Color_INVERT "X" Color_INVERT_RESET "c\n",
		"cursor in both columns");
	rz_print_free(p);
	mu_end;
}

static bool test_print_jsondump(void) {
	RzPrint *p = plain_print();
	const ut8 *data = (const ut8 *)"\x01\x02\x03\x04\x05";
	mu_assert_streq_free(rz_print_jsondump_str(p, data, 5, 8), "[1,2,3,4,5]", "bytes");
	mu_assert_streq_free(rz_print_jsondump_str(p, data, 5, 16), "[513,1027]", "little endian");
	p->big_endian = true;
	mu_assert_streq_free(rz_print_jsondump_str(p, data, 5, 16), "[258,772]", "big endian");
	mu_assert_null(rz_print_jsondump_str(p, data, 0, 16), "empty");
	rz_print_free(p);
	mu_end;
}

static int append_to(void *user, const char *format, ...) {
	va_list ap;
	va_start(ap, format);
	rz_strbuf_vappendf(user, format, ap);
	va_end(ap);
	return 0;
}

static bool test_print_callback(void) {
	RzPrint *p = plain_print();
	RzStrBuf out;
	rz_strbuf_init(&out);
	p->cb_printf = append_to;
	p->cb_printf_user = &out;
	p->show_offset = true;
	rz_print_hexii(p, 0x10, (const ut8 *)"A\x00\xff\x01\x00\x00\x00\x00", 8, 4);
	mu_assert_streq(rz_strbuf_get(&out), "      10: .A    ## 01\n      18: ]\n", "hexii");
	rz_strbuf_fini(&out);
	rz_print_addr(p, 0x1234);
	rz_print_byte(p, "%c", 0, 0x01);
	rz_print_bytes(p, (const ut8 *)"AB", 2, "%02x");
	mu_assert_streq(rz_strbuf_get(&out), "0x00001234 .4142\n", "address and bytes");
	rz_strbuf_fini(&out);
	rz_print_free(p);
	mu_end;
}

static bool test_print_rowoffsets(void) {
	RzPrint *p = plain_print();
	mu_assert_eq(rz_print_rowoff(p, 0), UT32_MAX, "no rows");
	rz_print_set_rowoff(p, 0, 0, true);
	rz_print_set_rowoff(p, 1, 16, true);
	rz_print_set_rowoff(p, 2, 32, false);
	mu_assert_eq(rz_print_rowoff(p, 1), 16, "row");
	mu_assert_eq(rz_print_rowoff(p, 2), UT32_MAX, "row which was not set");
	mu_assert_eq(rz_print_row_at_off(p, 7), 0, "first row");
	mu_assert_eq(rz_print_row_at_off(p, 16), -1, "last row has no end");
	rz_print_set_rowoff(p, 100, 64, true);
	mu_assert_eq(rz_print_rowoff(p, 1), 16, "kept");
	mu_assert_eq(rz_print_rowoff(p, 99), UT32_MAX, "not set");
	mu_assert_eq(rz_print_rowoff(p, 100), 64, "after growing");
	rz_print_set_rowoff(p, -1, 1, true);
	mu_assert_eq(rz_print_rowoff(p, -1), UT32_MAX, "negative");
	rz_print_init_rowoffsets(p);
	mu_assert_eq(rz_print_rowoff(p, 1), UT32_MAX, "reset");
	rz_print_free(p);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_print_layout);
	mu_run_test(test_print_cursor);
	mu_run_test(test_print_hexpair);
	mu_run_test(test_print_hexdump);
	mu_run_test(test_print_hexdump_compact);
	mu_run_test(test_print_hexdump_sparse);
	mu_run_test(test_print_hexdump_stride);
	mu_run_test(test_print_hexdump_command);
	mu_run_test(test_print_hexdump_segments);
	mu_run_test(test_print_hexdiff);
	mu_run_test(test_print_jsondump);
	mu_run_test(test_print_callback);
	mu_run_test(test_print_rowoffsets);
	return tests_passed != tests_run;
}

mu_main(all_tests)
