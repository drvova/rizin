// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_rz_mem_align_padding(void) {
	mu_assert_eq(rz_mem_align_padding(0x0, 0), UT64_MAX, "Error case failed.");
	mu_assert_eq(rz_mem_align_padding(0x0, 3), UT64_MAX, "Error case failed.");
	mu_assert_eq(rz_mem_align_padding(0x0, UT64_MAX), UT64_MAX, "Error case failed.");

	mu_assert_eq(rz_mem_align_padding(0x0, 1), 0, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x1, 1), 0, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x800000, 1), 0, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(UT64_MAX, 1), 0, "Padding mismatch.");

	mu_assert_eq(rz_mem_align_padding(0x0, 2), 0, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x1, 2), 1, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x0, 0x8000000000000000), 0, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x1, 0x8000000000000000), 0x7fffffffffffffff, "Padding mismatch.");

	mu_assert_eq(rz_mem_align_padding(0x59d, 4), 3, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x7fffe, 8), 2, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x7fffe, 0x80000), 2, "Padding mismatch.");
	mu_assert_eq(rz_mem_align_padding(0x7fffe, 0x800000), 0x780002, "Padding mismatch.");

	mu_end;
}

bool test_rz_mem_align_byte(void) {
	const ut8 one_byte[1] = { 0xff };
	const ut8 one_byte_a_2[1] = { 0x00 };
	const ut8 two_bytes[2] = { 0x00, 0x01 };
	const ut8 two_bytes_a_2[2] = { 0x01, 0x00 };
	const ut8 two_bytes_a_3[2] = { 0x00, 0x00 };
	const ut8 two_bytes_a_8[2] = { 0x00, 0x00 };
	const ut8 seven_bytes[7] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
	const ut8 seven_bytes_a_2[7] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00 };
	const ut8 seven_bytes_a_3[7] = { 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00 };
	const ut8 seven_bytes_a_7[7] = { 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	const ut8 seven_bytes_a_8[7] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	const ut8 eight_bytes[8] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
	const ut8 eight_bytes_a_2[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00 };
	const ut8 eight_bytes_a_8[8] = { 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	const ut8 nine_bytes[9] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	const ut8 nine_bytes_a_8[9] = { 0x07, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

	// clang-format off
	const ut8 block[0x20] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	};
	const ut8 block_a_2[0x20] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00
	};
	const ut8 block_a_8[0x20] = {
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
		0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
		0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
		0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	// clang-format on

	ut8 *test_out;

#define TEST(input, expected, alignment, msg) \
	test_out = rz_mem_copy_offset(input, sizeof(input), alignment); \
	mu_assert_notnull(test_out, "NULL check failed"); \
	mu_assert_memeq(test_out, expected, sizeof(expected), msg); \
	mu_assert_eq(((ut64)test_out) % 8, 0, "Address is not aligned to 8."); \
	free(test_out);

	TEST(one_byte, one_byte, 0, "Alignment of 1 should be memcpy")
	TEST(block, block, 0, "Alignment of 1 should be memcpy")

	TEST(two_bytes, two_bytes_a_3, 3, "Alignment larger than buffer")
	TEST(two_bytes, two_bytes_a_8, 8, "Alignment larger than buffer")

	TEST(one_byte, one_byte_a_2, 2, "Invalid alignment result")

	TEST(two_bytes, two_bytes_a_2, 1, "Invalid alignment result")

	TEST(seven_bytes, seven_bytes_a_2, 1, "Invalid alignment result")
	TEST(seven_bytes, seven_bytes_a_3, 2, "Invalid alignment result")
	TEST(seven_bytes, seven_bytes_a_7, 6, "Invalid alignment result")
	TEST(seven_bytes, seven_bytes_a_8, 7, "Invalid alignment result")

	TEST(eight_bytes, eight_bytes_a_2, 1, "Invalid alignment result")
	TEST(eight_bytes, eight_bytes_a_8, 7, "Invalid alignment result")

	TEST(nine_bytes, nine_bytes_a_8, 7, "Invalid alignment result")

	TEST(block, block_a_2, 1, "Invalid alignment result")
	TEST(block, block_a_8, 7, "Invalid alignment result")

#undef TEST

	mu_end;
}

bool test_rz_mem_ptr_alignment(void) {
	mu_assert_eq(rz_mem_ptr_alignment(NULL), UT64_MAX, "Error case failed.");
	mu_assert_eq(rz_mem_ptr_alignment((void *)0), UT64_MAX, "Error case failed.");
	for (ut64 i = 1; i != 0 && i <= (ut64)SIZE_MAX; i <<= 1) {
		mu_assert_eq(rz_mem_ptr_alignment((void *)i), i, "Pointer alignment mismatches.");
	}

	mu_end;
}

bool test_rz_mem_byte_swap_2(void) {
	const ut8 buf_1[] = { 0xff };
	const ut8 buf_1s[] = { 0xff };
	const ut8 buf_2[] = { 0xff, 0x00 };
	const ut8 buf_2s[] = { 0x00, 0xff };
	const ut8 buf_3[] = { 0xff, 0x00, 0xfe };
	const ut8 buf_3s[] = { 0x00, 0xff, 0xfe };
	const ut8 buf_4[] = { 0xff, 0x00, 0xfe, 0x00 };
	const ut8 buf_4s[] = { 0x00, 0xff, 0x00, 0xfe };
	const ut8 buf_5[] = { 0xff, 0x00, 0xfe, 0x00, 0xfd };
	const ut8 buf_5s[] = { 0x00, 0xff, 0x00, 0xfe, 0xfd };
	const ut8 buf_8[] = { 0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc, 0x00 };
	const ut8 buf_8s[] = { 0x00, 0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc };
	const ut8 buf_9[] = { 0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc, 0x00, 0xfb };
	const ut8 buf_9s[] = { 0x00, 0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc, 0xfb };

	// clang-format off
	const ut8 block_32[] = {
		0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc, 0x00,
		0xfb, 0x00, 0xfa, 0x00, 0xf9, 0x00, 0xf8, 0x00,
		0xf7, 0x00, 0xf6, 0x00, 0xf5, 0x00, 0xf4, 0x00,
		0xf3, 0x00, 0xf2, 0x00, 0xf1, 0x00, 0xf0, 0x00
	};
	const ut8 block_32s[] = {
		0x00, 0xff, 0x00, 0xfe, 0x00, 0xfd, 0x00, 0xfc,
		0x00, 0xfb, 0x00, 0xfa, 0x00, 0xf9, 0x00, 0xf8,
		0x00, 0xf7, 0x00, 0xf6, 0x00, 0xf5, 0x00, 0xf4,
		0x00, 0xf3, 0x00, 0xf2, 0x00, 0xf1, 0x00, 0xf0
	};
	// clang-format on

	ut8 *test_out;

#define TEST(input, expected, msg) \
	test_out = rz_mem_swap_bytes_2(input, sizeof(input)); \
	mu_assert_notnull(test_out, "NULL check failed"); \
	mu_assert_memeq(test_out, expected, sizeof(expected), msg); \
	free(test_out);

	TEST(buf_1, buf_1s, "Swap failed.");
	TEST(buf_2, buf_2s, "Swap failed.");
	TEST(buf_3, buf_3s, "Swap failed.");
	TEST(buf_4, buf_4s, "Swap failed.");
	TEST(buf_5, buf_5s, "Swap failed.");
	TEST(buf_8, buf_8s, "Swap failed.");
	TEST(buf_9, buf_9s, "Swap failed.");
	TEST(block_32, block_32s, "Swap failed.");

#undef TEST

	mu_end;
}

bool test_rz_mem_byte_swap_4(void) {
	const ut8 buf_1[] = { 0xff };
	const ut8 buf_1s[] = { 0xff };
	const ut8 buf_3[] = { 0xff, 0x00, 0xfe };
	const ut8 buf_3s[] = { 0xff, 0x00, 0xfe };
	const ut8 buf_4[] = { 0x00, 0x01, 0x02, 0x03 };
	const ut8 buf_4s[] = { 0x03, 0x02, 0x01, 0x00 };
	const ut8 buf_5[] = { 0x00, 0x01, 0x02, 0x03, 0x04 };
	const ut8 buf_5s[] = { 0x03, 0x02, 0x01, 0x00, 0x04 };
	const ut8 buf_8[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
	const ut8 buf_8s[] = { 0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04 };
	const ut8 buf_9[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xff };
	const ut8 buf_9s[] = { 0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04, 0xff };

	// clang-format off
	const ut8 block_34[] = {
		0x00, 0x01, 0x02, 0x03,
		0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b,
		0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13,
		0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b,
		0x1c, 0x1d, 0x1e, 0x1f,
		0x55, 0x44
	};
	const ut8 block_34s[] = {
		0x03, 0x02, 0x01, 0x00,
		0x07, 0x06, 0x05, 0x04,
		0x0b, 0x0a, 0x09, 0x08,
		0x0f, 0x0e, 0x0d, 0x0c,
		0x13, 0x12, 0x11, 0x10,
		0x17, 0x16, 0x15, 0x14,
		0x1b, 0x1a, 0x19, 0x18,
		0x1f, 0x1e, 0x1d, 0x1c,
		0x55, 0x44
	};
	// clang-format on

	ut8 *test_out;

#define TEST(input, expected, msg) \
	test_out = rz_mem_swap_bytes_4(input, sizeof(input)); \
	mu_assert_notnull(test_out, "NULL check failed"); \
	mu_assert_memeq(test_out, expected, sizeof(expected), msg); \
	free(test_out);

	TEST(buf_1, buf_1s, "Swap failed.");
	TEST(buf_3, buf_3s, "Swap failed.");
	TEST(buf_4, buf_4s, "Swap failed.");
	TEST(buf_5, buf_5s, "Swap failed.");
	TEST(buf_8, buf_8s, "Swap failed.");
	TEST(buf_9, buf_9s, "Swap failed.");
	TEST(block_34, block_34s, "Swap failed.");

#undef TEST

	mu_end;
}

bool test_rz_mem_swap_bytes_unaligned(void) {
	const ut8 expected_2[] = { 0, 2, 1, 4, 3, 6, 5, 8, 7, 10, 9, 12, 11, 14, 13, 15 };
	const ut8 expected_4[] = { 0, 4, 3, 2, 1, 8, 7, 6, 5, 12, 11, 10, 9, 13, 14, 15 };
	ut64 aligned[4];
	for (size_t offset = 0; offset < sizeof(ut64); offset++) {
		ut8 *buf = (ut8 *)aligned + offset;
		for (size_t i = 0; i < 16; i++) {
			buf[i] = i;
		}
		mu_assert_ptreq(rz_mem_swap_bytes_2_inplace(buf + 1, 15), buf + 1, "swap 2 result");
		mu_assert_memeq(buf, expected_2, 16, "swap 2 bytes");
		for (size_t i = 0; i < 16; i++) {
			buf[i] = i;
		}
		mu_assert_ptreq(rz_mem_swap_bytes_4_inplace(buf + 1, 15), buf + 1, "swap 4 result");
		mu_assert_memeq(buf, expected_4, 16, "swap 4 bytes");
	}
	mu_end;
}

bool test_rz_mem_mem(void) {
	const ut8 haystack[] = { 0, 1, 0, 0, 0, 1, 0, 0 };
	const ut8 zeros[] = { 0, 0 };
	const ut8 one[] = { 1 };
	mu_assert_ptreq(rz_mem_mem(haystack, 8, zeros, 2), haystack + 2, "first match");
	mu_assert_ptreq(rz_mem_mem(haystack, 8, haystack, 8), haystack, "whole haystack");
	mu_assert_null(rz_mem_mem(haystack, 1, zeros, 2), "needle larger than haystack");
	mu_assert_null(rz_mem_mem(haystack, 8, zeros, 0), "empty needle");
	mu_assert_null(rz_mem_mem(haystack, -1, zeros, 2), "negative size");

	mu_assert_ptreq(rz_mem_mem_aligned(haystack + 1, 7, zeros, 2, 2), haystack + 3, "aligned match");
	mu_assert_ptreq(rz_mem_mem_aligned(haystack, 8, zeros, 2, 4), NULL, "only unaligned matches");
	mu_assert_ptreq(rz_mem_mem_aligned(haystack, 8, zeros, 2, 0), haystack + 2, "alignment 0 is 1");
	mu_assert_ptreq(rz_mem_mem_aligned(haystack + 4, 4, zeros, 2, 2), haystack + 6, "match at the end");
	mu_assert_ptreq(rz_mem_mem_aligned(haystack, 6, one, 1, 5), haystack + 5, "last byte");
	mu_assert_null(rz_mem_mem_aligned(haystack, 8, one, 1, INT_MAX), "huge alignment");
	mu_assert_null(rz_mem_mem_aligned(haystack, 1, zeros, 2, 2), "needle larger than haystack");
	mu_end;
}

bool test_rz_mem_copyloop(void) {
	const ut8 pattern[] = { 1, 2, 3 };
	const ut8 expected[] = { 1, 2, 3, 1, 2, 3, 1, 9 };
	ut8 buf[] = { 9, 9, 9, 9, 9, 9, 9, 9 };
	rz_mem_copyloop(buf, pattern, 7, 0);
	rz_mem_copyloop(buf, pattern, 7, -1);
	rz_mem_copyloop(buf, pattern, 0, 3);
	rz_mem_copyloop(buf, pattern, -1, 3);
	mu_assert_eq(buf[0], 9, "nothing to copy");
	rz_mem_copyloop(buf, pattern, 7, 3);
	mu_assert_memeq(buf, expected, sizeof(buf), "repeated pattern");
	mu_end;
}

bool test_rz_mem_copybits(void) {
	const ut8 src[] = { 0xff, 0x00, 0xff };
	ut8 dst[] = { 0x00, 0xff, 0x00 };
	rz_mem_copybits(dst, src, -3);
	rz_mem_copybits(dst, src, -8);
	rz_mem_copybits(dst, src, 0);
	mu_assert_memeq(dst, ((const ut8[]){ 0x00, 0xff, 0x00 }), 3, "no bits");
	rz_mem_copybits(dst, src, 3);
	mu_assert_memeq(dst, ((const ut8[]){ 0xe0, 0xff, 0x00 }), 3, "part of a byte");
	rz_mem_copybits(dst, src, 17);
	mu_assert_memeq(dst, ((const ut8[]){ 0xff, 0x00, 0x80 }), 3, "whole bytes and 1 bit");

	memset(dst, 0, sizeof(dst));
	rz_mem_copybits_delta(dst, 3, src, 2, -1);
	rz_mem_copybits_delta(dst, -1, src, 2, 8);
	rz_mem_copybits_delta(dst, 3, src, -1, 8);
	mu_assert_memeq(dst, ((const ut8[]){ 0x00, 0x00, 0x00 }), 3, "invalid ranges");
	rz_mem_copybits_delta(dst, 3, src, 2, 16);
	mu_assert_memeq(dst, ((const ut8[]){ 0xf8, 0x01, 0x06 }), 3, "from bit 2 to bit 3");
	mu_end;
}

bool test_rz_mem_num(void) {
	ut8 buf[8];
	const int sizes[] = { 1, 2, 4, 8 };
	const ut64 value = 0x8877665544332211ULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		memset(buf, 0, sizeof(buf));
		mu_assert_eq(rz_mem_set_num(buf, sizes[i], value), true, "valid size");
		mu_assert_eq(buf[0], 0x11, "little endian");
		mu_assert_eq(rz_mem_get_num(buf, sizes[i]), value & rz_num_bitmask(sizes[i] * 8), "read back");
	}
	mu_assert_eq(rz_mem_set_num(buf, 3, 0), false, "invalid size");
	mu_assert_eq(rz_mem_get_num(buf, 3), 0, "invalid size");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_mem_align_padding);
	mu_run_test(test_rz_mem_align_byte);
	mu_run_test(test_rz_mem_ptr_alignment);
	mu_run_test(test_rz_mem_byte_swap_2);
	mu_run_test(test_rz_mem_byte_swap_4);
	mu_run_test(test_rz_mem_swap_bytes_unaligned);
	mu_run_test(test_rz_mem_mem);
	mu_run_test(test_rz_mem_copyloop);
	mu_run_test(test_rz_mem_copybits);
	mu_run_test(test_rz_mem_num);

	return tests_passed != tests_run;
}

mu_main(all_tests)
