// SPDX-FileCopyrightText: 2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_io.h>
#include <stdlib.h>
#include "minunit.h"

bool test_uleb128_small(void) {
	int len;
	ut8 *data = rz_uleb128_encode(0xbeef, &len);
	mu_assert_eq(len, 3, "uleb128 encoded should be 3 bytes");
	mu_assert_memeq(data, (ut8 *)"\xef\xfd\x02", 3, "right bytes");

	ut64 val;
	rz_uleb128(data, len, &val, NULL);
	mu_assert_eq(val, 0xbeef, "uleb128 decoded");

	rz_uleb128_decode(data, &len, &val);
	mu_assert_eq(val, 0xbeef, "uleb128 decoded");
	free(data);

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xef\xfd\x02", 3);
	int r = rz_buf_uleb128(b, &val);
	mu_assert_eq(r, 3, "buf_uleb128 decode worked");
	mu_assert_eq(val, 0xbeef, "buf_uleb128 right val");
	rz_buf_free(b);
	mu_end;
}

bool test_sleb128_small(void) {
	st64 val;
	const ut8 *data = (const ut8 *)"\xd3\xc2\x7c";
	val = rz_sleb128(&data, data + 3);
	mu_assert_eq(val, -0xdead, "sleb128 decoded");

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xd3\xc2\x7c", 3);
	int r = rz_buf_sleb128(b, &val);
	mu_assert_eq(r, 3, "buf_sleb128 decode worked");
	mu_assert_eq(val, -0xdead, "buf_sleb128 right val");
	rz_buf_free(b);

	mu_end;
}

bool test_uleb128_big(void) {
	int len;
	ut8 *data = rz_uleb128_encode(9019283812387, &len);
	mu_assert_eq(len, 7, "uleb128 encoded should be 7 bytes");
	mu_assert_memeq(data, (ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7, "right bytes");

	ut64 val;
	rz_uleb128(data, len, &val, NULL);
	mu_assert_eq(val, 9019283812387, "uleb128 decoded");

	rz_uleb128_decode(data, &len, &val);
	mu_assert_eq(val, 9019283812387, "uleb128 decoded");
	free(data);

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7);
	int r = rz_buf_uleb128(b, &val);
	mu_assert_eq(r, 7, "buf_uleb128 decode worked");
	mu_assert_eq(val, 9019283812387, "buf_uleb128 right val");
	rz_buf_free(b);
	mu_end;
}

bool test_sleb128_big(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d";
	val = rz_sleb128(&data, data + 7);
	mu_assert_eq(val, -9019283812387, "sleb128 decoded");

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d", 7);
	int r = rz_buf_sleb128(b, &val);
	mu_assert_eq(r, 7, "buf_sleb128 decode worked");
	mu_assert_eq(val, -9019283812387, "buf_sleb128 right val");
	rz_buf_free(b);

	mu_end;
}

bool test_leb128_correctness(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xc5\x00";
	const ut8 *buf = rz_leb128(data, 2, &val);
	mu_assert_eq(val, 69, "leb128 decoded");
	mu_assert_ptreq(buf, data + 2, "leb128 decoded");
	mu_end;
}

bool test_sleb128_min(void) {
	const ut8 bytes[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f };
	const ut8 *data = bytes;
	mu_assert_eq(rz_sleb128(&data, bytes + sizeof(bytes)), ST64_MIN, "sleb128 decoded");
	mu_assert_ptreq(data, bytes + sizeof(bytes), "sleb128 consumed");
	st64 val;
	mu_assert_ptreq(rz_leb128(bytes, sizeof(bytes), &val), bytes + sizeof(bytes), "leb128 consumed");
	mu_assert_eq(val, ST64_MIN, "leb128 decoded");
	mu_end;
}

bool test_uleb128_malformed(void) {
	const ut8 bytes[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 };
	const char *error = NULL;
	ut64 val;
	mu_assert_ptreq(rz_uleb128(bytes, 2, &val, &error), bytes + 2, "truncated consumed");
	mu_assert_streq_free((char *)error, "malformed uleb128\n", "truncated error");
	error = NULL;
	mu_assert_ptreq(rz_uleb128(bytes, sizeof(bytes), &val, &error), bytes + 11, "too long consumed");
	mu_assert_notnull(error, "too long error");
	free((char *)error);
	mu_assert_null(rz_uleb128(bytes, -1, &val, NULL), "negative length");
	mu_end;
}

bool test_strict_readers(void) {
	const ut8 minus_one[] = { 0xff, 0xff, 0xff, 0xff, 0x7f };
	const ut8 bad_sign[] = { 0xff, 0xff, 0xff, 0xff, 0x4f };
	st32 s32 = 42;
	mu_assert_eq(read_i32_leb128(bad_sign, bad_sign + 5, &s32), 0, "bad sign extension");
	mu_assert_eq(s32, 42, "output untouched on failure");
	mu_assert_eq(read_i32_leb128(minus_one, minus_one + 5, &s32), 5, "i32 length");
	mu_assert_eq(s32, -1, "i32 value");
	mu_assert_eq(read_i32_leb128(minus_one + 4, minus_one + 5, &s32), 1, "short i32 length");
	mu_assert_eq(s32, -1, "short i32 value");

	ut32 u32 = 42;
	mu_assert_eq(read_u32_leb128(minus_one, minus_one + 5, &u32), 5, "u32 length");
	mu_assert_eq(u32, UT32_MAX, "u32 value ignores excess bits");
	mu_assert_eq(read_u32_leb128(minus_one, minus_one + 4, &u32), 0, "truncated u32");
	mu_assert_eq(u32, 0, "u32 cleared on failure");

	const ut8 min64[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f };
	st64 s64;
	mu_assert_eq(read_i64_leb128(min64, min64 + sizeof(min64), &s64), 10, "i64 length");
	mu_assert_eq(s64, ST64_MIN, "i64 value");
	mu_end;
}

int all_tests() {
	mu_run_test(test_uleb128_small);
	mu_run_test(test_sleb128_small);
	mu_run_test(test_uleb128_big);
	mu_run_test(test_sleb128_big);
	mu_run_test(test_leb128_correctness);
	mu_run_test(test_sleb128_min);
	mu_run_test(test_uleb128_malformed);
	mu_run_test(test_strict_readers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
