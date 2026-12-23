// SPDX-FileCopyrightText: 2026 Jagath-P <jagathp0210@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static bool test_structured_data_map_add_null(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");

	mu_assert_true(rz_structured_data_map_add_null(sd, "foo"), "add_null succeeds");

	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "json generated");
	mu_assert_streq(json, "{\"foo\":null}", "json null value");
	free(json);

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml generated");
	mu_assert_streq(yaml, "foo: null\n", "yaml null value");
	free(yaml);

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_array_add_null(void) {
	RzStructuredData *sd = rz_structured_data_new_array();
	mu_assert_notnull(sd, "array created");

	mu_assert_true(rz_structured_data_array_add_null(sd), "add_null succeeds");

	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "json generated");
	mu_assert_streq(json, "[null]", "json null value");
	free(json);

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml generated");
	mu_assert_streq(yaml, "- null\n", "yaml null value");
	free(yaml);

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_map_add_null_duplicate_key(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");

	mu_assert_true(rz_structured_data_map_add_null(sd, "dup"), "first add succeeds");
	mu_assert_false(rz_structured_data_map_add_null(sd, "dup"), "duplicate key rejected");

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_double(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");
	rz_structured_data_map_add_double(sd, "tenth", 0.1);
	rz_structured_data_map_add_double(sd, "tiny", 1e-9);
	rz_structured_data_map_add_double(sd, "one", 1.0);
	RzStructuredData *arr = rz_structured_data_map_add_array(sd, "special");
	mu_assert_notnull(arr, "array created");
	rz_structured_data_array_add_double(arr, -0.0);
	rz_structured_data_array_add_double(arr, F64_NAN);
	rz_structured_data_array_add_double(arr, F64_PINF);
	rz_structured_data_array_add_double(arr, F64_NINF);

	char *json = rz_structured_data_to_json(sd);
	mu_assert_streq_free(json, "{\"tenth\":0.1,\"tiny\":1.0e-09,\"one\":1.0,\"special\":[-0.0,\"NaN\",\"Infinity\",\"-Infinity\"]}", "json doubles");

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_streq_free(yaml, "tenth: 0.1\ntiny: 1.0e-09\none: 1.0\nspecial:\n  - -0.0\n  - .nan\n  - .inf\n  - -.inf\n", "yaml doubles");

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_float(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");
	rz_structured_data_map_add_float(sd, "tenth", 0.1f);
	rz_structured_data_map_add_double(sd, "widened", 0.1f);
	RzStructuredData *arr = rz_structured_data_map_add_array(sd, "list");
	mu_assert_notnull(arr, "array created");
	rz_structured_data_array_add_float(arr, 1e-9f);
	rz_structured_data_array_add_float(arr, F32_NAN);
	rz_structured_data_array_add_float(arr, F32_NINF);

	char *json = rz_structured_data_to_json(sd);
	mu_assert_streq_free(json, "{\"tenth\":0.1,\"widened\":0.10000000149011612,\"list\":[1.0e-09,\"NaN\",\"-Infinity\"]}", "json floats");

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_streq_free(yaml, "tenth: 0.1\nwidened: 0.10000000149011612\nlist:\n  - 1.0e-09\n  - .nan\n  - -.inf\n", "yaml floats");

	rz_structured_data_free(sd);
	mu_end;
}

static void nop_new_struct(void *user, RzStructuredDataBlock block, size_t n_elems) {
}

static void nop_end_struct(void *user) {
}

static void nop_key(void *user, const char *key) {
}

static void collect_double(void *user, double d) {
	*(double *)user = d;
}

static bool test_structured_data_float_without_val_float(void) {
	// An iterator written before val_float existed
	const RzStructuredDataIterator it = {
		.new_struct = nop_new_struct,
		.end_struct = nop_end_struct,
		.key = nop_key,
		.val_double = collect_double,
	};
	RzStructuredData *sd = rz_structured_data_new_array();
	mu_assert_notnull(sd, "array created");
	rz_structured_data_array_add_float(sd, 0.1f);
	double got = 0.0;
	rz_structured_data_iterate(sd, &it, &got);
	mu_assert_true(got == (double)0.1f, "val_double gets the float widened");
	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_yaml_nested_arrays(void) {
	RzStructuredData *sd = rz_structured_data_new_array();
	mu_assert_notnull(sd, "array created");
	RzStructuredData *map = rz_structured_data_array_add_map(sd);
	rz_structured_data_map_add_unsigned(map, "a", 1, false);
	rz_structured_data_map_add_unsigned(map, "b", 2, true);
	RzStructuredData *arr = rz_structured_data_array_add_array(sd);
	rz_structured_data_array_add_signed(arr, -1);
	rz_structured_data_array_add_boolean(arr, true);
	RzStructuredData *inner = rz_structured_data_array_add_array(arr);
	rz_structured_data_array_add_string(inner, "x\ny");
	rz_structured_data_array_add_null(inner);
	rz_structured_data_array_add_array(sd);
	rz_structured_data_array_add_map(sd);

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_streq_free(yaml,
		"- a: 1\n"
		"  b: 0x2\n"
		"- - -1\n"
		"  - true\n"
		"  - - |\n"
		"      x\n"
		"      y\n"
		"    - null\n"
		"- []\n"
		"- {}\n",
		"yaml nested arrays");

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_yaml_multiline(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");
	rz_structured_data_map_add_string(sd, "single", "a\n");
	rz_structured_data_map_add_string(sd, "blank", "a\n\n \n");
	rz_structured_data_map_add_string(sd, "multi", "a\n\n b\n");

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_streq_free(yaml,
		"single: \"a\\n\"\n"
		"blank: \"a\\n\\n \\n\"\n"
		"multi: |\n"
		"  a\n"
		"  \n"
		"   b\n",
		"yaml strings with new lines");

	rz_structured_data_free(sd);
	mu_end;
}

static RzStructuredData *nested_arrays(size_t depth) {
	RzStructuredData *sd = rz_structured_data_new_array();
	RzStructuredData *arr = sd;
	for (size_t i = 1; i < depth; i++) {
		arr = rz_structured_data_array_add_array(arr);
	}
	rz_structured_data_array_add_null(arr);
	return sd;
}

static bool test_structured_data_depth_limit(void) {
	RzStructuredData *sd = nested_arrays(RZ_PRINT_JSON_DEPTH_LIMIT);
	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "json at the limit");
	free(json);
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml at the limit");
	mu_assert_eq(strlen(yaml), 2 * RZ_PRINT_JSON_DEPTH_LIMIT + strlen("null\n"), "yaml length");
	free(yaml);
	rz_structured_data_free(sd);

	sd = nested_arrays(RZ_PRINT_JSON_DEPTH_LIMIT + 1);
	mu_assert_null(rz_structured_data_to_json(sd), "json above the limit");
	mu_assert_null(rz_structured_data_to_yaml(sd), "yaml above the limit");
	rz_structured_data_free(sd);

	sd = nested_arrays(8 * RZ_PRINT_JSON_DEPTH_LIMIT);
	mu_assert_null(rz_structured_data_to_yaml(sd), "yaml far above the limit");
	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_bytes(void) {
	const ut8 bytes[18] = "0123456789abcde\x7f\x00~";
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");
	mu_assert_true(rz_structured_data_map_add_bytes(sd, "hex", bytes, 3, RZ_STRUCTURED_DATA_FORMAT_DEFAULT), "hex");
	mu_assert_true(rz_structured_data_map_add_bytes(sd, "colon", bytes, 3, RZ_STRUCTURED_DATA_FORMAT_COLON), "colon");
	mu_assert_true(rz_structured_data_map_add_bytes(sd, "empty", bytes, 0, RZ_STRUCTURED_DATA_FORMAT_COLON), "empty");
	mu_assert_true(rz_structured_data_map_add_bytes(sd, "dump", bytes, sizeof(bytes), RZ_STRUCTURED_DATA_FORMAT_HEXDUMP), "hexdump");
	mu_assert_false(rz_structured_data_map_add_bytes(sd, "invalid", bytes, 3, RZ_STRUCTURED_DATA_FORMAT_ENUM_MAX), "invalid format");
#if SIZE_MAX > UT32_MAX
	// Must not be truncated to a length of 2.
	mu_assert_false(rz_structured_data_map_add_bytes(sd, "long", bytes, (size_t)UT32_MAX + 3, RZ_STRUCTURED_DATA_FORMAT_DEFAULT), "too long");
#endif

	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_streq_free(yaml,
		"hex: \"303132\"\n"
		"colon: \"30:31:32\"\n"
		"empty: \"\"\n"
		"dump: |\n"
		"  30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 7f |0123456789abcde.|\n"
		"  00 7e                                           |.~              |\n",
		"yaml bytes");

	rz_structured_data_free(sd);
	mu_end;
}

static bool test_structured_data_iterator_layout(void) {
	mu_assert_eq(sizeof(RzStructuredDataIterator), 10 * sizeof(void *), "size");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, new_struct), 0 * sizeof(void *), "new_struct");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, end_struct), 1 * sizeof(void *), "end_struct");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, key), 2 * sizeof(void *), "key");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_unsigned), 3 * sizeof(void *), "val_unsigned");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_signed), 4 * sizeof(void *), "val_signed");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_double), 5 * sizeof(void *), "val_double");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_bool), 6 * sizeof(void *), "val_bool");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_string), 7 * sizeof(void *), "val_string");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_null), 8 * sizeof(void *), "val_null");
	mu_assert_eq(rz_offsetof(RzStructuredDataIterator, val_float), 9 * sizeof(void *), "val_float");
	mu_end;
}

static bool test_structured_data_invalid_keys(void) {
	RzStructuredData *sd = rz_structured_data_new_map();
	mu_assert_notnull(sd, "map created");
	mu_assert_null(rz_structured_data_map_add_map(sd, ""), "map with empty key");
	mu_assert_null(rz_structured_data_map_add_array(sd, ""), "array with empty key");
	mu_assert_false(rz_structured_data_map_add(sd, "", rz_structured_data_new_map()), "child with empty key");
	RzStructuredData *child = rz_structured_data_new_array();
	rz_structured_data_array_add_string_n(child, "abc", 2);
	rz_structured_data_array_add_string_n(child, "abc", 9);
	mu_assert_true(rz_structured_data_map_add(sd, "z", child), "child");
	mu_assert_true(rz_structured_data_map_add_boolean(sd, "a", false), "boolean");
	mu_assert_false(rz_structured_data_map_add(sd, "z", rz_structured_data_new_map()), "duplicate child");

	PJ *pj = pj_new();
	pj_a(pj);
	rz_structured_data_to_pj(sd, pj);
	pj_end(pj);
	char *json = pj_drain(pj);
	mu_assert_streq_free(json, "[{\"z\":[\"ab\",\"abc\"],\"a\":false}]", "json keeps the order of the keys");

	rz_structured_data_free(sd);
	mu_end;
}

static bool all_tests() {
	mu_run_test(test_structured_data_map_add_null);
	mu_run_test(test_structured_data_array_add_null);
	mu_run_test(test_structured_data_map_add_null_duplicate_key);
	mu_run_test(test_structured_data_double);
	mu_run_test(test_structured_data_float);
	mu_run_test(test_structured_data_float_without_val_float);
	mu_run_test(test_structured_data_yaml_nested_arrays);
	mu_run_test(test_structured_data_yaml_multiline);
	mu_run_test(test_structured_data_depth_limit);
	mu_run_test(test_structured_data_bytes);
	mu_run_test(test_structured_data_iterator_layout);
	mu_run_test(test_structured_data_invalid_keys);
	return tests_passed != tests_run;
}

mu_main(all_tests)
