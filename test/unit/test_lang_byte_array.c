// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_util/rz_lang_byte_array.h>
#include <rz_util/rz_print.h>
#include "minunit.h"

// The first 16 bytes fill a line in most languages.
static const ut8 bytes[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x7f, 0x80, 0xff
};

static bool check(RzLangByteArrayType type, size_t size, const char *expected) {
	// An exact copy on the heap to notice reads beyond the end.
	ut8 *input = rz_mem_dup(bytes + sizeof(bytes) - size, size);
	mu_assert_notnull(input, "allocation");
	char *actual = rz_lang_byte_array(input, size, type);
	free(input);
	mu_assert_streq_free(actual, expected, "byte array");
	return true;
}

static bool test_rz_lang_byte_array_scripts(void) {
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_RIZIN, 17, "wx 000102030405060708090a0b0c0d7f80 ; sd +16\nwx ff ; sd -17"), "rizin");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_RIZIN, 2, "wx 80ff"), "rizin, one line");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_BASH, 17, "printf \"\\000\\001\\002\\003\\004\\005\\006\\007\\010\\011\\012\\013\\014\\015\\177\\200\" > data.bin\n"
							  "printf \"\\377\" >> data.bin"),
		"bash");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_PYTHON, 17, "byteArray = b'\\x00\\x01\\x02\\x03\\x04\\x05\\x06\\x07\\x08\\x09\\x0a\\x0b\\x0c\\x0d\\x7f\\x80'\n"
							    "byteArray += b'\\xff'"),
		"python");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_JSON, 3, "[127,128,255]"), "json");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_YARA, 3, "$byteArray = {\n  7f 80 ff\n};"), "yara");
	mu_end;
}

static bool test_rz_lang_byte_array_nodejs(void) {
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_NODEJS, 1, "var byteArray = new Buffer('/w==', 'base64');"), "1 byte");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_NODEJS, 2, "var byteArray = new Buffer('gP8=', 'base64');"), "2 bytes");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_NODEJS, 3, "var byteArray = new Buffer('f4D/', 'base64');"), "3 bytes");
	mu_end;
}

static bool test_rz_lang_byte_array_compiled(void) {
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_ASM, 17, "byte_array:\n"
							 ".byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x7f, 0x80\n"
							 ".byte 0xff\n"
							 ".equ byte_array_len, 17"),
		"asm");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_GOLANG, 17, "byteArray := []byte{\n"
							    "  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x7f, 0x80,\n"
							    "  0xff,\n}"),
		"golang");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_JAVA, 3, "byte[] byteArray = new byte[] {\n   127, -128,   -1,\n};"), "java");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_KOTLIN, 3, "val byteArray = byteArrayOf(\n   127, -128,   -1,\n);"), "kotlin");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_OBJECTIVE_C, 2, "NSData *byteArray = [[NSData alloc] initWithBytes:{\n  0x80, 0xff\n}];"), "objective c");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_RUST, 2, "let _: [u8; 2] = [\n  0x80, 0xff\n];"), "rust");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_SWIFT, 2, "let byteArray : [UInt8] = [\n  0x80, 0xff\n];"), "swift");
	mu_end;
}

static bool test_rz_lang_byte_array_c_cpp(void) {
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_BYTES, 3, "#define ARRAY_SIZE 3\nconst uint8_t array[ARRAY_SIZE] = {\n  0x7f, 0x80, 0xff\n};"), "bytes");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_HALFWORDS_BE, 5, "#define ARRAY_SIZE 2\nconst uint16_t array[ARRAY_SIZE] = {\n  0x0c0d, 0x7f80\n};"), "halfwords, big endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_HALFWORDS_LE, 5, "#define ARRAY_SIZE 2\nconst uint16_t array[ARRAY_SIZE] = {\n  0x0d0c, 0x807f\n};"), "halfwords, little endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_WORDS_BE, 4, "#define ARRAY_SIZE 1\nconst uint32_t array[ARRAY_SIZE] = {\n  0x0d7f80ffu\n};"), "words, big endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_WORDS_LE, 4, "#define ARRAY_SIZE 1\nconst uint32_t array[ARRAY_SIZE] = {\n  0xff807f0du\n};"), "words, little endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_DOUBLEWORDS_BE, 8, "#define ARRAY_SIZE 1\nconst uint64_t array[ARRAY_SIZE] = {\n  0x090a0b0c0d7f80ffull\n};"), "doublewords, big endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_DOUBLEWORDS_LE, 8, "#define ARRAY_SIZE 1\nconst uint64_t array[ARRAY_SIZE] = {\n  0xff807f0d0c0b0a09ull\n};"), "doublewords, little endian");
	mu_assert_true(check(RZ_LANG_BYTE_ARRAY_C_CPP_DOUBLEWORDS_LE, 7, "// Warning: the number of available bytes is less than 8"), "too short");
	mu_end;
}

static bool test_rz_lang_byte_array_invalid(void) {
	mu_assert_streq_free(rz_lang_byte_array(bytes, 0, RZ_LANG_BYTE_ARRAY_JSON), "", "no bytes");
	mu_assert_null(rz_lang_byte_array(bytes, 1, RZ_LANG_BYTE_ARRAY_YARA + 1), "unknown type");
	mu_end;
}

static bool always_interrupted(void) {
	return true;
}

// Every array keeps the first element and is closed.
static bool test_rz_lang_byte_array_interrupted(void) {
	static const struct {
		RzLangByteArrayType type;
		const char *expected;
	} arrays[] = {
		{ RZ_LANG_BYTE_ARRAY_RIZIN, "wx 00" },
		{ RZ_LANG_BYTE_ARRAY_ASM, "byte_array:\n.byte 0x00\n.equ byte_array_len, 1" },
		{ RZ_LANG_BYTE_ARRAY_BASH, "printf \"\\000\" > data.bin" },
		{ RZ_LANG_BYTE_ARRAY_C_CPP_BYTES, "#define ARRAY_SIZE 17\nconst uint8_t array[ARRAY_SIZE] = {\n  0x00\n};" },
		{ RZ_LANG_BYTE_ARRAY_C_CPP_HALFWORDS_LE, "#define ARRAY_SIZE 8\nconst uint16_t array[ARRAY_SIZE] = {\n  0x0100\n};" },
		{ RZ_LANG_BYTE_ARRAY_C_CPP_WORDS_BE, "#define ARRAY_SIZE 4\nconst uint32_t array[ARRAY_SIZE] = {\n  0x00010203u\n};" },
		{ RZ_LANG_BYTE_ARRAY_C_CPP_DOUBLEWORDS_BE, "#define ARRAY_SIZE 2\nconst uint64_t array[ARRAY_SIZE] = {\n  0x0001020304050607ull\n};" },
		{ RZ_LANG_BYTE_ARRAY_GOLANG, "byteArray := []byte{\n  0x00,\n}" },
		{ RZ_LANG_BYTE_ARRAY_JAVA, "byte[] byteArray = new byte[] {\n     0,\n};" },
		{ RZ_LANG_BYTE_ARRAY_JSON, "[0]" },
		{ RZ_LANG_BYTE_ARRAY_KOTLIN, "val byteArray = byteArrayOf(\n     0,\n);" },
		{ RZ_LANG_BYTE_ARRAY_OBJECTIVE_C, "NSData *byteArray = [[NSData alloc] initWithBytes:{\n  0x00\n}];" },
		{ RZ_LANG_BYTE_ARRAY_PYTHON, "byteArray = b'\\x00'" },
		{ RZ_LANG_BYTE_ARRAY_RUST, "let _: [u8; 17] = [\n  0x00\n];" },
		{ RZ_LANG_BYTE_ARRAY_SWIFT, "let byteArray : [UInt8] = [\n  0x00\n];" },
		{ RZ_LANG_BYTE_ARRAY_YARA, "$byteArray = {\n  00\n};" },
	};
	rz_print_set_is_interrupted_cb(always_interrupted);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arrays); i++) {
		mu_assert_true(check(arrays[i].type, 17, arrays[i].expected), "interrupted array");
	}
	RzStrStringifyOpt option = { .buffer = bytes, .length = sizeof(bytes), .encoding = RZ_STRING_ENC_8BIT, .urlencode = true };
	char *str = rz_str_stringify_raw_buffer(&option, NULL);
	rz_print_set_is_interrupted_cb(NULL);
	mu_assert_streq_free(str, "", "interrupted string");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_lang_byte_array_scripts);
	mu_run_test(test_rz_lang_byte_array_nodejs);
	mu_run_test(test_rz_lang_byte_array_compiled);
	mu_run_test(test_rz_lang_byte_array_c_cpp);
	mu_run_test(test_rz_lang_byte_array_invalid);
	mu_run_test(test_rz_lang_byte_array_interrupted);
	return tests_passed != tests_run;
}

mu_main(all_tests)
