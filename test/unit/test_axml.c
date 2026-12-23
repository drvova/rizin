// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_vector.h>
#include "minunit.h"

#define NO_INDEX UT32_MAX

#define CHUNK_STRING_POOL     0x0001
#define CHUNK_XML             0x0003
#define CHUNK_START_NAMESPACE 0x0100
#define CHUNK_END_NAMESPACE   0x0101
#define CHUNK_START_ELEMENT   0x0102
#define CHUNK_END_ELEMENT     0x0103
#define CHUNK_RESOURCE_MAP    0x0180

#define POOL_UTF8 0x100

#define VALUE_NULL      0x00
#define VALUE_REFERENCE 0x01
#define VALUE_STRING    0x03
#define VALUE_FLOAT     0x04
#define VALUE_DEC       0x10
#define VALUE_HEX       0x11
#define VALUE_BOOL      0x12

static void put8(RzVector *b, ut8 value) {
	rz_vector_push(b, &value);
}

static void put16(RzVector *b, ut16 value) {
	ut8 bytes[sizeof(value)];
	rz_write_le16(bytes, value);
	rz_vector_insert_range(b, rz_vector_len(b), bytes, sizeof(bytes));
}

static void put32(RzVector *b, ut32 value) {
	ut8 bytes[sizeof(value)];
	rz_write_le32(bytes, value);
	rz_vector_insert_range(b, rz_vector_len(b), bytes, sizeof(bytes));
}

static void set32(RzVector *b, ut64 offset, ut32 value) {
	rz_write_le32(rz_vector_index_ptr(b, offset), value);
}

// Returns the position of the chunk for chunk_end().
static ut64 chunk_begin(RzVector *b, ut16 type) {
	ut64 start = rz_vector_len(b);
	put16(b, type);
	put16(b, 0x10);
	put32(b, 0);
	return start;
}

static void chunk_end(RzVector *b, ut64 start) {
	set32(b, start + 4, rz_vector_len(b) - start);
}

static void put_string(RzVector *b, const char *string, bool utf8) {
	size_t length = strlen(string);
	for (int i = 0; i < (utf8 ? 2 : 1); i++) {
		if (utf8 && length > 0x7f) {
			put8(b, 0x80 | (length >> 8));
			put8(b, length & 0xff);
		} else if (utf8) {
			put8(b, length);
		} else if (length > 0x7fff) {
			put16(b, 0x8000 | (length >> 16));
			put16(b, length & 0xffff);
		} else {
			put16(b, length);
		}
	}
	for (size_t i = 0; i <= length; i++) {
		if (utf8) {
			put8(b, string[i]);
		} else {
			put16(b, (ut8)string[i]);
		}
	}
}

static void put_pool(RzVector *b, const char **strings, ut32 count, bool utf8) {
	ut64 start = chunk_begin(b, CHUNK_STRING_POOL);
	put32(b, count);
	put32(b, 0);
	put32(b, utf8 ? POOL_UTF8 : 0);
	put32(b, 0x1c + count * sizeof(ut32));
	put32(b, 0);
	ut64 offsets = rz_vector_len(b);
	for (ut32 i = 0; i < count; i++) {
		put32(b, 0);
	}
	ut64 data = rz_vector_len(b);
	for (ut32 i = 0; i < count; i++) {
		set32(b, offsets + i * sizeof(ut32), rz_vector_len(b) - data);
		put_string(b, strings[i], utf8);
	}
	while (rz_vector_len(b) % sizeof(ut32)) {
		put8(b, 0);
	}
	chunk_end(b, start);
}

static void put_namespace(RzVector *b, ut16 type, ut32 prefix, ut32 uri) {
	ut64 start = chunk_begin(b, type);
	put32(b, 1);
	put32(b, NO_INDEX);
	put32(b, prefix);
	put32(b, uri);
	chunk_end(b, start);
}

// The caller adds count attributes and ends the chunk.
static ut64 start_element(RzVector *b, ut32 name, ut16 count) {
	ut64 start = chunk_begin(b, CHUNK_START_ELEMENT);
	put32(b, 1);
	put32(b, NO_INDEX);
	put32(b, NO_INDEX);
	put32(b, name);
	put32(b, 0x140014);
	put16(b, count);
	put16(b, 0);
	put16(b, 0);
	put16(b, 0);
	return start;
}

static void put_attribute(RzVector *b, ut32 ns, ut32 name, ut8 type, ut32 value) {
	put32(b, ns);
	put32(b, name);
	put32(b, NO_INDEX);
	put16(b, 8);
	put8(b, 0);
	put8(b, type);
	put32(b, value);
}

static void put_end_element(RzVector *b, ut32 name) {
	ut64 start = chunk_begin(b, CHUNK_END_ELEMENT);
	put32(b, 1);
	put32(b, NO_INDEX);
	put32(b, NO_INDEX);
	put32(b, name);
	chunk_end(b, start);
}

static RzVector *document_new(void) {
	RzVector *b = rz_vector_new(sizeof(ut8), NULL, NULL);
	chunk_begin(b, CHUNK_XML);
	return b;
}

// Decodes an allocation of the exact size, so that ASAN finds reads after the end.
static char *document_decode(RzVector *b) {
	chunk_end(b, 0);
	size_t size = rz_vector_len(b);
	ut8 *bytes = rz_mem_dup(rz_vector_head(b), size);
	rz_vector_free(b);
	char *result = rz_axml_decode(bytes, size);
	free(bytes);
	return result;
}

#define mu_assert_document(b, expected, message) \
	do { \
		char *decoded_ = document_decode(b); \
		mu_assert_streq_free(decoded_, expected, message); \
	} while (0)

static void put_manifest(RzVector *b, bool utf8) {
	const char *strings[] = { "android", "http://schemas", "manifest", "package", "org.example", "" };
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), utf8);
	put_namespace(b, CHUNK_START_NAMESPACE, 0, 1);
	ut64 start = start_element(b, 2, 9);
	put_attribute(b, NO_INDEX, 3, VALUE_STRING, 4);
	put_attribute(b, 1, 3, VALUE_REFERENCE, 0x7f010203);
	put_attribute(b, NO_INDEX, 3, VALUE_FLOAT, 0x3fc00000);
	put_attribute(b, NO_INDEX, 3, VALUE_DEC, (ut32)-5);
	put_attribute(b, NO_INDEX, 3, VALUE_HEX, 0xdeadbeef);
	put_attribute(b, NO_INDEX, 3, VALUE_BOOL, 1);
	put_attribute(b, NO_INDEX, 3, VALUE_BOOL, 0);
	put_attribute(b, NO_INDEX, 3, VALUE_NULL, 0);
	put_attribute(b, NO_INDEX, 3, 0x77, 0);
	chunk_end(b, start);
	chunk_end(b, start_element(b, 3, 0));
	put_end_element(b, 3);
	put_end_element(b, 2);
	put_namespace(b, CHUNK_END_NAMESPACE, 0, 1);
}

#define MANIFEST \
	"<manifest xmlns:android=\"http://schemas\" package=\"org.example\" android:package=\"@0x7f010203\" " \
	"package=\"1.500000\" package=\"-5\" package=\"0xdeadbeef\" package=\"true\" package=\"false\" " \
	"package=\"\" package=\"null\">\n" \
	"\t<package>\n" \
	"\t</package>\n" \
	"</manifest>\n"

bool test_axml_decode(void) {
	RzVector *b = document_new();
	put_manifest(b, true);
	mu_assert_document(b, MANIFEST, "UTF-8 string pool");

	b = document_new();
	put_manifest(b, false);
	mu_assert_document(b, MANIFEST, "UTF-16 string pool");

	ut8 byte = 0;
	char *empty = rz_axml_decode(&byte, 0);
	mu_assert_streq_free(empty, "", "no data");
	mu_assert_document(document_new(), "", "no chunks");
	mu_end;
}

// Attributes whose name is empty are named by the resource map.
static RzVector *resource_document(bool utf8, ut32 resource, ut32 key) {
	const char *strings[] = { "", "", "a" };
	RzVector *b = document_new();
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), utf8);
	ut64 start = chunk_begin(b, CHUNK_RESOURCE_MAP);
	put32(b, resource);
	chunk_end(b, start);
	// Follows the map and looks like the resource "theme".
	start = rz_vector_len(b);
	put32(b, 0x01010000);
	put32(b, 0);
	chunk_end(b, start);
	start = start_element(b, 2, 1);
	put_attribute(b, NO_INDEX, key, VALUE_DEC, 7);
	chunk_end(b, start);
	put_end_element(b, 2);
	return b;
}

bool test_axml_resource_names(void) {
	mu_assert_document(resource_document(true, 0x01010003, 0), "<a name=\"7\">\n</a>\n", "known resource");
	mu_assert_document(resource_document(true, 0x01010000, 0), "<a theme=\"7\">\n</a>\n", "first resource");
	mu_assert_document(resource_document(true, 0x0100ffff, 0), "<a null=\"7\">\n</a>\n", "before the first resource");
	mu_assert_document(resource_document(true, 0x7f010000, 0), "<a null=\"7\">\n</a>\n", "after the last resource");
	mu_assert_document(resource_document(true, 0x01010003, 1), "<a null=\"7\">\n</a>\n", "index after the resource map");
	mu_assert_document(resource_document(false, 0x01010003, 0), "<a name=\"7\">\n</a>\n", "empty UTF-16 name");
	mu_end;
}

static RzVector *single_string_document(const char *string, bool utf8) {
	RzVector *b = document_new();
	put_pool(b, &string, 1, utf8);
	chunk_end(b, start_element(b, 0, 0));
	put_end_element(b, 0);
	return b;
}

bool test_axml_long_strings(void) {
	const size_t lengths[] = { 0x7f, 0x80, 0x1234, 0x7fff, 0x8000, 0x8001, 0x12345 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(lengths); i++) {
		size_t length = lengths[i];
		char *string = malloc(length + 1);
		memset(string, 'x', length);
		string[length] = '\0';
		char *expected = rz_str_newf("<%s>\n</%s>\n", string, string);
		if (length <= 0x7fff) {
			mu_assert_document(single_string_document(string, true), expected, "UTF-8 string");
		}
		mu_assert_document(single_string_document(string, false), expected, "UTF-16 string");
		free(expected);
		free(string);
	}
	mu_end;
}

// The chunk of a string pool may be larger than 64 KiB.
bool test_axml_large_pool(void) {
	const ut32 count = 0x5000;
	const char **strings = RZ_NEWS(const char *, count);
	for (ut32 i = 0; i < count; i++) {
		strings[i] = "x";
	}
	strings[count - 1] = "last";
	RzVector *b = document_new();
	put_pool(b, strings, count, true);
	free(strings);
	chunk_end(b, start_element(b, count - 1, 0));
	put_end_element(b, count - 1);
	mu_assert_document(b, "<last>\n</last>\n", "string at the end of a large pool");
	mu_end;
}

bool test_axml_malformed(void) {
	const char *strings[] = { "a", "b" };
	const ut32 invalid_sizes[] = { 0, 1, 7 };
	const ut16 types[] = { CHUNK_STRING_POOL, CHUNK_START_NAMESPACE, CHUNK_END_NAMESPACE,
		CHUNK_START_ELEMENT, CHUNK_END_ELEMENT, CHUNK_RESOURCE_MAP, 0x7777 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		for (size_t j = 0; j < RZ_ARRAY_SIZE(invalid_sizes); j++) {
			RzVector *b = document_new();
			put_pool(b, strings, RZ_ARRAY_SIZE(strings), true);
			chunk_end(b, start_element(b, 0, 0));
			ut64 start = chunk_begin(b, types[i]);
			for (size_t k = 0; k < 16; k++) {
				put32(b, 0);
			}
			set32(b, start + 4, invalid_sizes[j]);
			mu_assert_null(document_decode(b), "chunk smaller than its header");
		}
	}

	// The strings after the declared count and after the chunk do not exist.
	// The zero bytes of the empty strings would be a valid offset.
	const char *empty_strings[] = { "", "" };
	RzVector *b = document_new();
	put_pool(b, empty_strings, RZ_ARRAY_SIZE(empty_strings), true);
	chunk_end(b, start_element(b, 2, 0));
	mu_assert_document(b, "<(null)>\n", "index equal to the string count");

	b = document_new();
	ut64 pool = rz_vector_len(b);
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), true);
	set32(b, pool + 8, UT32_MAX);
	chunk_end(b, start_element(b, 1, 0));
	chunk_end(b, start_element(b, 0x100, 0));
	mu_assert_document(b, "<b>\n\t<(null)>\n", "string count larger than the pool");

	b = document_new();
	pool = chunk_begin(b, CHUNK_STRING_POOL);
	put32(b, 2);
	chunk_end(b, pool);
	chunk_end(b, start_element(b, 1, 0));
	mu_assert_null(document_decode(b), "truncated string pool");

	b = document_new();
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), true);
	put_pool(b, strings, 1, true);
	put_namespace(b, CHUNK_START_NAMESPACE, 0, 1);
	put_namespace(b, CHUNK_START_NAMESPACE, 0, 1);
	ut64 start = chunk_begin(b, CHUNK_START_ELEMENT);
	put32(b, 0);
	chunk_end(b, start);
	put_namespace(b, CHUNK_END_NAMESPACE, 0, 1);
	mu_assert_null(document_decode(b), "truncated element");

	b = document_new();
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), true);
	start = start_element(b, 0, 2);
	put_attribute(b, NO_INDEX, 1, VALUE_DEC, 7);
	chunk_end(b, start);
	put_namespace(b, CHUNK_END_NAMESPACE, 0, 1);
	mu_assert_null(document_decode(b), "more attributes than the element has");

	b = document_new();
	chunk_end(b, start_element(b, 0, 0));
	put_namespace(b, CHUNK_END_NAMESPACE, 0, 1);
	mu_assert_null(document_decode(b), "element without a string pool");

	b = document_new();
	put_pool(b, strings, RZ_ARRAY_SIZE(strings), true);
	put_end_element(b, 0);
	mu_assert_null(document_decode(b), "end without a start");
	mu_end;
}

int all_tests() {
	mu_run_test(test_axml_decode);
	mu_run_test(test_axml_resource_names);
	mu_run_test(test_axml_long_strings);
	mu_run_test(test_axml_large_pool);
	mu_run_test(test_axml_malformed);
	return tests_passed != tests_run;
}

mu_main(all_tests)
