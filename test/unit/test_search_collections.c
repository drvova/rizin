// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include <rz_search.h>
#include <rz_util.h>
#include <rz_util/rz_str_search.h>
#include "../../librz/search/search_internal.h"
#include "minunit.h"

#if __UNIX__
#include <unistd.h>
#endif

/**
 * \brief Calls the find callback of the collection with a copy of the data, which ends with the heap block.
 * \return The hits in the order in which they were found, or NULL if the search failed.
 */
static RzList /*<RzSearchHit *>*/ *find(RzSearchCollection *col, const ut8 *data, size_t size, ut64 address, size_t alignment, bool overlap, size_t *n_hits) {
	RzSearchFindOpt fopt = { .match_overlap = overlap, .alignment = alignment };
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzThreadQueue *queue = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, NULL);
	*n_hits = 0;
	bool ok = ((RzSearchFindBytesCallback)col->find)(&fopt, col->user, address, buf, queue, n_hits);
	RzList *hits = rz_th_queue_pop_all(queue);
	rz_th_queue_free(queue);
	rz_buf_free(buf);
	if (!ok) {
		rz_list_free(hits);
		return NULL;
	}
	return hits;
}

static void free_hits(RzList /*<RzSearchHit *>*/ *hits) {
	RzListIter *it;
	RzSearchHit *hit;
	rz_list_foreach (hits, it, hit) {
		if (hit->detail) {
			if (hit->detail->type == RZ_SEARCH_HIT_DETAIL_STRING || hit->detail->type == RZ_SEARCH_HIT_DETAIL_BYTES) {
				free(hit->detail->string);
			}
			free(hit->detail);
		}
		free(hit->hit_desc);
		free(hit);
	}
	rz_list_free(hits);
}

/// Describes the hits as "address:size" separated by a space.
static char *describe_hits(RzList /*<RzSearchHit *>*/ *hits) {
	RzStrBuf *sb = rz_strbuf_new("");
	RzListIter *it;
	RzSearchHit *hit;
	rz_list_foreach (hits, it, hit) {
		rz_strbuf_appendf(sb, "%s%" PFMT64x ":%" PFMTSZu, rz_strbuf_is_empty(sb) ? "" : " ", hit->address, hit->size);
	}
	return rz_strbuf_drain(sb);
}

static bool test_bytes_without_mask(void) {
	RzSearchCollection *col = rz_search_collection_bytes();
	mu_assert_true(rz_search_collection_bytes_add(col, "ab", (const ut8 *)"ab", NULL, 2), "add bytes without mask");
	RzSearchBytesPattern *pattern = rz_search_parse_byte_pattern("6364", "cd");
	mu_assert_notnull(pattern, "parse");
	mu_assert_null(pattern->mask, "no mask");
	RzSearchBytesPattern *copy = rz_search_bytes_pattern_copy(pattern);
	mu_assert_notnull(copy, "copy");
	mu_assert_null(copy->mask, "no mask in the copy");
	mu_assert_memeq(copy->bytes, (const ut8 *)"cd", 2, "bytes of the copy");
	rz_search_bytes_pattern_free(pattern);
	mu_assert_true(rz_search_collection_bytes_add_pattern(col, copy), "add pattern");

	size_t n_hits;
	RzList *hits = find(col, (const ut8 *)"abcdabc", 7, 0x100, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "100:2 104:2 102:2", "hits");
	mu_assert_eq(n_hits, 3, "number of hits");
	free_hits(hits);
	rz_search_collection_free(col);
	mu_end;
}

static bool test_bytes_regex(void) {
	RzSearchBytesPattern *pattern = rz_search_bytes_pattern_new((ut8 *)strdup("a(b"), NULL, 3, "regex", true);
	mu_assert_null(pattern, "an invalid regex is not searched as bytes");

	pattern = rz_search_bytes_pattern_new((ut8 *)strdup("a.b"), NULL, 3, "regex", true);
	mu_assert_notnull(pattern, "regex");
	RzSearchCollection *col = rz_search_collection_bytes();
	mu_assert_true(rz_search_collection_bytes_add_pattern(col, pattern), "add pattern");
	size_t n_hits;
	RzList *hits = find(col, (const ut8 *)"xa\xff"
					      "baxbxb",
		9, 0x101, 2, true, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "102:3", "aligned hits");
	mu_assert_eq(n_hits, 1, "number of hits");
	free_hits(hits);
	rz_search_collection_free(col);
	mu_end;
}

static bool test_byte_pattern_with_garbage(void) {
	mu_assert_null(rz_search_parse_byte_pattern("12x34", NULL), "garbage after the bytes");
	mu_assert_null(rz_search_parse_byte_pattern("12340x56", NULL), "prefix in the middle");
	mu_assert_null(rz_search_parse_byte_pattern("0x", NULL), "only a prefix");
	mu_assert_null(rz_search_parse_byte_pattern("1234:ff0fx0", NULL), "garbage after the mask");

	RzSearchBytesPattern *pattern = rz_search_parse_byte_pattern("0x1234:0xff0f", NULL);
	mu_assert_notnull(pattern, "prefixes");
	mu_assert_memeq(pattern->bytes, (const ut8 *)"\x12\x34", 2, "bytes");
	mu_assert_memeq(pattern->mask, (const ut8 *)"\xff\x0f", 2, "mask");
	rz_search_bytes_pattern_free(pattern);
	mu_end;
}

static bool test_hash_digest_size(void) {
	RzHash *rh = rz_hash_new();
	RzSearchCollection *col = rz_search_collection_hash();
	// One more nibble than the digest has
	mu_assert_false(rz_search_collection_hash_add(col, rh, "md5", "0123456789abcdef0123456789abcdef0", 16), "odd number of nibbles");
	mu_assert_false(rz_search_collection_hash_add(col, rh, "md5", "0123456789abcdef0123456789abcde", 16), "short digest");
	// A digest with an odd number of bytes
	mu_assert_true(rz_search_collection_hash_add(col, rh, "xor8", "03", 2), "digest of one byte");
	mu_assert_eq(rz_search_hash_get_element_size(col), 2, "element size");
	size_t n_hits;
	RzList *hits = find(col, (const ut8 *)"\x10\x01\x02\x20", 4, 0, 1, false, &n_hits);
	mu_assert_notnull(hits, "search");
	mu_assert_streq_free(describe_hits(hits), "1:2", "hits");
	mu_assert_eq(n_hits, 1, "number of hits");
	free_hits(hits);
	rz_search_collection_free(col);
	rz_hash_free(rh);
	mu_end;
}

static bool test_hash_block_sizes(void) {
	RzHash *rh = rz_hash_new();
	RzSearchCollection *col = rz_search_collection_hash();
	mu_assert_true(rz_search_collection_hash_add(col, rh, "xor8", "03", 2), "blocks of 2 bytes");
	mu_assert_true(rz_search_collection_hash_add(col, rh, "xor8", "03", 4), "blocks of 4 bytes");
	mu_assert_true(rz_search_collection_hash_add(col, rh, "xor8", "03", 4), "a duplicate is ignored");
	mu_assert_eq(rz_search_hash_get_element_size(col), 4, "element size");
	size_t n_hits;
	RzList *hits = find(col, (const ut8 *)"\x01\x02\x10\x10\x20", 5, 0, 1, true, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "0:2 0:4", "the same digest with both block sizes");
	mu_assert_eq(n_hits, 2, "number of hits");
	free_hits(hits);
	rz_search_collection_free(col);
	rz_hash_free(rh);
	mu_end;
}

static bool test_magic_alignment(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("search_magic", &path);
	mu_assert_true(fd >= 0, "temporary file");
	close(fd);
	const char *source = "0\tstring\tMAGI\tfound\n";
	mu_assert_true(rz_file_dump(path, (const ut8 *)source, strlen(source), false), "write magic");
	RzSearchCollection *col = rz_search_collection_magic(path);
	mu_assert_notnull(col, "collection");
	ut8 data[64] = { 0 };
	memcpy(data + 4, "MAGI", 4);
	memcpy(data + 18, "MAGI", 4);
	memcpy(data + 40, "MAGI", 4);
	memcpy(data + 60, "MAGI", 4);
	size_t n_hits;
	RzList *hits = find(col, data, sizeof(data), 0x1000, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "1004:0 1012:0 1028:0 103c:0", "hits without alignment");
	mu_assert_eq(n_hits, 4, "number of hits");
	free_hits(hits);
	hits = find(col, data, sizeof(data), 0x1000, 4, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "1004:0 1028:0 103c:0", "aligned to 4");
	free_hits(hits);
	hits = find(col, data, sizeof(data), 0x1000, 8, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "1028:0", "aligned to 8");
	free_hits(hits);
	// The first aligned address is not at the start of the buffer.
	hits = find(col, data + 1, sizeof(data) - 1, 0x1001, 4, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "1004:0 1028:0 103c:0", "unaligned buffer");
	free_hits(hits);
	rz_search_collection_free(col);
	rz_file_rm(path);
	free(path);
	mu_end;
}

static RzSearchCollection *string_collection(const char *regex, size_t alignment, RzStrEnc encoding) {
	RzUtilStrScanOptions options = { .max_str_length = 256, .min_str_length = 2 };
	RzSearchCollection *col = rz_search_collection_strings(&options, 1);
	if (!rz_search_collection_string_add(col, regex, RZ_REGEX_DEFAULT, alignment, encoding)) {
		rz_search_collection_free(col);
		return NULL;
	}
	return col;
}

static bool test_string_after_end(void) {
	// The last byte is not a character, because its second half is not in the data.
	const ut8 data[] = { 0, 'a', 0, 'b' };
	RzSearchCollection *col = string_collection("b", 1, RZ_STRING_ENC_UTF16LE);
	mu_assert_notnull(col, "collection");
	size_t n_hits;
	RzList *hits = find(col, data, sizeof(data), 0, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "", "incomplete character");
	free_hits(hits);
	hits = find(col, data, 1, 0, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "", "less than one character");
	free_hits(hits);
	rz_search_collection_free(col);

	col = string_collection("a", 1, RZ_STRING_ENC_UTF16LE);
	hits = find(col, data, sizeof(data), 0x10, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "11:2", "complete character");
	free_hits(hits);
	rz_search_collection_free(col);
	mu_end;
}

static bool test_string_alignment(void) {
	// "ab" as UTF-32LE at 1, 14, 24 and 40
	ut8 data[64];
	memset(data, 0xff, sizeof(data));
	const ut8 ab[] = { 'a', 0, 0, 0, 'b', 0, 0, 0 };
	memcpy(data + 1, ab, sizeof(ab));
	memcpy(data + 14, ab, sizeof(ab));
	memcpy(data + 24, ab, sizeof(ab));
	memcpy(data + 40, ab, sizeof(ab));
	const struct {
		size_t alignment;
		size_t match_alignment;
		const char *expected;
	} cases[] = {
		{ 1, 1, "18:8 28:8 1:8 e:8" },
		{ 2, 2, "18:8 28:8 e:8" },
		{ 4, 4, "18:8 28:8" },
		{ 16, 16, "" },
		// Both alignments must match.
		{ 4, 1, "18:8 28:8" },
		{ 1, 4, "18:8 28:8" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzSearchCollection *col = string_collection("ab", cases[i].match_alignment, RZ_STRING_ENC_UTF32LE);
		size_t n_hits;
		RzList *hits = find(col, data, sizeof(data), 0, cases[i].alignment, false, &n_hits);
		mu_assert_streq_free(describe_hits(hits), cases[i].expected, "hits");
		free_hits(hits);
		rz_search_collection_free(col);
	}
	mu_end;
}

static bool test_string_scan_count(void) {
	// "abbb abb" in IBM037, which is decoded before the search
	const ut8 data[] = { 0x81, 0x82, 0x82, 0x82, 0x40, 0x81, 0x82, 0x82, 0x00 };
	RzSearchCollection *col = string_collection("ab+", 1, RZ_STRING_ENC_IBM037);
	mu_assert_true(rz_search_collection_string_add(col, "bb", RZ_REGEX_DEFAULT, 1, RZ_STRING_ENC_IBM037), "second string");
	size_t n_hits;
	RzList *hits = find(col, data, sizeof(data), 0, 1, false, &n_hits);
	mu_assert_streq_free(describe_hits(hits), "0:4 5:3 1:2 6:2", "hits");
	mu_assert_eq(n_hits, 4, "hits of both strings are counted");
	free_hits(hits);
	rz_search_collection_free(col);
	mu_end;
}

static bool test_wrong_collection(void) {
	RzHash *rh = rz_hash_new();
	RzSearchCollection *cols[] = {
		rz_search_collection_bytes(),
		rz_search_collection_values(),
		rz_search_collection_hash(),
		rz_search_collection_entropy(rh),
		rz_search_collection_cryptographic(),
	};
	RzSearchOpt *opt = rz_search_opt_new();
	rz_search_opt_set_find_options(opt, rz_search_find_opt_new());
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cols); i++) {
		mu_assert_false(rz_search_collection_string_add(cols[i], "a", RZ_REGEX_DEFAULT, 1, RZ_STRING_ENC_GUESS), "string in another collection");
		mu_assert_true(rz_search_collection_strings_check_config_improvements(cols[i], NULL, opt, NULL, false), "check of another collection");
		rz_search_collection_free(cols[i]);
	}
	rz_search_opt_free(opt);
	rz_hash_free(rh);
	mu_end;
}

static bool test_without_find_options(void) {
	RzHash *rh = rz_hash_new();
	RzSearchCollection *hash = rz_search_collection_hash();
	RzSearchCollection *entropy = rz_search_collection_entropy(rh);
	RzSearchCollection *cryptographic = rz_search_collection_cryptographic();
	RzVector *ranges = rz_vector_new(sizeof(RzSearchValueRange), NULL, NULL);
	rz_vector_push(ranges, &(RzSearchValueRange){ .itv = { 0, 10, RZ_INTERVAL_BOUND_CLOSED }, .width = 1 });
	RzSearchCollection *values = rz_search_collection_values();
	mu_assert_true(rz_search_collection_hash_add(hash, rh, "md5", "0123456789abcdef0123456789abcdef", 16), "add hash");
	mu_assert_true(rz_search_collection_entropy_add(entropy, false, 0, 8, 16), "add entropy");
	mu_assert_true(rz_search_collection_cryptographic_add(cryptographic, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL), "add keys");
	mu_assert_true(rz_search_collection_values_add(values, ranges), "add values");
	RzSearchCollection *cols[] = { hash, entropy, cryptographic, values };
	const ut8 data[32] = { 0 };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	RzSearchOpt *opt = rz_search_opt_new();
	rz_search_opt_set_chunk_size(opt, 1);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cols); i++) {
		RzList *hits = rz_search_on_buffer(opt, cols[i], buf, NULL);
		mu_assert_true(rz_list_empty(hits), "a search without options fails");
		rz_list_free(hits);
		rz_search_collection_free(cols[i]);
	}
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	rz_hash_free(rh);
	mu_end;
}

int all_tests() {
	mu_run_test(test_bytes_without_mask);
	mu_run_test(test_bytes_regex);
	mu_run_test(test_byte_pattern_with_garbage);
	mu_run_test(test_hash_digest_size);
	mu_run_test(test_hash_block_sizes);
	mu_run_test(test_magic_alignment);
	mu_run_test(test_string_after_end);
	mu_run_test(test_string_alignment);
	mu_run_test(test_string_scan_count);
	mu_run_test(test_wrong_collection);
	mu_run_test(test_without_find_options);
	return tests_passed != tests_run;
}

mu_main(all_tests)
