// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <math.h>
#include <rz_core.h>
#include <rz_flirt.h>
#include <rz_util.h>
#include "minunit.h"

#define test_flirt_pat_run(name) mu_run_test(test_flirt_pat_##name)
#define test_flirt_pat_def(name, n_childs, string) \
	bool test_flirt_pat_##name(void) { \
		RzFlirtNode *node = NULL; \
		RzBuffer *buffer = rz_buf_new_with_string(string); \
		mu_assert_notnull(buffer, "buffer is not null (" #name ")"); \
		node = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL); \
		mu_assert_notnull(node, "node is not null (" #name ")"); \
		mu_assert_eq(rz_list_length(node->child_list), n_childs, "node contains one child (" #name ")"); \
		rz_sign_flirt_node_free(node); \
		rz_buf_free(buffer); \
		mu_end; \
	}

test_flirt_pat_def(parse_signature, 1,
	"31C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 Curl_memrchr \n"
	"---\n");

test_flirt_pat_def(parse_comment, 0,
	"#some comment here\n"
	"---\n");

test_flirt_pat_def(parse_trailer, 1,
	"4154554889FD534889F3C60700E8........C6441DFF004189C485C07515BE2E 07 FAEE 003B :0000 Curl_gethostname ^000E gethostname ^0027 strchr ........4885C07403C600004489E05B5D415CC3\n"
	"---\n");

test_flirt_pat_def(parse_large_function, 1,
	"3c14a918d430e77901b6ed5ffc95ba75102562772b73fb79c65537a5765f9018 ff 3041 2989a :0000 foo\n"
	"---\n");

test_flirt_pat_def(parse_large_offset, 1,
	"3c14a918d430e77901b6ed5ffc95ba75102562772b73fb79c65537a5765f9018 ff 3041 2989a :0000 ecp_nistz256_precomputed :25100 ecp_nistz256_mul_by_2 :251a0 ecp_nistz256_div_by_2 :25280 ecp_nistz256_mul_by_3 :25380 ecp_nistz256_add :25420 ecp_nistz256_sub :254c0 ecp_nistz256_neg :25560 ecp_nistz256_ord_mul_mont :258e0 ecp_nistz256_ord_sqr_mont :26300 ecp_nistz256_to_mont :26340 ecp_nistz256_mul_mont :26640 ecp_nistz256_sqr_mont :26ce0 ecp_nistz256_from_mont :26e00 ecp_nistz256_scatter_w5 :26e60 ecp_nistz256_gather_w5 :26fc0 ecp_nistz256_scatter_w7 :27000 ecp_nistz256_gather_w7 :272a0 ecp_nistz256_avx2_gather_w7 :27580 ecp_nistz256_point_double :278c0 ecp_nistz256_point_add :28020 ecp_nistz256_point_add_affine\n"
	"---\n");

test_flirt_pat_def(parse_multiline, 5,
	"31C083FF7F77114863FF488D05........0FB6043883E008C30F1F8000000000 0D 8C27 0149 :0000 Curl_isspace :0020 Curl_isdigit :0040 Curl_isalnum :0060 Curl_isxdigit :0080 Curl_isgraph :00B0 Curl_isprint :00D0 Curl_isalpha :00F0 Curl_isupper :0110 Curl_islower :0130 Curl_iscntrl ........0FB6043883E004C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E007C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E044C30F1F800000000083FF7F771B83FF2074164863FF488D05........0FB6043883E05FC30F1F400031C0C366662E0F1F840000000000669031C083FF7F77114863FF488D05........0FB6043883E05FC30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E003C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E001C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E002C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E020C3\n"
	"0FB707C366662E0F1F840000000000908B07C366662E0F1F8400000000006690 08 DB34 0028 :0000 Curl_read16_le :0010 Curl_read32_le :0020 Curl_read16_be \n"
	"41564531F641554989FD41545589F5534889D30F1F4400004889DA89EE4C89EF 01 3E9B 006C :0000 Curl_get_line ^0021 fgets ^0031 strlen ........4989C44885C074334889C7E8........4885C0740841807C04FF0A740E41BE01000000EBCE660F1F4400004584F6740B4531F6EBBE660F1F4400005B4C89E05D415C415D415EC3\n"
	"4154554889FD534889F3C60700E8........C6441DFF004189C485C07515BE2E 07 FAEE 003B :0000 Curl_gethostname ^000E gethostname ^0027 strchr ........4885C07403C600004489E05B5D415CC3\n"
	"31C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 Curl_memrchr \n"
	"---\n");

bool test_flirt_pat_unsorted_local_offsets_sig_roundtrip(void) {
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0050 "
		":0000@ first_loc :0030@ late_loc :0020 pub_mid :0020 pub_mid_alias :0040 pub_end\n"
		"---\n";
	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(node, "parsed pat node");

	RzFlirtNode *child = rz_list_first_val(node->child_list);
	mu_assert_notnull(child, "child node");
	RzFlirtModule *mod = rz_list_first_val(child->module_list);
	mu_assert_notnull(mod, "module");
	mu_assert_eq(rz_list_length(mod->public_functions), 5, "5 symbols parsed");

	const ut32 expected_offsets[] = { 0x00, 0x20, 0x20, 0x30, 0x40 };
	RzListIter *it;
	RzFlirtFunction *fn;
	size_t idx = 0;
	rz_list_foreach (mod->public_functions, it, fn) {
		mu_assert_eq(fn->offset, expected_offsets[idx], "pat public_functions sorted ascending");
		idx++;
	}

	/* Convert .pat -> .sig and parse back: offsets must not underflow */
	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_unsorted",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");
	rz_buf_seek(sig_buf, 0, RZ_BUF_SET);

	RzFlirtNode *sig_node = rz_sign_flirt_parse_compressed_pattern_from_buffer(sig_buf, RZ_FLIRT_SIG_ARCH_386, NULL);
	mu_assert_notnull(sig_node, "parsed sig node");
	RzFlirtNode *sig_child = rz_list_first_val(sig_node->child_list);
	mu_assert_notnull(sig_child, "sig child");
	RzFlirtModule *sig_mod = rz_list_first_val(sig_child->module_list);
	mu_assert_notnull(sig_mod, "sig module");
	mu_assert_eq(rz_list_length(sig_mod->public_functions), 5, "5 symbols round-tripped");
	idx = 0;
	rz_list_foreach (sig_mod->public_functions, it, fn) {
		mu_assert_eq(fn->offset, expected_offsets[idx], "sig round-trip offset preserved");
		idx++;
	}

	rz_sign_flirt_node_free(sig_node);
	rz_buf_free(sig_buf);
	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_pat_unsorted_local_apply_no_delete(void) {
	/* 0x00..0x20: prelude + ret, 0x20: pub_mid, 0x30: late_loc, 0x40: pub_end, 0x50: boundary, 0x60: outside_fcn */
	ut8 code[0x80];
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[0x1f] = 0xc3;
	code[0x2f] = 0xc3;
	code[0x3f] = 0xc3;
	code[0x4f] = 0xc3;
	code[0x5f] = 0xc3;
	code[0x6f] = 0xc3;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://128", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://128");
	rz_core_bin_load(core, "malloc://128", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");

	const ut64 addrs[] = { 0x00, 0x20, 0x30, 0x40, 0x50, 0x60 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(addrs); i++) {
		char name[32];
		snprintf(name, sizeof(name), "fcn.%08" PFMT64x, addrs[i]);
		RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, name, addrs[i], RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, addrs[i], i == 0 ? 0x20 : 0x10);
		mu_assert_notnull(f, "create function");
		mu_assert_notnull(bb, "create block");
		rz_analysis_function_add_block(f, bb);
		rz_analysis_block_unref(bb);
	}

	/* Includes unsorted local (:0030@ before :0020) and symbol at module->length (:0050) */
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0050 "
		":0000@ first_loc :0030@ late_loc :0020 pub_mid :0040 pub_end :0050 at_end\n"
		"---\n";
	char *tmp = rz_file_temp("rz_test_flirt_unsorted");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *pat_path = rz_str_newf("%s.pat", tmp);
	free(tmp);
	mu_assert_notnull(pat_path, "pat_path");
	mu_assert_true(rz_file_dump(pat_path, (const ut8 *)pat, (int)strlen(pat), false), "dump pat");

	mu_assert_true(rz_sign_flirt_apply(core->analysis, pat_path, RZ_FLIRT_SIG_ARCH_386), "rz_sign_flirt_apply");
	rz_file_rm(pat_path);
	free(pat_path);

	/* Outside function at 0x60 must NOT be swallowed/deleted by ut32 underflow */
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x60), "function outside module preserved");
	RzAnalysisFunction *f0 = rz_analysis_get_function_at(core->analysis, 0x00);
	RzAnalysisFunction *f2 = rz_analysis_get_function_at(core->analysis, 0x20);
	RzAnalysisFunction *f4 = rz_analysis_get_function_at(core->analysis, 0x40);
	mu_assert_notnull(f0, "first_loc exists");
	mu_assert_streq(f0->name, "flirt.first_loc", "first_loc renamed");
	mu_assert_notnull(f2, "pub_mid exists");
	mu_assert_streq(f2->name, "flirt.pub_mid", "pub_mid renamed");
	mu_assert_notnull(f4, "pub_end exists");
	mu_assert_streq(f4->name, "flirt.pub_end", "pub_end renamed");

	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_truncated_multimodule_no_double_free(void) {
	// Three modules sharing the exact same 32-byte leading pattern:
	// two with CRC 0x1111 (differing by tail bytes / referenced functions) and one with CRC 0x2222.
	// Optimizing merges them into a single leaf node whose serialized .sig sets both
	// IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC and IDASIG_PARSE_MORE_MODULES.
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_a ^0010 ref_a AABBCCDD\n"
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_b ^0010 ref_b 11223344\n"
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 2222 0040 :0000 mod_c\n"
		"---\n";
	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(node, "parsed optimized pat node");

	RzFlirtNode *leaf = rz_list_first_val(node->child_list);
	mu_assert_notnull(leaf, "leaf node");
	mu_assert_eq(rz_list_length(leaf->module_list), 3, "leaf holds all 3 modules");

	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_trunc",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");

	ut64 full_len = rz_buf_size(sig_buf);
	mu_assert_true(full_len > 0, "sig non-empty");
	ut8 *sig_bytes = malloc(full_len);
	mu_assert_notnull(sig_bytes, "alloc sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, full_len), (st64)full_len, "read sig bytes");

	// Full signature parses cleanly.
	RzBuffer *full_copy = rz_buf_new_with_bytes(sig_bytes, full_len);
	mu_assert_notnull(full_copy, "full_copy");
	RzFlirtNode *parsed = rz_sign_flirt_parse_compressed_pattern_from_buffer(full_copy, RZ_FLIRT_SIG_ARCH_386, NULL);
	mu_assert_notnull(parsed, "full multi-module sig parses");
	rz_sign_flirt_node_free(parsed);
	rz_buf_free(full_copy);

	// Every truncated prefix must fail cleanly without double-free or leaks.
	for (ut64 trunc_len = 0; trunc_len < full_len; trunc_len++) {
		RzBuffer *trunc = rz_buf_new_with_bytes(sig_bytes, trunc_len);
		mu_assert_notnull(trunc, "trunc buf");
		RzFlirtNode *bad = rz_sign_flirt_parse_compressed_pattern_from_buffer(trunc, RZ_FLIRT_SIG_ARCH_386, NULL);
		mu_assert_null(bad, "truncated multi-module sig must fail cleanly");
		rz_buf_free(trunc);
	}

	free(sig_bytes);
	rz_buf_free(sig_buf);
	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_write_nondeflate_error_no_double_free(void) {
#define TEST_FLIRT_OVERSIZED_NODE_LEN 65
#define TEST_FLIRT_SIG_VERSION        10
	// A node with length > 64 triggers flirt_write_node() failure; with deflate == false,
	// body aliases the caller's buffer and must not be freed inside the writer, while
	// deflate == true allocates an internal body buffer that must be freed on error.
	RzFlirtNode *root = RZ_NEW0(RzFlirtNode);
	RzFlirtNode *child = RZ_NEW0(RzFlirtNode);
	mu_assert_notnull(root, "alloc root");
	mu_assert_notnull(child, "alloc child");
	root->child_list = rz_list_newf((RzListFree)rz_sign_flirt_node_free);
	mu_assert_notnull(root->child_list, "alloc child_list");
	child->length = TEST_FLIRT_OVERSIZED_NODE_LEN;
	child->pattern_mask = RZ_NEWS0(ut8, child->length);
	child->pattern_bytes = RZ_NEWS0(ut8, child->length);
	mu_assert_notnull(child->pattern_mask, "alloc pattern_mask");
	mu_assert_notnull(child->pattern_bytes, "alloc pattern_bytes");
	rz_list_append(root->child_list, child);

	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = TEST_FLIRT_SIG_VERSION,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_err",
	};
	mu_assert_false(rz_sign_flirt_write_compressed_pattern_to_buffer(root, sig_buf, &opts),
		"oversized non-deflate node must fail cleanly");
	// Caller still owns sig_buf and frees it once without UAF/double-free.
	rz_buf_free(sig_buf);

	// Also exercise deflate == true error path so internal body buffer is freed without leaking.
	sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf deflate");
	opts.deflate = true;
	mu_assert_false(rz_sign_flirt_write_compressed_pattern_to_buffer(root, sig_buf, &opts),
		"oversized deflate node must fail cleanly");
	rz_buf_free(sig_buf);

	rz_sign_flirt_node_free(root);
#undef TEST_FLIRT_OVERSIZED_NODE_LEN
#undef TEST_FLIRT_SIG_VERSION
	mu_end;
}

static RzStrBuf logged_errors;

static void collect_errors(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	if (level >= RZ_LOGLVL_ERROR) {
		rz_strbuf_append(&logged_errors, output);
	}
}

#define PATTERN_PART "554889E59090909090909090909090909090909090909090" \
		     "90"

static RzFlirtNode *parse_pat_info(const char *pat, ut32 optimization, RzFlirtInfo *info) {
	RzBuffer *buffer = rz_buf_new_with_string(pat);
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, optimization, info);
	rz_buf_free(buffer);
	return node;
}

static char *write_pat(const RzFlirtNode *node) {
	RzBuffer *buffer = rz_buf_new_empty(0);
	bool written = rz_sign_flirt_write_string_pattern_to_buffer(node, buffer);
	rz_buf_seek(buffer, 0, RZ_BUF_SET);
	char *pat = written ? rz_buf_to_string(buffer) : NULL;
	rz_buf_free(buffer);
	return pat;
}

bool test_flirt_pat_empty_lines(void) {
	const char *pat =
		"\n"
		"31C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 first\n"
		"\n"
		"\n"
		"41C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 second\n"
		"\r\n"
		"51C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 third";
	RzFlirtNode *node = parse_pat_info(pat, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(node, "node");
	mu_assert_eq(rz_list_length(node->child_list), 3, "the lines after an empty line are read");
	rz_sign_flirt_node_free(node);

	rz_strbuf_init(&logged_errors);
	rz_log_add_callback(collect_errors);
	node = parse_pat_info("\n\n31 bad\n", RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	rz_log_del_callback(collect_errors);
	mu_assert_notnull(node, "node");
	mu_assert_streq(rz_strbuf_get(&logged_errors), "ERROR: FLIRT: invalid crc16 length (bad) at line 3\n",
		"empty lines count");
	rz_strbuf_fini(&logged_errors);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_pat_large_reference_offset(void) {
	RzFlirtNode *node = parse_pat_info("554889E5 00 0000 0040 :0000 name ^12345 ref \n---\n", RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(node, "node");
	RzFlirtNode *child = rz_list_first_val(node->child_list);
	mu_assert_notnull(child, "references can have offsets above 0xffff, which the writer creates");
	RzFlirtModule *module = rz_list_first_val(child->module_list);
	RzFlirtFunction *ref = rz_list_first_val(module->referenced_functions);
	mu_assert_notnull(ref, "reference");
	mu_assert_eq(ref->offset, 0x12345, "offset");
	mu_assert_streq(ref->name, "ref", "name");
	char *pat = write_pat(node);
	mu_assert_notnull(pat, "write");
	mu_assert_notnull(strstr(pat, " ^12345 ref "), "written like it was read");
	free(pat);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_pat_tail_offset_limit(void) {
#define TEST_TAIL_VARIANTS 0xffff
	// Offsets of tail bytes have 16 bits.
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "554889E5 00 0000 0040 :0000 name ");
	for (ut32 i = 0; i < TEST_TAIL_VARIANTS; i++) {
		rz_strbuf_append(&sb, "..");
	}
	rz_strbuf_append(&sb, "AABBCC\n---\n");
	RzFlirtNode *node = parse_pat_info(rz_strbuf_get(&sb), RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	rz_strbuf_fini(&sb);
	mu_assert_notnull(node, "node");
	RzFlirtNode *child = rz_list_first_val(node->child_list);
	mu_assert_notnull(child, "child");
	RzFlirtModule *module = rz_list_first_val(child->module_list);
	mu_assert_eq(rz_list_length(module->tail_bytes), 1, "bytes behind the last offset are dropped");
	RzFlirtTailByte *tail = rz_list_first_val(module->tail_bytes);
	mu_assert_eq(tail->offset, TEST_TAIL_VARIANTS, "offset");
	mu_assert_eq(tail->value, 0xAA, "value");
	rz_sign_flirt_node_free(node);
#undef TEST_TAIL_VARIANTS
	mu_end;
}

bool test_flirt_pat_partial_mask(void) {
	// Some architectures mask only a part of a byte, as 32-bit ARM branches do.
	RzFlirtNode *node = parse_pat_info("55EB48 00 0000 0040 :0000 name \n---\n", RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(node, "node");
	RzFlirtNode *child = rz_list_first_val(node->child_list);
	mu_assert_notnull(child, "child");
	child->pattern_mask[1] = 0xF0;
	char *pat = write_pat(node);
	mu_assert_streq(pat,
		"55..48.......................................................... 00 0000 0040 :0000 name \n"
		"---\n",
		"a partly masked byte is variant");
	free(pat);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_pat_optimize_nested_prefixes(void) {
	// The pattern of every function is the beginning of the next one, or differs in the last byte.
	const char *pat =
		"5548 00 0000 0002 :0000 short\n"
		"554889E5 00 0000 0004 :0000 longer\n"
		"554889E5C3 00 0000 0005 :0000 longest\n"
		"554889E5C4 00 0000 0005 :0000 other\n"
		"5548 00 0000 0003 :0000 short_too\n"
		"554889E5 00 0000 0006 :0000 longer_too\n"
		"5549 00 0000 0002 :0000 unrelated\n"
		"---\n";
	static const char *const names[] = { "short ", "longer ", "longest ", "other ", "short_too ", "longer_too ", "unrelated " };
	RzFlirtInfo info = { 0 };
	RzFlirtNode *node = parse_pat_info(pat, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, &info);
	mu_assert_notnull(node, "patterns that are the beginning of another one");
	mu_assert_eq(info.type, RZ_FLIRT_FILE_TYPE_PAT, "type");
	mu_assert_eq(info.u.pat.n_modules, 5, "number of leaves, two of them have two modules");

	char *written = write_pat(node);
	mu_assert_notnull(written, "write");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		mu_assert_notnull(strstr(written, names[i]), names[i]);
	}
	free(written);

	RzBuffer *sig = rz_buf_new_empty(0);
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.libname = "test_nested",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig, &opts), "write sig");
	rz_sign_flirt_node_free(node);
	rz_buf_seek(sig, 0, RZ_BUF_SET);
	node = rz_sign_flirt_parse_compressed_pattern_from_buffer(sig, RZ_FLIRT_SIG_ARCH_ANY, NULL);
	rz_buf_free(sig);
	mu_assert_notnull(node, "read sig");
	written = write_pat(node);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		mu_assert_notnull(strstr(written, names[i]), names[i]);
	}
	free(written);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_pat_optimize_long_patterns(void) {
	// The common part is longer than what one node of the optimized tree can hold.
	const char *pat = PATTERN_PART PATTERN_PART "01" PATTERN_PART PATTERN_PART " 00 0000 0040 :0000 first\n" PATTERN_PART PATTERN_PART "02" PATTERN_PART ".." PATTERN_PART " 00 0000 0040 :0000 second\n"
						    "---\n";
	RzFlirtNode *flat = parse_pat_info(pat, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(flat, "flat");
	mu_assert_eq(rz_list_length(flat->child_list), 2, "two functions");
	char *expected = write_pat(flat);
	rz_sign_flirt_node_free(flat);
	RzFlirtNode *tree = parse_pat_info(pat, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(tree, "tree");
	mu_assert_eq(rz_list_length(tree->child_list), 1, "common prefix");
	char *written = write_pat(tree);
	mu_assert_streq(written, expected, "the patterns are complete");
	free(written);
	free(expected);
	rz_sign_flirt_node_free(tree);

	pat = "55" PATTERN_PART ".." PATTERN_PART PATTERN_PART "AABB 00 0000 0040 :0000 first\n"
	      "5501 00 0000 0040 :0000 second\n"
	      "---\n";
	tree = parse_pat_info(pat, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(tree, "tree");
	RzFlirtNode *middle = rz_list_first_val(tree->child_list);
	mu_assert_notnull(middle, "common prefix");
	mu_assert_eq(rz_list_length(middle->child_list), 2, "both functions");
	RzFlirtNode *first = rz_list_last_val(middle->child_list);
	mu_assert_eq(first->length, 78, "length without the common prefix");
	mu_assert_eq(first->variant_mask, 1ull << 52, "variant byte");
	rz_sign_flirt_node_free(tree);
#undef PATTERN_PART
	mu_end;
}

static RzSigDBEntry *new_entry(const char *bin_name, const char *path) {
	RzSigDBEntry *entry = RZ_NEW0(RzSigDBEntry);
	entry->bin_name = rz_str_dup(bin_name);
	entry->file_path = rz_str_dup(path);
	entry->short_path = entry->file_path;
	return entry;
}

bool test_sigdb_merge_duplicates(void) {
	RzSigDb *db = rz_sign_sigdb_new();
	RzSigDb *other = rz_sign_sigdb_new();
	mu_assert_true(rz_sign_sigdb_add_entry(db, new_entry("elf", "a.sig")), "add");
	mu_assert_true(rz_sign_sigdb_add_entry(other, new_entry("elf", "a.sig")), "add the same to the other");
	mu_assert_true(rz_sign_sigdb_add_entry(other, new_entry("pe", "b.sig")), "add another");
	mu_assert_true(rz_sign_sigdb_merge(db, other), "merge");
	mu_assert_eq(ht_pu_size(db->entries), 2, "entries of both");
	mu_assert_eq(ht_pu_size(other->entries), 0, "moved");
	mu_assert_true(other->entries->opt.finiKV != NULL, "the other database owns what is added later");
	mu_assert_true(rz_sign_sigdb_add_entry(other, new_entry("elf", "c.sig")), "add later");
	mu_assert_true(rz_sign_sigdb_merge(db, db), "merge with itself");
	mu_assert_eq(ht_pu_size(db->entries), 2, "keeps the entries");
	rz_sign_sigdb_free(other);
	rz_sign_sigdb_free(db);
	mu_end;
}

bool test_sigdb_list_without_path(void) {
	RzSigDb *db = rz_sign_sigdb_new();
	mu_assert_true(rz_sign_sigdb_add_entry(db, new_entry("elf", "a.sig")), "add");
	mu_assert_true(rz_sign_sigdb_add_entry(db, new_entry("elf", NULL)), "add without path");
	mu_assert_true(rz_sign_sigdb_add_entry(db, new_entry("pe", NULL)), "add another without path");
	RzList *list = rz_sign_sigdb_list(db);
	mu_assert_notnull(list, "list");
	mu_assert_eq(rz_list_length(list), 3, "all entries");
	RzSigDBEntry *last = rz_list_last_val(list);
	mu_assert_streq(last->file_path, "a.sig", "sorted by path");
	db->entries->opt.finiKV = NULL;
	rz_sign_sigdb_free(db);
	rz_list_free(list);
	mu_end;
}

bool test_sigdb_load_long_path(void) {
#define TEST_PATH_DEPTH  6
#define TEST_NAME_LENGTH 200
	char name[TEST_NAME_LENGTH + 1];
	memset(name, 'd', sizeof(name));
	name[TEST_NAME_LENGTH] = 0;
	char *path = rz_file_temp("rz_test_sigdb_long");
	const char *names[TEST_PATH_DEPTH + 4] = { name, name, name, name, name, name, "elf", "x86", "64", "a.pat" };
	char *dirs[RZ_ARRAY_SIZE(names)];
	bool created = true;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		created = created && rz_sys_mkdirp(path) && rz_file_is_directory(path);
		dirs[i] = path;
		path = rz_str_newf("%s" RZ_SYS_DIR "%s", path, names[i]);
	}
	const char *pat = "554889E5 00 0000 0020 :0000 name\n---\n";
	created = created && rz_file_dump(path, (const ut8 *)pat, (int)strlen(pat), false);
	RzSigDb *db = created ? rz_sign_sigdb_load_database(dirs[TEST_PATH_DEPTH], true) : NULL;
	rz_file_rm(path);
	free(path);
	for (size_t i = RZ_ARRAY_SIZE(names); i > 0; i--) {
		rz_file_rm(dirs[i - 1]);
		free(dirs[i - 1]);
	}
	mu_assert_true(created, "create the sigdb");
	mu_assert_notnull(db, "load");
	RzList *list = rz_sign_sigdb_list(db);
	mu_assert_eq(rz_list_length(list), 1, "found below a path of more than 1024 characters");
	RzSigDBEntry *entry = rz_list_first_val(list);
	mu_assert_streq(entry->short_path, "elf" RZ_SYS_DIR "x86" RZ_SYS_DIR "64" RZ_SYS_DIR "a.pat", "path in the sigdb");
	mu_assert_streq(entry->base_name, "a.pat", "base name");
	mu_assert_streq(entry->bin_name, "elf", "bin name");
	mu_assert_streq(entry->arch_name, "x86", "arch name");
	mu_assert_eq(entry->arch_bits, 64, "arch bits");
	mu_assert_eq(entry->n_modules, 1, "modules");
	mu_assert_null(entry->details, "details");
	db->entries->opt.finiKV = NULL;
	rz_sign_sigdb_free(db);
	rz_list_free(list);
#undef TEST_NAME_LENGTH
#undef TEST_PATH_DEPTH
	mu_end;
}

bool test_flirt_apply_without_functions(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char *tmp = rz_file_temp("rz_test_flirt_no_functions");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	// Parsing this file would fail with an error of its own.
	const char *junk = "not a signature file";
	mu_assert_true(rz_file_dump(sig_path, (const ut8 *)junk, (int)strlen(junk), false), "dump sig");

	rz_strbuf_init(&logged_errors);
	rz_log_add_callback(collect_errors);
	bool applied = rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_ANY);
	rz_log_del_callback(collect_errors);
	rz_file_rm(sig_path);
	free(sig_path);

	mu_assert_false(applied, "no function to apply the signatures to");
	mu_assert_streq(rz_strbuf_get(&logged_errors),
		"ERROR: FLIRT: There are no analyzed functions. Have you run 'aa'?\n",
		"one error, and the file is not parsed");
	rz_strbuf_fini(&logged_errors);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sigdb_apply_failure(void) {
#define TEST_SIGDB_FCN_SIZE 0x20
#define TEST_X86_NOP        0x90
#define TEST_X86_RET        0xc3
	// push rbp; mov rbp, rsp
	static const ut8 prologue[] = { 0x55, 0x48, 0x89, 0xe5 };
	ut8 code[TEST_SIGDB_FCN_SIZE];
	memset(code, TEST_X86_NOP, sizeof(code));
	memcpy(code, prologue, sizeof(prologue));
	code[sizeof(code) - 1] = TEST_X86_RET;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char *uri = rz_str_newf("malloc://%" PFMTSZu, sizeof(code));
	mu_assert_notnull(uri, "uri");
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://");
	rz_core_bin_load(core, uri, 0);
	free(uri);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, sizeof(code));
	mu_assert_notnull(f, "create function");
	mu_assert_notnull(bb, "create block");
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);

	// A sigdb with a file that cannot be applied and one that can.
	char *root = rz_file_temp("rz_test_sigdb");
	mu_assert_notnull(root, "rz_file_temp");
	char *elf = rz_str_newf("%s" RZ_SYS_DIR "elf", root);
	char *x86 = rz_str_newf("%s" RZ_SYS_DIR "x86", elf);
	char *dir = rz_str_newf("%s" RZ_SYS_DIR "64", x86);
	char *bad = rz_str_newf("%s" RZ_SYS_DIR "bad.sig", dir);
	char *good = rz_str_newf("%s" RZ_SYS_DIR "good.pat", dir);
	mu_assert_true(rz_sys_mkdirp(dir), "create the sigdb");
	const char *junk = "not a signature file";
	// The bytes and the length (0020) of the code above.
	const char *pat = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 sigdb_fcn\n---\n";
	mu_assert_true(rz_file_dump(bad, (const ut8 *)junk, (int)strlen(junk), false), "dump bad.sig");
	mu_assert_true(rz_file_dump(good, (const ut8 *)pat, (int)strlen(pat), false), "dump good.pat");
	rz_config_set(core->config, "flirt.sigdb.path", root);
	// Only this sigdb, whatever else is installed.
	rz_config_set_b(core->config, "flirt.sigdb.load.home", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.system", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.extra", false);

	int n_applied = -1;
	bool bad_applied = rz_core_analysis_sigdb_apply(core, &n_applied, "bad.sig");
	int n_bad = n_applied;
	bool both_applied = rz_core_analysis_sigdb_apply(core, &n_applied, "x86");
	int n_both = n_applied;

	rz_file_rm(good);
	rz_file_rm(bad);
	rz_file_rm(dir);
	rz_file_rm(x86);
	rz_file_rm(elf);
	rz_file_rm(root);
	free(good);
	free(bad);
	free(dir);
	free(x86);
	free(elf);
	free(root);

	mu_assert_false(bad_applied, "a signature file that cannot be applied fails");
	mu_assert_eq(n_bad, 0, "nothing applied from the bad file");
	mu_assert_false(both_applied, "one file that cannot be applied fails the whole");
	mu_assert_eq(n_both, 1, "the good file is still applied");
	RzAnalysisFunction *named = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(named, "function at 0");
	mu_assert_streq(named->name, "flirt.sigdb_fcn", "named by the good file");
	rz_core_free(core);
#undef TEST_X86_RET
#undef TEST_X86_NOP
#undef TEST_SIGDB_FCN_SIZE
	mu_end;
}

bool test_flirt_layout(void) {
	// The Odin version mirrors these structures.
	mu_assert_eq(RZ_FLIRT_SIG_ARCH_ANY, 76, "number of architectures");
	mu_assert_eq(sizeof(RzFlirtTailByte), 4, "RzFlirtTailByte");
	mu_assert_eq(offsetof(RzFlirtTailByte, value), 2, "RzFlirtTailByte.value");
	mu_assert_eq(sizeof(RzFlirtFunction), RZ_FLIRT_NAME_MAX + 8, "RzFlirtFunction");
	mu_assert_eq(offsetof(RzFlirtFunction, offset), RZ_FLIRT_NAME_MAX, "RzFlirtFunction.offset");
	mu_assert_eq(offsetof(RzFlirtFunction, negative_offset), RZ_FLIRT_NAME_MAX + 4, "RzFlirtFunction.negative_offset");
	mu_assert_eq(offsetof(RzFlirtFunction, is_local), RZ_FLIRT_NAME_MAX + 5, "RzFlirtFunction.is_local");
	mu_assert_eq(offsetof(RzFlirtFunction, is_collision), RZ_FLIRT_NAME_MAX + 6, "RzFlirtFunction.is_collision");
	mu_assert_eq(offsetof(RzFlirtModule, crc16), 4, "RzFlirtModule.crc16");
	mu_assert_eq(offsetof(RzFlirtModule, length), 8, "RzFlirtModule.length");
	mu_assert_eq(offsetof(RzFlirtModule, tail_bytes), offsetof(RzFlirtModule, public_functions) + sizeof(void *), "RzFlirtModule.tail_bytes");
	mu_assert_eq(sizeof(RzFlirtModule), offsetof(RzFlirtModule, public_functions) + 3 * sizeof(void *), "RzFlirtModule");
	mu_assert_eq(offsetof(RzFlirtNode, module_list), sizeof(void *), "RzFlirtNode.module_list");
	mu_assert_eq(offsetof(RzFlirtNode, length), 2 * sizeof(void *), "RzFlirtNode.length");
	mu_assert_eq(offsetof(RzFlirtNode, pattern_bytes), offsetof(RzFlirtNode, variant_mask) + 8, "RzFlirtNode.pattern_bytes");
	mu_assert_eq(offsetof(RzFlirtNode, pattern_mask), offsetof(RzFlirtNode, pattern_bytes) + sizeof(void *), "RzFlirtNode.pattern_mask");
	mu_assert_eq(offsetof(RzFlirtSigInfo, architecture), 1, "RzFlirtSigInfo.architecture");
	mu_assert_eq(offsetof(RzFlirtSigInfo, n_modules), 4, "RzFlirtSigInfo.n_modules");
	mu_assert_eq(offsetof(RzFlirtSigInfo, name), 8, "RzFlirtSigInfo.name");
	mu_assert_eq(offsetof(RzFlirtInfo, u), sizeof(void *), "RzFlirtInfo.u");
	mu_assert_eq(sizeof(RzFlirtInfo), 8 + 2 * sizeof(void *), "RzFlirtInfo");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, arch), 1, "RzFlirtCompressedOptions.arch");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, file), 4, "RzFlirtCompressedOptions.file");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, os), 8, "RzFlirtCompressedOptions.os");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, app), 10, "RzFlirtCompressedOptions.app");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, deflate), 12, "RzFlirtCompressedOptions.deflate");
	mu_assert_eq(offsetof(RzFlirtCompressedOptions, libname), 16, "RzFlirtCompressedOptions.libname");
	mu_assert_eq(offsetof(RzSigDBEntry, arch_bits), 2 * sizeof(void *), "RzSigDBEntry.arch_bits");
	mu_assert_eq(offsetof(RzSigDBEntry, base_name), 3 * sizeof(void *), "RzSigDBEntry.base_name");
	mu_assert_eq(offsetof(RzSigDBEntry, file_path), 5 * sizeof(void *), "RzSigDBEntry.file_path");
	mu_assert_eq(offsetof(RzSigDBEntry, n_modules), 7 * sizeof(void *), "RzSigDBEntry.n_modules");
	mu_assert_eq(sizeof(RzSigDb), sizeof(void *), "RzSigDb");
	mu_assert_eq(offsetof(RzIOBind, io), sizeof(void *), "RzIOBind.io");
	mu_assert_eq(offsetof(RzIOBind, read_at), 9 * sizeof(void *), "RzIOBind.read_at");
	if (sizeof(void *) == 8) {
		mu_assert_eq(offsetof(RzAnalysisFunction, type), 12, "RzAnalysisFunction.type");
		mu_assert_eq(offsetof(RzAnalysisFunction, addr), 24, "RzAnalysisFunction.addr");
		mu_assert_eq(offsetof(RzAnalysisFunction, ninstr), 140, "RzAnalysisFunction.ninstr");
		mu_assert_eq(offsetof(RzAnalysisFunction, bbs), 152, "RzAnalysisFunction.bbs");
		mu_assert_eq(sizeof(RzAnalysisFunction), 200, "RzAnalysisFunction");
	}
	mu_end;
}

#define SIG_PRELUDE "554889E5909090909090909090909090909090909090909090909090909090C3"

static RzFlirtNode *parse_pat(const char *pat) {
	RzBuffer *buffer = rz_buf_new_with_string(pat);
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	rz_buf_free(buffer);
	return node;
}

static RzFlirtNode *parse_sig(const ut8 *bytes, size_t length) {
	RzBuffer *buffer = rz_buf_new_with_bytes(bytes, length);
	RzFlirtNode *node = rz_sign_flirt_parse_compressed_pattern_from_buffer(buffer, RZ_FLIRT_SIG_ARCH_ANY, NULL);
	rz_buf_free(buffer);
	return node;
}

static bool write_sig(const RzFlirtNode *node, RzBuffer *buffer, ut8 version) {
	RzFlirtCompressedOptions opts = {
		.version = version,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.libname = "test",
	};
	return rz_sign_flirt_write_compressed_pattern_to_buffer(node, buffer, &opts);
}

static RzFlirtNode *sig_roundtrip(const RzFlirtNode *node, ut8 version) {
	RzBuffer *buffer = rz_buf_new_with_bytes(NULL, 0);
	RzFlirtNode *result = NULL;
	if (write_sig(node, buffer, version)) {
		rz_buf_seek(buffer, 0, RZ_BUF_SET);
		result = rz_sign_flirt_parse_compressed_pattern_from_buffer(buffer, RZ_FLIRT_SIG_ARCH_ANY, NULL);
	}
	rz_buf_free(buffer);
	return result;
}

static RzFlirtModule *nth_module(const RzFlirtNode *root, ut32 n) {
	RzFlirtNode *child = root ? rz_list_first_val(root->child_list) : NULL;
	return child ? rz_list_get_n(child->module_list, n) : NULL;
}

static bool is_function(const RzFlirtFunction *function, const char *name, ut32 offset) {
	return function && !strcmp(function->name, name) && function->offset == offset;
}

// A version 10 signature whose library name is "x". The tree follows.
#define SIG_V10_HEADER \
	'I', 'D', 'A', 'S', 'G', 'N', 10, 0, \
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, \
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, \
		0, 0, 0, 0, 32, 0, 0, 0, 'x'
// One node with the byte 0x90 and one module, whose public functions follow.
#define SIG_ONE_MODULE 1, 1, 0, 0x90, 0, 0, 0x11, 0x22, 0x40

bool test_flirt_sig_roundtrip_all_versions(void) {
	// The length and the offsets need 15 bits, the most of old versions.
	RzFlirtNode *node = parse_pat(
		SIG_PRELUDE " 04 1111 7F00 :0000 mod_a :4567 end_a ^6010 ref_a AABB\n" SIG_PRELUDE " 04 1111 0040 :0000 mod_b\n"
			    "---\n");
	mu_assert_notnull(node, "parsed pat");
	mu_assert_eq(rz_list_length(nth_module(node, 1)->tail_bytes), 2, "two tail bytes");
	for (ut8 version = 5; version <= 10; version++) {
		RzFlirtNode *copy = sig_roundtrip(node, version);
		mu_assert_notnull(copy, "parse the written sig");
		RzFlirtModule *mod_b = nth_module(copy, 0);
		RzFlirtModule *mod_a = nth_module(copy, 1);
		mu_assert_notnull(mod_a, "both modules");
		mu_assert_true(is_function(rz_list_first_val(mod_b->public_functions), "mod_b", 0), "mod_b");
		mu_assert_eq(mod_a->length, 0x7f00, "length");
		mu_assert_eq(rz_list_length(mod_a->public_functions), 2, "public functions");
		mu_assert_true(is_function(rz_list_first_val(mod_a->public_functions), "mod_a", 0), "mod_a");
		mu_assert_true(is_function(rz_list_last_val(mod_a->public_functions), "end_a", 0x4567), "end_a");
		mu_assert_eq(rz_list_length(mod_a->referenced_functions), 1, "referenced functions");
		RzFlirtFunction *reference = rz_list_first_val(mod_a->referenced_functions);
		mu_assert_true(is_function(reference, "ref_a", 0x6010), "ref_a");
		mu_assert_false(reference->negative_offset, "positive offset");
		// Older versions have only one tail byte.
		mu_assert_eq(rz_list_length(mod_a->tail_bytes), version < 8 ? 1 : 2, "tail bytes");
		RzFlirtTailByte *tail = rz_list_first_val(mod_a->tail_bytes);
		mu_assert_eq(tail->value, 0xaa, "first tail byte");
		rz_sign_flirt_node_free(copy);
	}
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_sig_write_too_big_for_version(void) {
	const char *pats[] = {
		SIG_PRELUDE " 00 0000 12345 :0000 long_module\n---\n",
		SIG_PRELUDE " 00 0000 0040 :12345 far_function\n---\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pats); i++) {
		RzFlirtNode *node = parse_pat(pats[i]);
		mu_assert_notnull(node, "parsed pat");
		RzBuffer *buffer = rz_buf_new_with_bytes(NULL, 0);
		mu_assert_false(write_sig(node, buffer, 8), "more than 15 bits need version 9");
		rz_buf_free(buffer);
		RzFlirtNode *copy = sig_roundtrip(node, 9);
		RzFlirtModule *module = nth_module(copy, 0);
		mu_assert_notnull(module, "version 9");
		RzFlirtFunction *function = rz_list_first_val(module->public_functions);
		mu_assert_eq(module->length + function->offset, i ? 0x12385 : 0x12345, "the value is kept");
		rz_sign_flirt_node_free(copy);
		rz_sign_flirt_node_free(node);
	}
	mu_end;
}

bool test_flirt_sig_same_crc_other_length(void) {
	RzFlirtNode *node = parse_pat(
		SIG_PRELUDE " 04 1111 0040 :0000 mod_a\n" SIG_PRELUDE " 07 1111 0040 :0000 mod_b\n"
			    "---\n");
	mu_assert_notnull(node, "parsed pat");
	RzFlirtNode *copy = sig_roundtrip(node, 10);
	mu_assert_notnull(nth_module(copy, 1), "two modules");
	mu_assert_eq(nth_module(copy, 0)->crc_length, 4, "length of the first checksum");
	mu_assert_eq(nth_module(copy, 1)->crc_length, 7, "length of the second checksum");
	rz_sign_flirt_node_free(copy);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_sig_references(void) {
	static const ut8 sig[] = {
		SIG_V10_HEADER, SIG_ONE_MODULE, 0, 'f', 4, // f with references
		3, // references
		0x10, 3, 'a', 'b', 'c', // positive offset
		0x20, 4, 'd', 'e', 'f', 0, // a NUL at the end of the name: negative offset
		0x30, 0, 0 // no name
	};
	RzFlirtNode *node = parse_sig(sig, sizeof(sig));
	RzFlirtModule *module = nth_module(node, 0);
	mu_assert_notnull(module, "parsed sig");
	mu_assert_eq(rz_list_length(module->referenced_functions), 3, "references");
	RzFlirtFunction *positive = rz_list_get_n(module->referenced_functions, 0);
	RzFlirtFunction *negative = rz_list_get_n(module->referenced_functions, 1);
	RzFlirtFunction *unnamed = rz_list_get_n(module->referenced_functions, 2);
	mu_assert_true(is_function(positive, "abc", 0x10), "first reference");
	mu_assert_false(positive->negative_offset, "positive offset");
	mu_assert_true(is_function(negative, "def", 0x20), "second reference");
	mu_assert_true(negative->negative_offset, "negative offset");
	mu_assert_true(is_function(unnamed, "", 0x30), "third reference");
	mu_assert_false(unnamed->negative_offset, "no name");

	// Only the first reference is written.
	free(rz_list_pop_head(module->referenced_functions));
	RzFlirtNode *copy = sig_roundtrip(node, 10);
	mu_assert_notnull(nth_module(copy, 0), "written sig");
	negative = rz_list_first_val(nth_module(copy, 0)->referenced_functions);
	mu_assert_true(is_function(negative, "def", 0x20), "written reference");
	mu_assert_true(negative->negative_offset, "written negative offset");
	rz_sign_flirt_node_free(copy);

	// The NUL needs a place in the longest name that can be read.
	negative = rz_list_first_val(module->referenced_functions);
	memset(negative->name, 'n', RZ_FLIRT_NAME_MAX - 1);
	copy = sig_roundtrip(node, 10);
	mu_assert_notnull(nth_module(copy, 0), "written sig with a long name");
	negative = rz_list_first_val(nth_module(copy, 0)->referenced_functions);
	mu_assert_eq(strlen(negative->name), RZ_FLIRT_NAME_MAX - 2, "shortened name");
	mu_assert_true(negative->negative_offset, "negative offset of a long name");
	rz_sign_flirt_node_free(copy);

	free(rz_list_pop_head(module->referenced_functions));
	copy = sig_roundtrip(node, 10);
	mu_assert_notnull(nth_module(copy, 0), "written sig without name");
	mu_assert_true(is_function(rz_list_first_val(nth_module(copy, 0)->referenced_functions), "", 0x30), "written reference without name");
	rz_sign_flirt_node_free(copy);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_sig_public_names(void) {
	// A name that is too long, a function without a name and one after them.
	static const ut8 head[] = { SIG_V10_HEADER, SIG_ONE_MODULE, 0 };
	static const ut8 rest[] = { 1, 4, 0, 1, 4, 'e', 'n', 'd', 0 };
	const size_t name_length = RZ_FLIRT_NAME_MAX + 100;
	ut8 sig[sizeof(head) + RZ_FLIRT_NAME_MAX + 100 + sizeof(rest)];
	memcpy(sig, head, sizeof(head));
	memset(sig + sizeof(head), 'A', name_length);
	memcpy(sig + sizeof(head) + name_length, rest, sizeof(rest));
	RzFlirtNode *node = parse_sig(sig, sizeof(sig));
	RzFlirtModule *module = nth_module(node, 0);
	mu_assert_notnull(module, "parsed sig");
	mu_assert_eq(rz_list_length(module->public_functions), 3, "public functions");
	RzFlirtFunction *function = rz_list_first_val(module->public_functions);
	mu_assert_eq(strlen(function->name), RZ_FLIRT_NAME_MAX - 1, "shortened name");
	mu_assert_true(is_function(rz_list_get_n(module->public_functions, 1), "", 4), "no name");
	mu_assert_true(is_function(rz_list_get_n(module->public_functions, 2), "end", 8), "last function");

	RzFlirtNode *copy = sig_roundtrip(node, 10);
	mu_assert_notnull(nth_module(copy, 0), "written sig");
	module = nth_module(copy, 0);
	mu_assert_eq(rz_list_length(module->public_functions), 3, "written public functions");
	mu_assert_true(is_function(rz_list_get_n(module->public_functions, 1), "", 4), "written function without a name");
	mu_assert_true(is_function(rz_list_get_n(module->public_functions, 2), "end", 8), "written last function");
	rz_sign_flirt_node_free(copy);
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_sig_many_tail_bytes(void) {
	RzFlirtNode *node = parse_pat(SIG_PRELUDE " 04 1111 0040 :0000 mod AA\n---\n");
	mu_assert_notnull(node, "parsed pat");
	RzFlirtModule *module = nth_module(node, 0);
	for (ut32 i = 1; i < 0x4001; i++) {
		RzFlirtTailByte *tail = RZ_NEW0(RzFlirtTailByte);
		tail->offset = i;
		tail->value = i;
		rz_list_append(module->tail_bytes, tail);
	}
	// The number of tail bytes has 15 bits in version 8 and 9.
	for (ut8 version = 8; version <= 10; version++) {
		RzFlirtNode *copy = sig_roundtrip(node, version);
		mu_assert_notnull(nth_module(copy, 0), "written sig");
		RzList *tail_bytes = nth_module(copy, 0)->tail_bytes;
		mu_assert_eq(rz_list_length(tail_bytes), 0x4001, "number of tail bytes");
		RzFlirtTailByte *last = rz_list_last_val(tail_bytes);
		mu_assert_eq(last->offset, 0x4000, "last tail byte");
		rz_sign_flirt_node_free(copy);
	}
	rz_sign_flirt_node_free(node);
	mu_end;
}

bool test_flirt_sig_malformed_tree(void) {
	static const ut8 header[] = { SIG_V10_HEADER };
	// More nodes than an int can count.
	static const ut8 many_nodes[] = { SIG_V10_HEADER, 0xff, 0xff, 0xff, 0xff, 0xff };
	mu_assert_null(parse_sig(many_nodes, sizeof(many_nodes)), "nodes are missing");

	// Each node has an empty pattern and one child.
	const size_t depth = 1 << 20;
	const size_t length = sizeof(header) + 3 * depth;
	ut8 *nested = RZ_NEWS0(ut8, length);
	mu_assert_notnull(nested, "alloc nested");
	memcpy(nested, header, sizeof(header));
	for (size_t i = 0; i < depth; i++) {
		nested[sizeof(header) + 3 * i] = 1;
	}
	mu_assert_null(parse_sig(nested, length), "tree is too deep");
	free(nested);

	// The compression flag without anything to decompress.
	ut8 compressed[] = { SIG_V10_HEADER };
	compressed[16] = 0x10;
	rz_strbuf_init(&logged_errors);
	rz_log_add_callback(collect_errors);
	RzFlirtNode *node = parse_sig(compressed, sizeof(compressed));
	rz_log_del_callback(collect_errors);
	mu_assert_null(node, "nothing to decompress");
	mu_assert_streq(rz_strbuf_get(&logged_errors), "ERROR: FLIRT: the signature body is empty\n", "the only error");
	rz_strbuf_fini(&logged_errors);
	mu_end;
}

static bool add_function(RzAnalysis *analysis, const char *name, ut64 addr, ut64 size) {
	RzAnalysisFunction *f = rz_analysis_create_function(analysis, name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = size ? rz_analysis_create_block(analysis, addr, size) : NULL;
	if (bb) {
		rz_analysis_function_add_block(f, bb);
		rz_analysis_block_unref(bb);
	}
	return f && (bb || !size);
}

bool test_flirt_apply_unusual_functions(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_notnull(rz_core_file_open(core, "malloc://128", RZ_PERM_RWX, 0), "open malloc://128");
	rz_core_bin_load(core, "malloc://128", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	static const ut8 code[] = { 0x31, 0xc0, 0xc3, 0x90, 0x55, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	mu_assert_true(add_function(core->analysis, "fcn.no_blocks", 0x60, 0), "function without blocks");
	// The blocks of this function are more than INT_MAX bytes apart.
	mu_assert_true(add_function(core->analysis, "fcn.sparse", 0, 3), "sparse function");
	RzAnalysisBlock *far_block = rz_analysis_create_block(core->analysis, 0x90000000, 1);
	mu_assert_notnull(far_block, "far block");
	rz_analysis_function_add_block(rz_analysis_get_function_at(core->analysis, 0), far_block);
	rz_analysis_block_unref(far_block);
	mu_assert_true(add_function(core->analysis, "fcn.normal", 4, 3), "normal function");

	char *tmp = rz_file_temp("rz_test_flirt_unusual");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *path = rz_str_newf("%s.pat", tmp);
	free(tmp);
	const char *pat = "31C0C3 00 0000 0003 :0000 clear\n555DC3 00 0000 0003 :0000 nothing\n---\n";
	mu_assert_true(rz_file_dump(path, (const ut8 *)pat, (int)strlen(pat), false), "dump pat");
	bool applied = rz_sign_flirt_apply(core->analysis, path, RZ_FLIRT_SIG_ARCH_ANY);
	rz_file_rm(path);
	free(path);
	mu_assert_true(applied, "applied");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0)->name, "flirt.clear", "sparse function");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 4)->name, "flirt.nothing", "normal function");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x60)->name, "fcn.no_blocks", "function without blocks");
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_flirt_layout);
	mu_run_test(test_flirt_sig_roundtrip_all_versions);
	mu_run_test(test_flirt_sig_write_too_big_for_version);
	mu_run_test(test_flirt_sig_same_crc_other_length);
	mu_run_test(test_flirt_sig_references);
	mu_run_test(test_flirt_sig_public_names);
	mu_run_test(test_flirt_sig_many_tail_bytes);
	mu_run_test(test_flirt_sig_malformed_tree);
	mu_run_test(test_flirt_apply_unusual_functions);
	test_flirt_pat_run(parse_signature);
	test_flirt_pat_run(parse_comment);
	test_flirt_pat_run(parse_trailer);
	test_flirt_pat_run(parse_large_function);
	test_flirt_pat_run(parse_large_offset);
	test_flirt_pat_run(parse_multiline);
	mu_run_test(test_flirt_pat_unsorted_local_offsets_sig_roundtrip);
	mu_run_test(test_flirt_pat_unsorted_local_apply_no_delete);
	mu_run_test(test_flirt_sig_truncated_multimodule_no_double_free);
	mu_run_test(test_flirt_write_nondeflate_error_no_double_free);
	mu_run_test(test_flirt_pat_empty_lines);
	mu_run_test(test_flirt_pat_large_reference_offset);
	mu_run_test(test_flirt_pat_tail_offset_limit);
	mu_run_test(test_flirt_pat_partial_mask);
	mu_run_test(test_flirt_pat_optimize_nested_prefixes);
	mu_run_test(test_flirt_pat_optimize_long_patterns);
	mu_run_test(test_sigdb_merge_duplicates);
	mu_run_test(test_sigdb_list_without_path);
	mu_run_test(test_sigdb_load_long_path);
	mu_run_test(test_flirt_apply_without_functions);
	mu_run_test(test_flirt_sigdb_apply_failure);
	return tests_passed != tests_run;
}

mu_main(all_tests)
