// SPDX-FileCopyrightText: 2026 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "../../librz/bin/format/xnu/rz_cf_dict.h"
#include "../../subprojects/yxml/yxml.h"
#include "minunit.h"

static RzCFValueDict *parse_data(const char *b64) {
	char *xml = rz_str_newf("<dict><key>k</key><data>%s</data></dict>", b64);
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)xml, strlen(xml));
	RzCFValueDict *dict = rz_cf_value_dict_parse(buf, 0, strlen(xml), RZ_CF_OPTION_NONE);
	rz_buf_free(buf);
	free(xml);
	return dict;
}

static RzBuffer *get_data(RzCFValueDict *dict) {
	if (!dict || rz_list_length(dict->pairs) != 1) {
		return NULL;
	}
	RzCFKeyValue *kv = rz_list_get_n(dict->pairs, 0);
	if (!kv->value || kv->value->type != RZ_CF_DATA) {
		return NULL;
	}
	return ((RzCFValueData *)kv->value)->value;
}

static bool check_data(const char *b64, const ut8 *expect, ut64 expect_len) {
	RzCFValueDict *dict = parse_data(b64);
	mu_assert_notnull(dict, "dict parsed");
	RzBuffer *data = get_data(dict);
	mu_assert_notnull(data, "data value");
	mu_assert_eq(rz_buf_size(data), expect_len, "decoded size");
	ut8 got[64] = { 0 };
	mu_assert_eq(rz_buf_read_at(data, 0, got, expect_len), expect_len, "read decoded");
	mu_assert_memeq(got, expect, expect_len, "decoded bytes");
	rz_cf_value_dict_free(dict);
	return true;
}

bool test_cf_dict_data_partial_group(void) {
	// 40 bytes of 0xff are 52 base64 chars + "/w" (4k+2) or "//8" (4k+3).
	// The decode buffer used to be (len / 4) * 3 + 1 bytes, too small for
	// the last partial group.
	ut8 ff[42];
	memset(ff, 0xff, sizeof(ff));
	char b64[64] = { 0 };
	memset(b64, '/', 52);
	strcpy(b64 + 52, "/w");
	if (!check_data(b64, ff, 40)) {
		return false;
	}
	strcpy(b64 + 52, "//8");
	if (!check_data(b64, ff, 41)) {
		return false;
	}
	strcpy(b64 + 52, "////");
	if (!check_data(b64, ff, 42)) {
		return false;
	}
	mu_end;
}

bool test_cf_dict_data_invalid(void) {
	// One trailing base64 char cannot be decoded: the plist is rejected.
	RzCFValueDict *dict = parse_data("QUJD/");
	mu_assert_null(dict, "invalid data rejected");
	mu_end;
}

static void append_value(RzStrBuf *sb, RzCFValue *value) {
	RzListIter *it;
	switch (value->type) {
	case RZ_CF_DICT: {
		RzCFKeyValue *kv;
		rz_strbuf_append(sb, "{");
		rz_list_foreach (((RzCFValueDict *)value)->pairs, it, kv) {
			rz_strbuf_appendf(sb, "%s:", kv->key ? kv->key : "(no key)");
			append_value(sb, kv->value);
			rz_strbuf_append(sb, ";");
		}
		rz_strbuf_append(sb, "}");
		break;
	}
	case RZ_CF_ARRAY: {
		RzCFValue *item;
		rz_strbuf_append(sb, "[");
		rz_list_foreach (((RzCFValueArray *)value)->values, it, item) {
			append_value(sb, item);
			rz_strbuf_append(sb, ";");
		}
		rz_strbuf_append(sb, "]");
		break;
	}
	case RZ_CF_STRING:
		rz_strbuf_appendf(sb, "'%s'", ((RzCFValueString *)value)->value);
		break;
	case RZ_CF_INTEGER:
		rz_strbuf_appendf(sb, "%" PFMT64u, ((RzCFValueInteger *)value)->value);
		break;
	case RZ_CF_DATA:
		rz_strbuf_appendf(sb, "data(%" PFMT64u ")", rz_buf_size(((RzCFValueData *)value)->value));
		break;
	case RZ_CF_NULL:
		rz_strbuf_append(sb, "null");
		break;
	case RZ_CF_TRUE:
		rz_strbuf_append(sb, "true");
		break;
	case RZ_CF_FALSE:
		rz_strbuf_append(sb, "false");
		break;
	default:
		rz_strbuf_append(sb, "invalid");
		break;
	}
}

// \return the parsed XML in a short notation, or NULL if it was rejected
static char *parse_to_text(const char *xml, int options) {
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)xml, strlen(xml));
	RzCFValueDict *dict = rz_cf_value_dict_parse(buf, 0, strlen(xml), options);
	rz_buf_free(buf);
	if (!dict) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	append_value(&sb, (RzCFValue *)dict);
	rz_cf_value_dict_free(dict);
	return rz_strbuf_drain_nofree(&sb);
}

#define assert_parsed(xml, options, expect, message) \
	do { \
		char *text = parse_to_text(xml, options); \
		mu_assert_notnull(text, message); \
		mu_assert_streq_free(text, expect, message); \
	} while (0)

#define assert_rejected(xml, options, message) \
	do { \
		char *text = parse_to_text(xml, options); \
		mu_assert_null(text, message); \
	} while (0)

bool test_cf_dict_values(void) {
	assert_parsed("<dict><key>a</key><string>x</string><key>b</key><integer size=\"32\">0x10</integer>"
		      "<key>c</key><true/><key>d</key><false/><key>e</key><data>QUJD</data>"
		      "<key>f</key><array><string/><dict/></array></dict>",
		RZ_CF_OPTION_NONE, "{a:'x';b:16;c:true;d:false;e:data(3);f:[null;{};];}", "all types");
	assert_parsed("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a</key><true/></dict></plist>",
		RZ_CF_OPTION_NONE, "{a:true;}", "plist element");
	assert_rejected("<array><true/></array>", RZ_CF_OPTION_NONE, "root is not a dict");
	assert_rejected("<dict><key></key><true/></dict>", RZ_CF_OPTION_NONE, "empty key");
	assert_rejected("<dict><key>a</key>", RZ_CF_OPTION_NONE, "truncated");
	assert_rejected("<dict><key>a</key><array><dict><key>b</key><string>c</string>", RZ_CF_OPTION_NONE, "truncated, nested");
	mu_end;
}

bool test_cf_dict_whitespace(void) {
	assert_parsed("<dict>\n\t<key>a</key>\n\t<string>x y</string>\n\t<key>b</key>\n\t<array>\n\t\t<integer>1</integer>\n\t</array>\n</dict>\n",
		RZ_CF_OPTION_NONE, "{a:'x y';b:[1;];}", "text between the elements is not a part of the next one");
	assert_parsed("<dict>\n<key>a</key>\n<string ID=\"0\">x</string>\n<key>b</key>\n<string IDREF=\"0\"/>\n</dict>",
		RZ_CF_OPTION_SUPPORT_IDREF, "{a:'x';b:'x';}", "text before an element with ID and IDREF");
	mu_end;
}

bool test_cf_dict_unpaired_keys(void) {
	assert_rejected("<dict><key>a</key><true/><false/></dict>", RZ_CF_OPTION_NONE, "two values for a key");
	assert_rejected("<dict><true/></dict>", RZ_CF_OPTION_NONE, "value without a key");
	assert_parsed("<dict><key>a</key><key>b</key><true/></dict>", RZ_CF_OPTION_NONE, "{b:true;}", "key without a value");
	assert_parsed("<dict><key>a</key><data>QUJD</data><key>b</key><true/></dict>",
		RZ_CF_OPTION_SKIP_NSDATA, "{b:true;}", "skipped data");
	mu_end;
}

bool test_cf_dict_unknown_elements(void) {
	assert_parsed("<dict><key>a</key><real>1.5</real><key>b</key><true/></dict>",
		RZ_CF_OPTION_NONE, "{b:true;}", "unknown element in a dict");
	assert_parsed("<dict><key>a</key><array><date>x</date><true/></array></dict>",
		RZ_CF_OPTION_NONE, "{a:[true;];}", "unknown element in an array");
	assert_parsed("<plist><foo/><dict><key>a</key><true/></dict></plist>",
		RZ_CF_OPTION_NONE, "{a:true;}", "unknown element before the dict");
	assert_parsed("<dict><key>a</key><string><dict><key>b</key><true/></dict></string></dict>",
		RZ_CF_OPTION_NONE, "{a:null;}", "elements in a string");
	assert_rejected("<foo/>", RZ_CF_OPTION_NONE, "only an unknown element");
	mu_end;
}

bool test_cf_dict_idref(void) {
	const int options = RZ_CF_OPTION_SKIP_NSDATA | RZ_CF_OPTION_SUPPORT_IDREF;
	assert_parsed("<dict><key>a</key><dict ID=\"0\"><key>x</key><string>1</string><key>y</key><integer>2</integer></dict>"
		      "<key>b</key><dict IDREF=\"0\"/></dict>",
		options, "{a:{x:'1';y:2;};b:{x:'1';y:2;};}", "dict with elements");
	assert_parsed("<dict><key>a</key><array ID=\"0\"><true/><string/></array><key>b</key><array IDREF=\"0\"/></dict>",
		options, "{a:[true;null;];b:[true;null;];}", "array");
	// the IDs are assigned to the start of the elements, those of the parents are not known yet
	assert_parsed("<dict ID=\"0\"><key>a</key><array ID=\"1\"><string ID=\"2\">x</string><string ID=\"3\">y</string>"
		      "<string IDREF=\"2\"/><string IDREF=\"3\"/></array></dict>",
		options, "{a:['x';'y';'x';'y';];}", "reference inside of elements with an ID");
	assert_rejected("<dict><key>a</key><array ID=\"0\"><array IDREF=\"0\"/></array></dict>", options, "cycle");
	assert_rejected("<dict><key>a</key><string IDREF=\"7\"/></dict>", options, "missing");
	assert_rejected("<dict><key>a</key><true ID=\"0\"/><key>b</key><dict IDREF=\"0\"><key>c</key><true/></dict></dict>", options, "IDREF with elements");
	assert_rejected("<dict><key>a</key><true ID=\"0\"/><key>b</key><array IDREF=\"0\"><true/></array></dict>", options, "array IDREF with elements");
	assert_rejected("<dict><key>a</key><true ID=\"0\"/><key>b</key><string IDREF=\"0\">c</string></dict>", options, "IDREF with content");
	// the target is not part of the result
	assert_parsed("<dict><key>a</key><string><true ID=\"0\"/></string><key>b</key><true IDREF=\"0\"/></dict>",
		options, "{a:null;b:true;}", "target in a string");
	assert_parsed("<dict><key>a</key><string ID=\"0\">x</string><key>b</key><string IDREF=\"0\"/></dict>",
		RZ_CF_OPTION_NONE, "{a:'x';b:null;}", "IDs are not supported without the option");
	mu_end;
}

bool test_cf_dict_idref_expansion(void) {
	// each array has 8 references to the previous one: 8^20 values
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "<dict><key>a</key><true ID=\"0\"/>");
	for (int i = 1; i <= 20; i++) {
		rz_strbuf_appendf(&sb, "<key>a</key><array ID=\"%d\">", i);
		for (int j = 0; j < 8; j++) {
			rz_strbuf_appendf(&sb, "<array IDREF=\"%d\"/>", i - 1);
		}
		rz_strbuf_append(&sb, "</array>");
	}
	rz_strbuf_append(&sb, "</dict>");
	char *xml = rz_strbuf_drain_nofree(&sb);
	assert_rejected(xml, RZ_CF_OPTION_SUPPORT_IDREF, "exponential size");
	free(xml);
	mu_end;
}

// Each of `n_links` dicts has a reference to the previous one behind `depth` nested dicts
static char *nested_references(int n_links, int depth) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "<dict><key>a</key><true ID=\"0\"/>");
	for (int i = 1; i <= n_links; i++) {
		rz_strbuf_appendf(&sb, "<key>a</key><dict ID=\"%d\">", i);
		for (int j = 0; j < depth; j++) {
			rz_strbuf_append(&sb, "<key>a</key><dict>");
		}
		rz_strbuf_appendf(&sb, "<key>a</key><%s IDREF=\"%d\"/>", i > 1 ? "dict" : "true", i - 1);
		for (int j = 0; j <= depth; j++) {
			rz_strbuf_append(&sb, "</dict>");
		}
	}
	rz_strbuf_append(&sb, "</dict>");
	return rz_strbuf_drain_nofree(&sb);
}

bool test_cf_dict_idref_depth(void) {
	// 80000 nested dicts, whose recursive release needs more than 8 MiB of the stack
	char *xml = nested_references(100, 800);
	assert_rejected(xml, RZ_CF_OPTION_SUPPORT_IDREF, "too many nested elements");
	free(xml);

	xml = nested_references(10, 50);
	char *text = parse_to_text(xml, RZ_CF_OPTION_SUPPORT_IDREF);
	mu_assert_notnull(text, "nested references");
	free(text);
	free(xml);
	mu_end;
}

bool test_cf_dict_layout(void) {
	mu_assert_eq(sizeof(RzCFValue), 4, "RzCFValue");
	mu_assert_eq(sizeof(RzCFKeyValue), 2 * sizeof(void *), "RzCFKeyValue");
	mu_assert_eq(rz_offsetof(RzCFKeyValue, value), sizeof(void *), "RzCFKeyValue.value");
	mu_assert_eq(rz_offsetof(RzCFValueDict, pairs), sizeof(void *), "RzCFValueDict.pairs");
	mu_assert_eq(rz_offsetof(RzCFValueArray, values), sizeof(void *), "RzCFValueArray.values");
	mu_assert_eq(rz_offsetof(RzCFValueString, value), sizeof(void *), "RzCFValueString.value");
	mu_assert_eq(rz_offsetof(RzCFValueInteger, value), 8, "RzCFValueInteger.value");
	mu_assert_eq(rz_offsetof(RzCFValueData, value), sizeof(void *), "RzCFValueData.value");
	mu_assert_eq(sizeof(RzCFValueBool), 4, "RzCFValueBool");
	mu_assert_eq(sizeof(RzCFValueNULL), 4, "RzCFValueNULL");
	mu_assert_eq(RZ_CF_FALSE, 8, "RZ_CF_FALSE");

	// the Odin version of the parser has its own declaration of these types
	if (sizeof(void *) == 8) {
		mu_assert_eq(offsetof(yxml_t, attr), 16, "yxml_t.attr");
		mu_assert_eq(offsetof(yxml_t, line), 48, "yxml_t.line");
		mu_assert_eq(offsetof(yxml_t, stack), 56, "yxml_t.stack");
		mu_assert_eq(offsetof(yxml_t, string), 96, "yxml_t.string");
		mu_assert_eq(sizeof(yxml_t), 104, "yxml_t");
	}
	mu_assert_eq(YXML_EEOF, -5, "YXML_EEOF");
	mu_assert_eq(YXML_ESYN, -1, "YXML_ESYN");
	mu_assert_eq(YXML_ELEMSTART, 1, "YXML_ELEMSTART");
	mu_assert_eq(YXML_PIEND, 9, "YXML_PIEND");
	mu_end;
}

int all_tests() {
	mu_run_test(test_cf_dict_data_partial_group);
	mu_run_test(test_cf_dict_data_invalid);
	mu_run_test(test_cf_dict_values);
	mu_run_test(test_cf_dict_whitespace);
	mu_run_test(test_cf_dict_unpaired_keys);
	mu_run_test(test_cf_dict_unknown_elements);
	mu_run_test(test_cf_dict_idref);
	mu_run_test(test_cf_dict_idref_expansion);
	mu_run_test(test_cf_dict_idref_depth);
	mu_run_test(test_cf_dict_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
