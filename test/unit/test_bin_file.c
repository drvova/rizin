// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

#define DATA_SIZE 0x1000

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static RzBinInfo *info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	ret->bits = 64;
	return ret;
}

static RzBinSection sections_mock[5];
static size_t sections_count;

static RzPVector /*<RzBinSection *>*/ *sections(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	for (size_t i = 0; i < sections_count; i++) {
		RzBinSection *section = RZ_NEW0(RzBinSection);
		*section = sections_mock[i];
		section->name = rz_str_dup(sections_mock[i].name);
		rz_pvector_push(ret, section);
	}
	return ret;
}

static RzPVector /*<RzBinMap *>*/ *maps(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	RzBinMap *map = RZ_NEW0(RzBinMap);
	map->psize = map->vsize = DATA_SIZE;
	map->vaddr = 0x10000;
	rz_pvector_push(ret, map);
	return ret;
}

// With the name of a real plugin, because only some formats are searched for the version of Go.
static RzBinPlugin mock_plugin = {
	.name = "elf",
	.desc = "Testing Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.info = info,
	.sections = sections,
	.maps = maps,
};

static RzBin *mock_bin(void) {
	RzBin *bin = rz_bin_new();
	rz_bin_plugin_del(bin, &mock_plugin);
	rz_bin_plugin_add(bin, &mock_plugin);
	return bin;
}

static RzBinFile *mock_file(RzBin *bin, const char *name, const ut8 *data) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, DATA_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "elf";
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

bool test_bin_file_delete(void) {
	sections_count = 0;
	ut8 data[DATA_SIZE] = { 0 };
	RzBin *bin = mock_bin();
	RzBinFile *first = mock_file(bin, "first", data);
	RzBinFile *same_name = mock_file(bin, "second", data);
	RzBinFile *second = mock_file(bin, "second", data);
	mu_assert_notnull(first, "first file");
	mu_assert_notnull(same_name, "file with the same name as the second one");
	mu_assert_notnull(second, "second file");
	mu_assert_streq(bin->file, "second", "name of the current file");
	const ut32 first_id = first->id;
	const ut32 second_id = second->id;

	// the name of the current file is kept if another file is deleted
	mu_assert_true(rz_bin_file_delete(bin, same_name), "delete");
	mu_assert_streq(bin->file, "second", "name of the current file");
	mu_assert_true(rz_bin_file_delete(bin, first), "delete");
	mu_assert_streq(bin->file, "second", "name of the current file");
	mu_assert_null(rz_id_storage_get(bin->ids, first_id), "id of a deleted file");
	mu_assert_ptreq(rz_id_storage_get(bin->ids, second_id), second, "id of the other file");
	mu_assert_false(rz_bin_file_close(bin, first_id), "close a deleted file");

	mu_assert_true(rz_bin_file_delete(bin, second), "delete");
	mu_assert_null(bin->cur, "current file");
	mu_assert_null(bin->file, "name of the current file");

	mu_assert_notnull(mock_file(bin, "third", data), "third file");
	mu_assert_eq(rz_bin_file_delete_all(bin), 1, "delete all");
	mu_assert_null(bin->file, "name of the current file");
	rz_bin_free(bin);
	mu_end;
}

static void count_event(RzEvent *ev, int type, void *user, void *data) {
	(*(int *)user)++;
}

bool test_bin_file_close(void) {
	sections_count = 0;
	ut8 data[DATA_SIZE] = { 0 };
	RzBin *bin = mock_bin();
	int events = 0;
	RzEventCallbackHandle handle = rz_event_hook(bin->event, RZ_EVENT_BIN_FILE_DEL, count_event, &events);
	RzBinFile *first = mock_file(bin, "first", data);
	RzBinFile *second = mock_file(bin, "second", data);
	const ut32 id = first->id;
	mu_assert_true(rz_bin_file_close(bin, id), "close");
	mu_assert_eq(events, 1, "event for the closed file");
	mu_assert_eq(rz_list_length(bin->binfiles), 1, "files");
	mu_assert_ptreq(rz_bin_file_find_by_id(bin, second->id), second, "other file");
	mu_assert_null(rz_bin_file_find_by_id(bin, id), "closed file");
	mu_assert_false(rz_bin_file_close(bin, id), "close it again");
	mu_assert_false(rz_bin_file_close(bin, -1), "invalid id");
	rz_event_unhook(bin->event, handle);
	rz_bin_free(bin);
	mu_end;
}

static RzPVector /*<RzBinString *>*/ *find_strings(RzBinFile *bf, RzBinStringSearchMode mode, size_t max_region_size, size_t raw_alignment) {
	RzBinStringSearchOpt opt;
	rz_bin_string_search_opt_init(&opt);
	opt.mode = mode;
	opt.max_region_size = max_region_size;
	opt.raw_alignment = raw_alignment;
	return rz_bin_file_strings(bf, &opt);
}

bool test_bin_file_strings_section_size(void) {
	ut8 data[DATA_SIZE] = { 0 };
	memcpy(data + 0x20, "hello world", 11);
	rz_write_le64(data + 0x100 + 16, 0x10020);
	memset(sections_mock, 0, sizeof(sections_mock));
	sections_mock[0].name = ".data";
	sections_mock[0].paddr = 0x10;
	sections_mock[0].vaddr = 0x10010;
	sections_mock[0].size = UT64_MAX - 7; // the end wraps around to 8
	sections_mock[0].is_data = true;
	sections_mock[1].name = "__cfstring";
	sections_mock[1].paddr = 0x100;
	sections_mock[1].vaddr = 0x10100;
	sections_mock[1].size = 1ULL << 48; // much more than the file has
	sections_count = 2;

	RzBin *bin = mock_bin();
	bin->filter_rules &= ~(ut64)RZ_BIN_REQ_STRINGS;
	RzBinFile *bf = mock_file(bin, "strings", data);
	mu_assert_notnull(bf, "file");
	RzPVector *strings = find_strings(bf, RZ_BIN_STRING_SEARCH_MODE_AUTO, 0, 8);
	mu_assert_notnull(strings, "strings");
	mu_assert_eq(rz_pvector_len(strings), 2, "strings");
	RzBinString *string = rz_pvector_at(strings, 0);
	mu_assert_streq(string->string, "hello world", "string");
	mu_assert_eq(string->paddr, 0x20, "paddr");
	mu_assert_eq(string->vaddr, 0x10020, "vaddr");
	string = rz_pvector_at(strings, 1);
	mu_assert_streq(string->string, "cstr.hello world", "string of the table");
	mu_assert_eq(string->vaddr, 0x10100, "vaddr of the table");
	rz_pvector_free(strings);
	rz_bin_free(bin);
	mu_end;
}

/// The result must not depend on the threads which found the strings.
bool test_bin_file_strings_overlap(void) {
	ut8 data[DATA_SIZE] = { 0 };
	memcpy(data + 0x20, "hello world", 11);
	memset(data + 0x200, 'x', 0x800);
	memset(sections_mock, 0, sizeof(sections_mock));
	for (size_t i = 0; i < 4; i++) {
		sections_mock[i].name = ".data";
		sections_mock[i].size = i == 3 ? DATA_SIZE : 0x24 + i * 2;
		sections_mock[i].is_data = true;
	}
	sections_mock[4].name = "__cfstring";
	sections_mock[4].paddr = 0x100;
	sections_mock[4].vaddr = 0x10100;
	sections_mock[4].size = 0x20;
	rz_write_le64(data + 0x100 + 16, 0x10020);
	sections_count = 5;

	RzBin *bin = mock_bin();
	bin->filter_rules &= ~(ut64)RZ_BIN_REQ_STRINGS;
	RzBinFile *bf = mock_file(bin, "strings", data);
	mu_assert_notnull(bf, "file");
	static const char *const expected[] = { "hell", "hello ", "hello wo", "hello world", "cstr.hello world" };
	for (size_t i = 0; i < 300; i++) {
		RzPVector *strings = find_strings(bf, RZ_BIN_STRING_SEARCH_MODE_AUTO, 0, 8);
		mu_assert_notnull(strings, "strings");
		mu_assert_eq(rz_pvector_len(strings), 6, "strings");
		for (size_t j = 0; j < RZ_ARRAY_SIZE(expected); j++) {
			RzBinString *string = rz_pvector_at(strings, j);
			mu_assert_streq(string->string, expected[j], "string");
		}
		rz_pvector_free(strings);
	}
	rz_bin_free(bin);
	mu_end;
}

bool test_bin_file_strings_raw(void) {
	ut8 data[DATA_SIZE] = { 0 };
	memcpy(data + 0x20, "hello world", 11);
	memcpy(data + DATA_SIZE - 7, "the end", 7);
	sections_count = 0;
	RzBin *bin = mock_bin();
	RzBinFile *bf = mock_file(bin, "strings", data);
	mu_assert_notnull(bf, "file");
	RzPVector *strings = find_strings(bf, RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY, 0, 0);
	mu_assert_notnull(strings, "strings without an alignment");
	mu_assert_eq(rz_pvector_len(strings), 2, "strings");
	mu_assert_streq(((RzBinString *)rz_pvector_at(strings, 1))->string, "the end", "string");
	rz_pvector_free(strings);
	rz_bin_free(bin);
	mu_end;
}

static char *go_compiler(const ut8 *data) {
	RzBin *bin = mock_bin();
	RzBinFile *bf = mock_file(bin, "go", data);
	char *compiler = bf && bf->o->info ? rz_str_dup(bf->o->info->compiler) : NULL;
	rz_bin_free(bin);
	return compiler;
}

bool test_bin_file_go(void) {
	memset(sections_mock, 0, sizeof(sections_mock));
	sections_mock[0].name = NULL;
	sections_mock[1].name = ".go.buildinfo";
	sections_mock[1].paddr = 0x100;
	sections_mock[1].size = 0x100;
	sections_mock[2].name = ".go.buildinfo";
	sections_mock[2].paddr = 0x300;
	sections_mock[2].size = 0x100;
	sections_count = 3;

	// The format since Go 1.18. The settings are between two magic numbers.
	static const char start[] = "\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
	static const char settings[] = "path\tcommand-line-arguments\nbuild\t-compiler=gc\nbuild\t-ldflags=\xc3\xbc";
	static const char end[] = "\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
	ut8 data[DATA_SIZE] = { 0 };
	ut8 *p = data + 0x100;
	memcpy(p, "\xff Go buildinf:\x08\x02", 16);
	p += 32;
	*p++ = 8;
	memcpy(p, "go1.18.1", 8);
	p += 8;
	*p++ = 16 + sizeof(settings) - 1 + 1 + 16;
	memcpy(p, start, 16);
	p += 16;
	memcpy(p, settings, sizeof(settings) - 1);
	p += sizeof(settings) - 1;
	*p++ = '\n';
	memcpy(p, end, 16);
	mu_assert_streq_free(go_compiler(data), "go1.18.1 (cmd -compiler=gc -ldflags=\xc3\xbc)", "inline strings");

	// Pointers to strings in both byte orders and sizes. The version of the first section is invalid.
	for (int i = 0; i < 4; i++) {
		const bool be = i & 1;
		const int size = i & 2 ? 8 : 4;
		memset(data, 0, sizeof(data));
		memcpy(data + 0x500, "go1.17", 6);
		memcpy(data + 0x540, "path\tmain", 9);
		for (int j = 0; j < 2; j++) {
			p = data + (j ? 0x300 : 0x100);
			memcpy(p, "\xff Go buildinf:", 14);
			p[14] = size;
			p[15] = be;
			rz_write_ble(p + 16, j ? 0x10400 : 0x90000, be, size * 8);
			rz_write_ble(p + 16 + size, 0x10440, be, size * 8);
		}
		rz_write_ble(data + 0x400, 0x10500, be, size * 8);
		rz_write_ble(data + 0x400 + size, 6, be, size * 8);
		rz_write_ble(data + 0x440, 0x10540, be, size * 8);
		rz_write_ble(data + 0x440 + size, 9, be, size * 8);
		mu_assert_streq_free(go_compiler(data), "go1.17 (path main)", "pointers to strings");
		// no version at all
		memset(data + 0x300, 0, 0x100);
		mu_assert_null(go_compiler(data), "no version");
	}
	mu_end;
}

bool test_bin_file_sdb_released(void) {
	// The Java plugin returns the database of the file as the one of the object
	ut8 raw[64] = { 0xca, 0xfe, 0xba, 0xbe };
	raw[7] = 52; // major version
	raw[9] = 1; // the constant pool is empty
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "file";
	opt.pluginname = "java";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open");
	mu_assert_ptreq(sdb_ns(bf->sdb, "info", 0), bf->sdb, "the database contains itself");
	Sdb *sdb = bf->sdb;
	sdb->refs++;
	rz_bin_free(bin);
	mu_assert_eq(sdb->refs, 1, "the file does not keep the database");
	sdb_free(sdb);
	rz_buf_free(buf);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_bin_file_delete);
	mu_run_test(test_bin_file_close);
	mu_run_test(test_bin_file_strings_section_size);
	mu_run_test(test_bin_file_strings_overlap);
	mu_run_test(test_bin_file_strings_raw);
	mu_run_test(test_bin_file_go);
	mu_run_test(test_bin_file_sdb_released);
	return tests_passed != tests_run;
}

mu_main(all_tests)
