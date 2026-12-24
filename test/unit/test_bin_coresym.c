// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/mach0/coresymbolication.h"
#include "minunit.h"

#define NAME          "/private/var/containers/App"
#define NAME_LEN      28
#define DRAGONS       (0x40 + 16 + NAME_LEN + 4) // 4 to keep it aligned
#define ELEMENT       (DRAGONS + 16)
#define HEADER_SIZE   0x58
#define STRINGS       0x400
#define ELEMENT_SIZE  0x600
#define FILE_SIZE     (ELEMENT + ELEMENT_SIZE)
#define ARM64_CPUTYPE 0x0100000c

typedef struct {
	ut8 raw[FILE_SIZE];
	int bits;
	ut32 at; ///< offset of the next entry in the element
	ut32 next_string;
} File;

static ut32 string(File *f, const char *text) {
	const ut32 at = f->next_string;
	strcpy((char *)f->raw + ELEMENT + at, text);
	f->next_string += strlen(text) + 1;
	return at;
}

static void w32(File *f, ut32 value) {
	rz_write_le32(f->raw + ELEMENT + f->at, value);
	f->at += 4;
}

static void word(File *f, ut64 value) {
	rz_write_ble(f->raw + ELEMENT + f->at, value, false, f->bits);
	f->at += f->bits / 8;
}

static void set_header(File *f, size_t field, ut32 value) {
	rz_write_le32(f->raw + ELEMENT + field, value);
}

static void segment(File *f, const char *name, ut64 address, ut64 size) {
	rz_write_le64(f->raw + ELEMENT + f->at, address);
	rz_write_le64(f->raw + ELEMENT + f->at + 8, size);
	strncpy((char *)f->raw + ELEMENT + f->at + 16, name, 16);
	f->at += 32;
}

static void section(File *f, const char *name, ut64 address, ut64 size) {
	const ut32 start = f->at;
	word(f, address);
	word(f, size);
	word(f, string(f, name) - start);
	f->at = start + (f->bits == 32 ? 0x10 : 0x18);
}

static void symbol(File *f, ut32 address, ut32 size, const char *name, const char *mangled) {
	const ut32 start = f->at;
	w32(f, address);
	w32(f, size);
	w32(f, 0);
	w32(f, string(f, name) - start);
	w32(f, string(f, mangled) - start);
	w32(f, 0);
}

// Two segments behind __PAGEZERO, a section, two symbols, one with a line, and a line info
static void init_file(File *f, int bits) {
	memset(f, 0, sizeof(*f));
	f->bits = bits;
	f->next_string = STRINGS;
	memcpy(f->raw, "\x02\xff\x01\xff", 4);
	rz_write_le32(f->raw + 4, 1);
	rz_write_le32(f->raw + 0x40, bits == 64 ? ARM64_CPUTYPE : 12);
	rz_write_le32(f->raw + 0x44, 9);
	rz_write_le32(f->raw + 0x4c, NAME_LEN + 4);
	strcpy((char *)f->raw + 0x50, NAME);
	memcpy(f->raw + DRAGONS, "\x1a\x2b\xb2\xa1", 4);
	memcpy(f->raw + DRAGONS + 8, "\x1a\x2b\xb2\xa1", 4);

	const ut32 counts[] = { 1, ELEMENT_SIZE, 3, 1, 2, 1, 1 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
		set_header(f, i * 4, counts[i]);
	}
	set_header(f, offsetof(RzCoreSymCacheElementHdr, file_name_off), string(f, "file"));
	set_header(f, offsetof(RzCoreSymCacheElementHdr, version_off), string(f, "1.2"));
	f->at = HEADER_SIZE;
	segment(f, "__PAGEZERO", 0, 0x10000);
	segment(f, "__TEXT", 0, 0x4000);
	segment(f, "__DATA", 0x20000, 0x1000);
	section(f, "__TEXT.__text", 0x1000, 0x800);
	symbol(f, 0x1010, 0x20, "first", "_first");
	symbol(f, 0x1100, 0x10, "second()", "_Z6secondv");
	const ut32 lined = f->at;
	symbol(f, 0x1200, 0, "lined", "_lined");
	w32(f, string(f, "lined.c") - lined);
	w32(f, 12);
	w32(f, 3);
	const ut32 line = f->at;
	w32(f, 0x1010);
	w32(f, 8);
	w32(f, string(f, "first.c") - line);
	w32(f, 42);
	w32(f, 7);
}

static RzCoreSymCacheElement *parse_element(File *f, ut64 size) {
	RzBuffer *buf = rz_buf_new_with_bytes(f->raw, size);
	RzCoreSymCacheElement *element = rz_coresym_cache_element_new(NULL, buf, ELEMENT, f->bits, NULL);
	rz_buf_free(buf);
	return element;
}

static bool check_element(int bits) {
	File f;
	init_file(&f, bits);
	RzCoreSymCacheElement *e = parse_element(&f, FILE_SIZE);
	mu_assert_notnull(e, "element");
	mu_assert_streq(e->file_name, "file", "file name");
	mu_assert_streq(e->binary_version, "1.2", "version");
	mu_assert_eq(e->hdr->n_segments, 3, "segments");
	mu_assert_streq(e->segments[1].name, "__TEXT", "segment");
	mu_assert_eq(e->segments[1].vaddr, 0x10000, "behind __PAGEZERO");
	mu_assert_eq(e->segments[2].vaddr, 0x20000, "segment with an address");
	mu_assert_streq(e->sections[0].name, "__TEXT.__text", "section");
	mu_assert_eq(e->sections[0].vaddr, 0x11000, "address of the section");
	mu_assert_eq(e->sections[0].size, 0x800, "size of the section");
	mu_assert_streq(e->symbols[1].name, "second()", "symbol");
	mu_assert_streq(e->symbols[1].mangled_name, "_Z6secondv", "mangled name");
	mu_assert_streq(e->lined_symbols[0].flc.file, "lined.c", "file of a symbol");
	mu_assert_eq(e->lined_symbols[0].flc.line, 12, "line of a symbol");
	mu_assert_streq(e->line_info[0].flc.file, "first.c", "file of a line");
	mu_assert_eq(rz_coresym_cache_element_pa2va(e, 0x1010), 0x11010, "pa2va");
	mu_assert_eq(rz_coresym_cache_element_pa2va(e, 0x9000), 0x9000, "not in a segment");
	rz_coresym_cache_element_free(e);
	return true;
}

bool test_coresym_element(void) {
	if (!check_element(32) || !check_element(64)) {
		return false;
	}
	mu_end;
}

bool test_coresym_invalid_header(void) {
	File f;
	init_file(&f, 64);
	set_header(&f, offsetof(RzCoreSymCacheElementHdr, version), 2);
	mu_assert_null(parse_element(&f, FILE_SIZE), "version");
	init_file(&f, 64);
	set_header(&f, offsetof(RzCoreSymCacheElementHdr, size), 0);
	mu_assert_null(parse_element(&f, FILE_SIZE), "size 0");
	set_header(&f, offsetof(RzCoreSymCacheElementHdr, size), ELEMENT_SIZE + 1);
	mu_assert_null(parse_element(&f, FILE_SIZE), "size larger than the file");
	mu_assert_null(parse_element(&f, ELEMENT + 0x20), "truncated header");
	mu_end;
}

bool test_coresym_large_counts(void) {
	File f;
	init_file(&f, 64);
	for (size_t i = 2; i < 7; i++) {
		// the table of each count reaches the end of the element, the ones behind it are empty
		init_file(&f, 64);
		set_header(&f, i * 4, UT32_MAX);
		rz_coresym_cache_element_free(parse_element(&f, FILE_SIZE));
	}
	mu_end;
}

bool test_coresym_plugin(void) {
	File f;
	init_file(&f, 64);
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes(f.raw, FILE_SIZE);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "symbols";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "open");
	mu_assert_streq(bf->o->plugin->name, "symbols", "plugin");
	mu_assert_streq(bf->o->info->arch, "arm", "arch");
	mu_assert_eq(bf->o->info->bits, 64, "bits");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "segments and sections");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "symbols");
	RzBinSymbol *sym = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(sym->name, "_lined", "symbols with a line first");
	mu_assert_streq(sym->dname, "lined", "demangled name");
	mu_assert_eq(sym->vaddr, 0x11200, "vaddr");
	mu_assert_notnull(bf->o->lines, "lines");
	mu_assert_eq(bf->o->lines->samples_count, 4, "samples");
	mu_assert_eq(bf->o->lines->samples[0].line, 42, "first sample");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_json(structure);
	mu_assert_notnull(strstr(text, "\"name\":\"" NAME "\""), "name of the binary");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	mu_end;
}

bool test_coresym_truncated_files(void) {
	File f;
	init_file(&f, 64);
	for (ut64 size = 0; size < ELEMENT + HEADER_SIZE; size += 3) {
		RzBin *bin = rz_bin_new();
		RzBuffer *buf = rz_buf_new_with_bytes(f.raw, size);
		const RzBinPlugin *plugin = rz_bin_plugin_get(bin, "symbols");
		mu_assert_notnull(plugin, "plugin");
		mu_assert_eq(plugin->check_buffer(buf), size >= 4, "magic");
		RzBinObject obj = { 0 };
		mu_assert_false(plugin->load_buffer(NULL, &obj, buf, NULL), "truncated");
		rz_buf_free(buf);
		rz_bin_free(bin);
	}
	mu_end;
}

#define check_offset(type, field, offset) mu_assert_eq(offsetof(type, field), offset, #type "." #field)

bool test_coresym_layout(void) {
	mu_assert_eq(sizeof(RzCoreSymCacheElementHdr), 88, "header");
	check_offset(RzCoreSymCacheElementHdr, file_name_off, 40);
	check_offset(RzCoreSymCacheElementHdr, uuid, 52);
	check_offset(RzCoreSymCacheElementHdr, strings_off, 80);
	mu_assert_eq(sizeof(RzCoreSymCacheElementSegment), 40, "segment");
	check_offset(RzCoreSymCacheElementSegment, name, 32);
	mu_assert_eq(sizeof(RzCoreSymCacheElementSection), 32, "section");
	check_offset(RzCoreSymCacheElementSection, name, 24);
	mu_assert_eq(sizeof(RzCoreSymCacheElementFLC), 16, "file, line, column");
	mu_assert_eq(sizeof(RzCoreSymCacheElementLineInfo), 24, "line info");
	check_offset(RzCoreSymCacheElementLineInfo, flc, 8);
	mu_assert_eq(sizeof(RzCoreSymCacheElementSymbol), 40, "symbol");
	check_offset(RzCoreSymCacheElementSymbol, name, 16);
	check_offset(RzCoreSymCacheElementSymbol, unk2, 32);
	mu_assert_eq(sizeof(RzCoreSymCacheElementLinedSymbol), 56, "symbol with a line");
	check_offset(RzCoreSymCacheElementLinedSymbol, flc, 40);
	mu_assert_eq(sizeof(RzCoreSymCacheElement), 64, "element");
	check_offset(RzCoreSymCacheElement, segments, 24);
	check_offset(RzCoreSymCacheElement, line_info, 56);
	mu_end;
}

int all_tests() {
	mu_run_test(test_coresym_element);
	mu_run_test(test_coresym_invalid_header);
	mu_run_test(test_coresym_large_counts);
	mu_run_test(test_coresym_plugin);
	mu_run_test(test_coresym_truncated_files);
	mu_run_test(test_coresym_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
