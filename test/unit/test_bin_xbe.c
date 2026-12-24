// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/xbe/xbe.h"

/**
 * \file
 * Small generated executables of the Xbox.
 */

#define BASE         0x10000
#define ENTRY        0x20010
#define FIELDS       0x104 ///< Offset of the first field behind the signature
#define PE_DATA      (FIELDS + 11 * sizeof(ut32))
#define DEBUG_FIELDS (PE_DATA + RZ_ARRAY_SIZE(((xbe_header *)NULL)->pe_data) * sizeof(ut32))
#define NAMES        0x200
#define SECTIONS     0x400
#define LIBRARIES    0x500
#define DATA         0x600
#define THUNK_COUNT  2
#define FILE_SIZE    (DATA + 0x700)

typedef struct {
	ut32 ep_key, kt_key;
	ut32 vaddr, vsize; ///< Of the section with the kernel thunks
	size_t size;
} Options;

static const Options default_options = { XBE_EP_RETAIL, XBE_KP_RETAIL, 0x20000, 0x1000, FILE_SIZE };

static void put_field(ut8 *data, size_t offset, size_t index, ut32 value) {
	rz_write_le32(data + offset + index * sizeof(ut32), value);
}

static ut8 *new_xbe(const Options *options) {
	ut8 *data = calloc(1, options->size);
	memcpy(data, "XBEH", 4);
	data[4] = 1;
	put_field(data, FIELDS, 0, BASE);
	put_field(data, FIELDS, 4, 0x5f000000);
	put_field(data, FIELDS, 6, 2);
	put_field(data, FIELDS, 7, BASE + SECTIONS);
	put_field(data, FIELDS, 9, ENTRY ^ options->ep_key);
	put_field(data, DEBUG_FIELDS, 1, BASE + NAMES);
	put_field(data, DEBUG_FIELDS, 3, (options->vaddr + 0x20) ^ options->kt_key);
	put_field(data, DEBUG_FIELDS, 5, 1);
	put_field(data, DEBUG_FIELDS, 6, BASE + LIBRARIES);
	strcpy((char *)data + NAMES, "test.exe");
	strcpy((char *)data + NAMES + 0x10, ".text");
	const ut32 first[] = { SECTION_EXECUTABLE | SECTION_PRELOAD, BASE + 0x1000, 0x100, 0x10, 0x80, BASE + NAMES + 0x10 };
	const ut32 second[] = { SECTION_WRITEABLE, options->vaddr, options->vsize, DATA, 0x100, BASE + NAMES + 0x10 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(first); i++) {
		put_field(data, SECTIONS, i, first[i]);
		put_field(data, SECTIONS + sizeof(xbe_section), i, second[i]);
	}
	memcpy(data + LIBRARIES, "XAPILIBX", 8);
	rz_write_le16(data + LIBRARIES + 8, 1);
	rz_write_le16(data + LIBRARIES + 12, 5849);
	put_field(data, DATA + 0x20, 0, 0x80000001);
	put_field(data, DATA + 0x20, 1, 0x80000000 + XBE_MAX_THUNK);
	return data;
}

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "xbe";
	opt.filename = "file.xbe";
	return rz_bin_open_buf(bin, buf, &opt);
}

/** \brief Open the data and release it. */
static RzBinFile *open_xbe(RzBin *bin, ut8 *data, size_t size) {
	RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
	RzBinFile *bf = open_buffer(bin, buf);
	rz_buf_free(buf);
	return bf;
}

static bool check_symbols(RzBinFile *bf, ut32 vaddr) {
	mu_assert_notnull(bf->o->symbols, "symbols");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), THUNK_COUNT, "symbols");
	for (size_t i = 0; i < THUNK_COUNT; i++) {
		RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, i);
		mu_assert_streq(symbol->name, i ? "kt.MmDbgWriteCheck" : "kt.AvGetSavedDataAddress", "name of the symbol");
		mu_assert_eq(symbol->vaddr, vaddr + i * 4, "address of the symbol");
		mu_assert_eq(symbol->ordinal, i, "ordinal of the symbol");
	}
	return true;
}

static bool test_keys(void) {
	const ut32 keys[][2] = {
		{ XBE_EP_RETAIL, XBE_KP_RETAIL },
		{ XBE_EP_DEBUG, XBE_KP_DEBUG },
		{ XBE_EP_CHIHIRO, XBE_KP_CHIHIRO },
	};
	RzBin *bin = rz_bin_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		Options options = default_options;
		options.ep_key = keys[i][0];
		options.kt_key = keys[i][1];
		RzBinFile *bf = open_xbe(bin, new_xbe(&options), options.size);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
		RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->vaddr, ENTRY, "address of the entry");
		mu_assert_eq(entry->paddr, ENTRY - BASE, "offset of the entry");
		mu_assert_true(check_symbols(bf, options.vaddr + 0x20), "symbols");
	}
	rz_bin_free(bin);
	mu_end;
}

static bool test_content(void) {
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_xbe(bin, new_xbe(&default_options), FILE_SIZE);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->file, "test.exe", "name of the file");
	mu_assert_true(bf->o->info->is_signed, "signed");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 1, "libraries");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 0), "XAPILIBX 1.0.5849", "library");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, ".text.0", "name of the section");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions of the section");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_eq(section->vaddr, 0x20000, "address of the section");
	mu_assert_eq(section->perm, RZ_PERM_RW, "permissions of the section");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_json(structure);
	mu_assert_notnull(strstr(text, "\"readable\":\"PRELOAD | EXEC\""), "flags of a section");
	mu_assert_notnull(strstr(text, "\"name\":\"XAPILIBX\""), "library");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	mu_end;
}

/** The end of the section with the thunks does not fit into 32 bits. */
static bool test_section_at_end_of_memory(void) {
	Options options = default_options;
	options.vaddr = 0xfffff000;
	options.vsize = 0x1000;
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_xbe(bin, new_xbe(&options), options.size);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(check_symbols(bf, options.vaddr + 0x20), "symbols");
	rz_bin_free(bin);
	mu_end;
}

/** The size of the file is close to the address of the headers of the sections. */
static bool test_size_near_address_of_sections(void) {
	Options options = default_options;
	options.size = BASE + SECTIONS + sizeof(xbe_section);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_xbe(bin, new_xbe(&options), options.size);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(check_symbols(bf, options.vaddr + 0x20), "symbols");
	rz_bin_free(bin);
	mu_end;
}

static bool test_invalid(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_null(open_xbe(bin, new_xbe(&default_options), DEBUG_FIELDS), "truncated header");
	const ut32 counts[] = { 0x100, INT32_MAX, (ut32)INT32_MAX + 1, UT32_MAX };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
		ut8 *data = new_xbe(&default_options);
		put_field(data, FIELDS, 6, counts[i]);
		put_field(data, DEBUG_FIELDS, 5, counts[i]);
		RzBinFile *bf = open_xbe(bin, data, FILE_SIZE);
		mu_assert_notnull(bf, "opened");
		mu_assert_true(!bf->o->sections || rz_pvector_empty(bf->o->sections), "no sections");
		mu_assert_true(!bf->o->symbols || rz_pvector_empty(bf->o->symbols), "no symbols");
		mu_assert_eq(rz_pvector_len(bf->o->libs), (FILE_SIZE - LIBRARIES) / sizeof(xbe_lib), "libraries");
	}
	rz_bin_free(bin);
	mu_end;
}

/** A number of the header is missing in a sparse buffer, there are bytes before and behind it. */
static bool test_gap_in_header(void) {
	const size_t gap = FIELDS + 5 * sizeof(ut32);
	RzBin *bin = rz_bin_new();
	ut8 *data = new_xbe(&default_options);
	for (int with_gap = 0; with_gap < 2; with_gap++) {
		RzBuffer *buf = rz_buf_new_sparse(0);
		const size_t next = gap + (with_gap ? sizeof(ut32) : 0);
		mu_assert_eq(rz_buf_write_at(buf, 0, data, gap), gap, "bytes before the gap");
		mu_assert_eq(rz_buf_write_at(buf, next, data + next, FILE_SIZE - next), FILE_SIZE - next, "bytes behind the gap");
		RzBinFile *bf = open_buffer(bin, buf);
		mu_assert_eq(bf != NULL, !with_gap, "opened");
		rz_buf_free(buf);
	}
	free(data);
	rz_bin_free(bin);
	mu_end;
}

static size_t count_text(const char *text, const char *part) {
	size_t count = 0;
	for (; (text = strstr(text, part)); text++) {
		count++;
	}
	return count;
}

/** Reads behind the end of a sparse overlay succeed, so the counts are not limited by them. */
static bool test_counts_of_overlay(void) {
	RzBin *bin = rz_bin_new();
	ut8 *data = new_xbe(&default_options);
	put_field(data, FIELDS, 6, 100000);
	put_field(data, DEBUG_FIELDS, 5, 100000);
	RzBuffer *bytes = rz_buf_new_with_pointers(data, FILE_SIZE, true);
	RzBuffer *overlay = rz_buf_new_sparse_overlay(bytes, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	RzBinFile *bf = open_buffer(bin, overlay);
	mu_assert_notnull(bf, "opened");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_json(structure);
	rz_structured_data_free(structure);
	mu_assert_eq(count_text(text, "\"refcount\""), (FILE_SIZE - SECTIONS + sizeof(xbe_section) - 1) / sizeof(xbe_section), "sections before the end of the file");
	mu_assert_eq(count_text(text, "\"major\""), (FILE_SIZE - LIBRARIES) / sizeof(xbe_lib), "libraries before the end of the file");
	free(text);
	rz_buf_free(overlay);
	rz_buf_free(bytes);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_keys);
	mu_run_test(test_content);
	mu_run_test(test_section_at_end_of_memory);
	mu_run_test(test_size_near_address_of_sections);
	mu_run_test(test_invalid);
	mu_run_test(test_gap_in_header);
	mu_run_test(test_counts_of_overlay);
	return tests_passed != tests_run;
}

mu_main(all_tests)
