// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"

#define HUNK_CODE    0x3e9
#define HUNK_DATA    0x3ea
#define HUNK_BSS     0x3eb
#define HUNK_RELOC32 0x3ec
#define HUNK_SYMBOL  0x3f0
#define HUNK_DEBUG   0x3f1
#define HUNK_END     0x3f2
#define HUNK_HEADER  0x3f3

#define NAME(a, b, c, d) ((ut32)(a) << 24 | (b) << 16 | (c) << 8 | (d))

static RzBin *bin;

/** Open a file of big endian numbers, \p cut bytes are missing at its end */
static RzBinObject *open_hunks(const ut32 *numbers, size_t count, size_t cut) {
	ut8 data[0x400] = { 0 };
	for (size_t i = 0; i < count && i < sizeof(data) / 4; i++) {
		rz_write_be32(data + i * 4, numbers[i]);
	}
	RzBuffer *buf = rz_buf_new_with_bytes(data, count * 4 - cut);
	bin = rz_bin_new();
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "hunk";
	opt.filename = "file.hunk";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o && bf->o->bin_obj ? bf->o : NULL;
}

#define OPEN(numbers, cut) open_hunks(numbers, RZ_ARRAY_SIZE(numbers), cut)

static bool test_hunk_file(void) {
	const ut32 numbers[] = {
		HUNK_HEADER, 1, NAME('l', 'i', 'b', 0), 0, 3, 0, 2, 2, 1, 4,
		HUNK_CODE, 2, 0x4e714e71, 0x4e714e75, // 0x30
		HUNK_RELOC32, 2, 1, 0, 4, 1, 2, 6, 0,
		HUNK_SYMBOL, 1, NAME('m', 'a', 'i', 'n'), 4, 2, NAME('s', 't', 'a', 'r'), NAME('t', 0, 0, 0), 0, 0,
		HUNK_END,
		HUNK_DATA, 0x40000001, 0x01020304, // 0x80
		HUNK_END,
		HUNK_BSS, 4,
		HUNK_SYMBOL, 1, NAME('b', 's', 's', 0), 8, 0,
		HUNK_END,
		HUNK_DEBUG, 1, 0xffffffff
	};
	RzBinObject *o = OPEN(numbers, 0);
	mu_assert_notnull(o, "loaded");
	const RzPVector *maps = rz_bin_object_get_maps(o);
	mu_assert_eq(rz_pvector_len(maps), 3, "maps");
	const RzBinMap *map = rz_pvector_at(maps, 0);
	mu_assert_streq(map->name, "hunk_0_code", "name of the code");
	mu_assert_eq(map->paddr, 0x30, "offset of the code");
	mu_assert_eq(map->vaddr, 0x8000, "address of the code");
	mu_assert_eq(map->vsize, 8, "size of the code");
	mu_assert_eq(map->perm, RZ_PERM_RX, "permissions of the code");
	map = rz_pvector_at(maps, 1);
	mu_assert_streq(map->name, "hunk_1_data", "name of the data");
	mu_assert_eq(map->paddr, 0x8c, "offset of the data");
	mu_assert_eq(map->vaddr, 0x8008, "address of the data");
	mu_assert_eq(map->psize, 4, "size of the data, without the memory flags");
	map = rz_pvector_at(maps, 2);
	mu_assert_streq(map->name, "hunk_2_bss", "name of the bss");
	mu_assert_eq(map->psize, 0, "size of the bss in the file");
	mu_assert_eq(map->vsize, 16, "size of the bss");
	const RzPVector *symbols = rz_bin_object_get_symbols(o);
	mu_assert_eq(rz_pvector_len(symbols), 3, "symbols");
	const RzBinSymbol *symbol = rz_pvector_at(symbols, 0);
	mu_assert_streq(symbol->name, "main", "first symbol");
	mu_assert_eq(symbol->vaddr, 0x8004, "address of the first symbol");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_FUNC_STR, "type of the first symbol");
	symbol = rz_pvector_at(symbols, 2);
	mu_assert_streq(symbol->name, "bss", "third symbol");
	mu_assert_eq(symbol->vaddr, 0x8014, "address of the third symbol");
	mu_assert_eq(o->relocs->relocs_count, 3, "relocations");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_entries(o)), 1, "entries");
	rz_bin_free(bin);
	mu_end;
}

// A name can not be read completely, or its offset is missing: the hunks before it do not count.
static bool test_hunk_cut_off(void) {
	const ut32 numbers[] = {
		HUNK_HEADER, 0, 1, 0, 0, 1,
		HUNK_CODE, 1, 0x4e714e75,
		HUNK_SYMBOL, 1, NAME('m', 'a', 'i', 'n'), 4, 0,
		HUNK_END
	};
	for (size_t cut = 1; cut < sizeof(numbers) - 4; cut++) {
		mu_assert_null(OPEN(numbers, cut), "file without the end of the hunk");
		rz_bin_free(bin);
	}
	mu_assert_notnull(OPEN(numbers, 0), "complete file");
	rz_bin_free(bin);
	const ut32 end_first[] = {
		HUNK_HEADER, 0, 1, 0, 0, 1,
		HUNK_CODE, 1, 0x4e714e75, HUNK_END,
		HUNK_SYMBOL, 1, NAME('m', 'a', 'i', 'n'), 4, 0
	};
	for (size_t cut = 5; cut < 12; cut++) {
		RzBinObject *o = OPEN(end_first, cut);
		mu_assert_notnull(o, "symbols behind the end of the hunk");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_symbols(o)), 0, "symbols");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_hunk_large_sizes(void) {
	const ut32 count[] = { HUNK_HEADER, 0, 0x02000000, 0, 0, 1, HUNK_CODE, 0, HUNK_END };
	mu_assert_null(OPEN(count, 0), "more hunks than the file has bytes");
	rz_bin_free(bin);
	// the size of the table does not fit into 32 bits
	const ut32 wrapped[] = { HUNK_HEADER, 0, 0x40000000, 0, 0, HUNK_CODE, 0, HUNK_END };
	mu_assert_null(OPEN(wrapped, 0), "size of the table with 34 bits");
	rz_bin_free(bin);
	// nor does the size of the name of the library
	const ut32 library[] = { HUNK_HEADER, 0x40000000, 0, 1, 0, 0, 1, HUNK_CODE, 0, HUNK_END };
	mu_assert_null(OPEN(library, 0), "size of the name with 34 bits");
	rz_bin_free(bin);
	mu_end;
}

// There are more hunks than the header has announced.
static bool test_hunk_more_than_announced(void) {
	for (ut32 count = 1; count < 10; count++) {
		ut32 numbers[5 + 10 * 4 + 5] = { HUNK_HEADER, 0, count, 0, count - 1 };
		size_t n = 5;
		for (ut32 i = 0; i < count; i++) {
			numbers[n++] = 1;
		}
		for (ut32 i = 0; i < count; i++) {
			numbers[n++] = HUNK_BSS;
			numbers[n++] = 1;
			numbers[n++] = HUNK_END;
		}
		numbers[n++] = HUNK_CODE;
		numbers[n++] = 1;
		numbers[n++] = 0x4e714e75;
		numbers[n++] = HUNK_END;
		RzBinObject *o = open_hunks(numbers, n, 0);
		mu_assert_notnull(o, "loaded");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_maps(o)), count, "maps");
		rz_bin_free(bin);
	}
	mu_end;
}

// More relocations than the file has bytes, in a buffer which can be read behind its end.
static bool test_hunk_relocs_in_overlay(void) {
	const ut32 numbers[] = {
		HUNK_HEADER, 0, 1, 0, 0, 1,
		HUNK_CODE, 1, 0x4e714e75, HUNK_END,
		HUNK_RELOC32, 0x100000, 0, 4, 8
	};
	ut8 data[sizeof(numbers)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(numbers); i++) {
		rz_write_be32(data + i * 4, numbers[i]);
	}
	RzBuffer *base = rz_buf_new_with_bytes(data, sizeof(data));
	RzBuffer *buf = rz_buf_new_sparse_overlay(base, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	bin = rz_bin_new();
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "hunk";
	opt.filename = "file.hunk";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "opened");
	mu_assert_notnull(bf->o->relocs, "relocations");
	mu_assert_eq(bf->o->relocs->relocs_count, 2, "relocations inside of the file");
	rz_buf_free(buf);
	rz_buf_free(base);
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_hunk_file);
	mu_run_test(test_hunk_cut_off);
	mu_run_test(test_hunk_large_sizes);
	mu_run_test(test_hunk_relocs_in_overlay);
	mu_run_test(test_hunk_more_than_announced);
	return tests_passed != tests_run;
}

mu_main(all_tests)
