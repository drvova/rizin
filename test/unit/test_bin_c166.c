// SPDX-FileCopyrightText: 2026 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

/**
 * The c166 raw loader walks the vector table in steps of 4 bytes.
 * When every slot is a jmp (0xFA), the walk must stop at the end of
 * the buffer and must not read buf[size] (or buf[size + 4]).
 * The buffer is allocated with its exact size, so ASan reports any read
 * past the end.
 */
static bool test_c166_vector_table_end(void) {
	ut8 data[64];
	for (size_t i = 0; i < sizeof(data); i += 4) {
		data[i + 0] = 0xFA;
		data[i + 1] = 0x00;
		data[i + 2] = 0x00;
		data[i + 3] = 0x00;
	}
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_vector_table_end";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "c166 file loaded");
	mu_assert_notnull(bf->o, "c166 object loaded");
	mu_assert_streq(bf->o->plugin->name, "c166", "c166 plugin");
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	// One ISR per 4-byte slot inside the buffer, none past its end.
	mu_assert_eq(rz_pvector_len(symbols), sizeof(data) / 4, "isr count");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_c166_short_slot_at_end(void) {
	// The second slot is not a jmp: the loader must not peek at buf[8].
	const ut8 data[] = { 0xFA, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00 };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_short_slot_at_end";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "c166 file loaded");
	mu_assert_notnull(bf->o, "c166 object loaded");
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	mu_assert_eq(rz_pvector_len(symbols), 1, "isr count");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static RzBinObject *open_c166(RzBin *bin, const ut8 *data, size_t size) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_vectors";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o && bf->o->bin_obj ? bf->o : NULL;
}

static bool test_c166_vectors(void) {
	ut8 data[0x210];
	memset(data, 0xff, sizeof(data));
	// RESET, NMI, the timer 0, the last vector with a name, and two traps of the user
	const ut16 vectors[] = { 0x000, 0x008, 0x080, 0x11c, 0x140, 0x1fc };
	const char *const names[] = { "isr.RESET", "isr.NMI_trap", "isr.T0INT", "isr.S0TBINT", "isr.user_80", "isr.user_127" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vectors); i++) {
		data[vectors[i]] = 0xfa;
		data[vectors[i] + 1] = 0xc0;
	}
	RzBin *bin = rz_bin_new();
	RzBinObject *o = open_c166(bin, data, sizeof(data));
	mu_assert_notnull(o, "loaded");
	const RzPVector *symbols = rz_bin_object_get_symbols(o);
	mu_assert_eq(rz_pvector_len(symbols), RZ_ARRAY_SIZE(vectors), "vectors");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vectors); i++) {
		const RzBinSymbol *symbol = rz_pvector_at(symbols, i);
		mu_assert_streq(symbol->name, names[i], "name of the vector");
		mu_assert_eq(symbol->vaddr, 0xc00000 | vectors[i], "address of the vector");
	}
	const RzPVector *maps = rz_bin_object_get_maps(o);
	mu_assert_eq(rz_pvector_len(maps), 2, "maps");
	const RzBinMap *map = rz_pvector_at(maps, 0);
	mu_assert_eq(map->vaddr, 0xc00000, "address of the code");
	mu_assert_eq(map->vsize, sizeof(data), "size of the code");
	const RzBinAddr *entry = rz_pvector_at(rz_bin_object_get_entries(o), 0);
	mu_assert_eq(entry->vaddr, 0xc00000, "entry");
	mu_assert_streq(o->info->cpu, "c166-generic", "cpu");
	rz_bin_free(bin);
	mu_end;
}

static bool test_c166_short_files(void) {
	const ut8 data[] = { 0xfa, 0xc0, 0x00, 0x00 };
	for (size_t size = 0; size <= sizeof(data); size++) {
		RzBin *bin = rz_bin_new();
		RzBinObject *o = open_c166(bin, data, size);
		mu_assert_eq(o != NULL, size == sizeof(data), "only a file with a complete vector is valid");
		rz_bin_free(bin);
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_c166_vector_table_end);
	mu_run_test(test_c166_short_slot_at_end);
	mu_run_test(test_c166_vectors);
	mu_run_test(test_c166_short_files);
	return tests_passed != tests_run;
}

mu_main(all_tests)
