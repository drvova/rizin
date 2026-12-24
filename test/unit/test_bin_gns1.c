// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"

#define DATA_OFFSET 0x80

/** A file with a table of segments, which has a size, an address and an offset for each, and 0x40 bytes of data */
static RzBinObject *open_segments(RzBin *bin, const ut32 (*segments)[3], size_t count, const char *plugin) {
	ut8 data[DATA_OFFSET + 0x40] = { 0 };
	for (size_t i = 0; i < count; i++) {
		for (size_t j = 0; j < 3; j++) {
			rz_write_le32(data + i * 12 + j * 4, segments[i][j]);
		}
	}
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "GNS1.bin";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o && bf->o->bin_obj ? bf->o : NULL;
}

static bool test_gns1_segments(void) {
	const ut32 segments[][3] = {
		{ 0x10, 0x15000000, DATA_OFFSET },
		{ 0x10, 0x12000000, DATA_OFFSET + 0x10 },
		{ 0x08, 0x12004000, DATA_OFFSET + 0x20 },
		{ 0x18, 0x11000010, DATA_OFFSET + 0x28 },
	};
	RzBin *bin = rz_bin_new();
	RzBinObject *o = open_segments(bin, segments, RZ_ARRAY_SIZE(segments), NULL);
	mu_assert_notnull(o, "loaded");
	mu_assert_streq(o->plugin->name, "gns1", "plugin");
	const RzPVector *sections = rz_bin_object_get_sections_all(o);
	mu_assert_eq(rz_pvector_len(sections), 4, "sections");
	const char *const names[] = { "region_b_text_0", "region_a_text_1", "region_a_data_2", "data_3" };
	const ut64 addresses[] = { 0x10000000, 0x10000000, 0x10004000, 0x11000010 };
	for (size_t i = 0; i < 4; i++) {
		const RzBinSection *section = rz_pvector_at(sections, i);
		mu_assert_streq(section->name, names[i], "name of the section");
		mu_assert_eq(section->vaddr, addresses[i], "address of the section");
		mu_assert_eq(section->paddr, segments[i][2], "offset of the section");
		mu_assert_eq(section->perm, i < 2 ? RZ_PERM_RX : RZ_PERM_RW, "permissions of the section");
	}
	const RzPVector *entries = rz_bin_object_get_entries(o);
	mu_assert_eq(rz_pvector_len(entries), 2, "entries");
	const RzBinAddr *entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->paddr, DATA_OFFSET + 0x10, "entry of the first region");
	rz_bin_free(bin);
	mu_end;
}

// The sum of the offset and the size of a segment does not fit into 32 bits.
static bool test_gns1_large_segment(void) {
	const ut32 segments[][3] = {
		{ 0x10, 0x12000000, DATA_OFFSET },
		{ 0xffffffff, 0x12004000, DATA_OFFSET },
		{ 0x41, 0x12004000, DATA_OFFSET },
		{ 0x08, 0x12008000, DATA_OFFSET + 0x10 },
	};
	RzBin *bin = rz_bin_new();
	RzBinObject *o = open_segments(bin, segments, RZ_ARRAY_SIZE(segments), "gns1");
	mu_assert_notnull(o, "loaded");
	const RzPVector *sections = rz_bin_object_get_sections_all(o);
	mu_assert_eq(rz_pvector_len(sections), 2, "sections inside of the file");
	const RzBinSection *section = rz_pvector_at(sections, 1);
	mu_assert_eq(section->size, 8, "size of the last section");
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_gns1_segments);
	mu_run_test(test_gns1_large_segment);
	return tests_passed != tests_run;
}

mu_main(all_tests)
