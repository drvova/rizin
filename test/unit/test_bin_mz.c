// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"

/**
 * \file
 * Small generated MZ and TE files.
 */

/** A file which is written from its start to its end, the position is the end of what was written. */
typedef struct image_t {
	ut8 *data;
	size_t size;
	size_t at;
} Image;

static Image new_image(size_t size) {
	return (Image){ .data = calloc(1, size), .size = size };
}

static void put8(Image *image, ut8 value) {
	image->data[image->at++] = value;
}

static void put16(Image *image, ut16 value) {
	rz_write_le16(image->data + image->at, value);
	image->at += sizeof(value);
}

static void put32(Image *image, ut32 value) {
	rz_write_le32(image->data + image->at, value);
	image->at += sizeof(value);
}

static void put64(Image *image, ut64 value) {
	rz_write_le64(image->data + image->at, value);
	image->at += sizeof(value);
}

static RzBinFile *open_image(RzBin *bin, Image *image, const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_pointers(image->data, image->size, true);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "image.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static const RzBinSection *section_at(RzBinFile *bf, size_t index) {
	const RzPVector *sections = rz_bin_object_get_sections_all(bf->o);
	return sections && index < rz_pvector_len(sections) ? rz_pvector_at(sections, index) : NULL;
}

static size_t sections_count(RzBinFile *bf) {
	const RzPVector *sections = rz_bin_object_get_sections_all(bf->o);
	return sections ? rz_pvector_len(sections) : 0;
}

static const RzBinAddr *first_entry(RzBinFile *bf) {
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	return entries && !rz_pvector_empty(entries) ? rz_pvector_at(entries, 0) : NULL;
}

// MZ

#define MZ_HEADER_SIZE  0x40
#define MZ_LAST_BLOCK   0x02
#define MZ_BLOCKS       0x04
#define MZ_RELOCS_COUNT 0x06
#define MZ_PARAGRAPHS   0x08
#define MZ_MIN_EXTRA    0x0a
#define MZ_SS           0x0e
#define MZ_SP           0x10
#define MZ_IP           0x14
#define MZ_CS           0x16
#define MZ_RELOCS       0x18
#define MZ_BLOCK_SIZE   0x200

/** \brief Create a file that is completely part of the image. */
static Image mz_image(size_t blocks, ut16 paragraphs) {
	Image image = new_image(blocks * MZ_BLOCK_SIZE);
	memcpy(image.data, "MZ", 2);
	rz_write_le16(image.data + MZ_BLOCKS, blocks);
	rz_write_le16(image.data + MZ_PARAGRAPHS, paragraphs);
	rz_write_le16(image.data + MZ_RELOCS, MZ_HEADER_SIZE);
	return image;
}

static void put_mz_reloc(Image *image, size_t index, ut16 segment, ut16 offset) {
	image->at = MZ_HEADER_SIZE + index * 4;
	put16(image, offset);
	put16(image, segment);
}

static bool test_mz(void) {
	RzBin *bin = rz_bin_new();
	Image image = mz_image(4, 0x20);
	image.data = realloc(image.data, image.size + 0x30);
	memset(image.data + image.size, 0xcc, 0x30);
	image.size += 0x30;
	rz_write_le16(image.data + MZ_RELOCS_COUNT, 3);
	rz_write_le16(image.data + MZ_MIN_EXTRA, 0x10);
	rz_write_le16(image.data + MZ_SS, 0x40);
	rz_write_le16(image.data + MZ_SP, 0x100);
	rz_write_le16(image.data + MZ_IP, 0x10);
	rz_write_le16(image.data + MZ_CS, 0x2);
	put_mz_reloc(&image, 0, 0x2, 0x4); // refers to the segment 0x20
	put_mz_reloc(&image, 1, 0x3, 0x0); // refers to the segment 0x20, too
	put_mz_reloc(&image, 2, 0x1000, 0x0); // outside of the image
	rz_write_le16(image.data + 0x224, 0x20);
	rz_write_le16(image.data + 0x230, 0x20);

	// the start code of the compiler of Microsoft calls main(argc, argv, envp)
	image.at = 0x200 + 0x30;
	const ut8 start[] = { 0xb4, 0x30, 0x90, 0xff, 0x36, 0, 0, 0xff, 0x36, 0, 0, 0xff, 0x36, 0, 0, 0x9a, 0x08, 0x00, 0x05, 0x00, 0x50 };
	memcpy(image.data + image.at, start, sizeof(start));

	RzBinFile *bf = open_image(bin, &image, "mz");
	mu_assert_notnull(bf, "open");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_streq(info->arch, "x86", "arch");
	mu_assert_eq(info->bits, 16, "bits");
	const RzBinAddr *entry = first_entry(bf);
	mu_assert_notnull(entry, "entry");
	mu_assert_eq(entry->vaddr, 0x30, "address of the entry");
	mu_assert_eq(entry->paddr, 0x230, "offset of the entry");
	const RzBinAddr *main_addr = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_addr, "main");
	mu_assert_eq(main_addr->vaddr, 0x58, "address of main");
	mu_assert_eq(main_addr->paddr, 0x258, "offset of main");

	const struct {
		const char *name;
		ut64 paddr, vaddr, size, vsize;
	} expected[] = {
		{ "seg_000", 0x200, 0, 0x200, 0x200 },
		{ "seg_001", 0x400, 0x200, 0x200, 0x200 },
		{ "seg_002", 0x600, 0x400, 0x200, 0x200 },
		{ "extra", 0, 0x600, 0, 0x100 },
		{ "overlay", 0x800, 0x100000, 0x30, 0x30 },
	};
	mu_assert_eq(sections_count(bf), RZ_ARRAY_SIZE(expected), "count of sections");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		const RzBinSection *section = section_at(bf, i);
		mu_assert_streq(section->name, expected[i].name, "name");
		mu_assert_eq(section->paddr, expected[i].paddr, "paddr");
		mu_assert_eq(section->vaddr, expected[i].vaddr, "vaddr");
		mu_assert_eq(section->size, expected[i].size, "size");
		mu_assert_eq(section->vsize, expected[i].vsize, "vsize");
	}

	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, bf->o);
	mu_assert_notnull(relocs, "relocations");
	mu_assert_eq(relocs->relocs_count, 2, "count of relocations");
	mu_assert_eq(relocs->relocs[0]->vaddr, 0x24, "address of a relocation");
	mu_assert_eq(relocs->relocs[0]->paddr, 0x224, "offset of a relocation");
	mu_assert_streq(relocs->relocs[0]->print_name, "SET_16", "name of a relocation");
	rz_bin_free(bin);
	mu_end;
}

/** The last word of the image can be a segment. */
static bool test_mz_reloc_at_end(void) {
	RzBin *bin = rz_bin_new();
	Image image = mz_image(2, 0x20);
	rz_write_le16(image.data + MZ_RELOCS_COUNT, 1);
	put_mz_reloc(&image, 0, 0, 0x1fe);
	rz_write_le16(image.data + 0x3fe, 0x10);
	RzBinFile *bf = open_image(bin, &image, "mz");
	mu_assert_notnull(bf, "open");
	// the segment of the code and the one of the stack start at 0
	mu_assert_eq(sections_count(bf), 3, "count of sections");
	mu_assert_eq(section_at(bf, 2)->vaddr, 0x100, "segment");
	rz_bin_free(bin);
	mu_end;
}

/** The time does not depend on the square of the count of the segments. */
static bool test_mz_many_segments(void) {
	const size_t count = 0xf000;
	const ut16 paragraphs = (MZ_HEADER_SIZE + count * 4 + 0xf) / 0x10;
	RzBin *bin = rz_bin_new();
	Image image = mz_image(0x900, paragraphs);
	rz_write_le16(image.data + MZ_RELOCS_COUNT, count);
	for (size_t i = 0; i < count; i++) {
		put_mz_reloc(&image, i, (i * 2) >> 4, (i * 2) & 0xf);
		rz_write_le16(image.data + paragraphs * 0x10 + i * 2, count - i);
	}
	RzBinFile *bf = open_image(bin, &image, "mz");
	mu_assert_notnull(bf, "open");
	const size_t size = image.size - paragraphs * 0x10;
	// one for each paragraph, the second one of the stack at 0 and the data of the stack is inside of the image
	mu_assert_eq(sections_count(bf), size / 0x10 + 2, "count of sections");
	for (size_t i = 1; i < sections_count(bf); i++) {
		mu_assert_eq(section_at(bf, i)->vaddr, (i - 1) * 0x10, "order");
	}
	rz_bin_free(bin);
	mu_end;
}

/** A header which is larger than the image leaves nothing that could be loaded. */
static bool test_mz_header_size(void) {
	RzBin *bin = rz_bin_new();
	Image image = mz_image(2, 0x41);
	mu_assert_null(open_image(bin, &image, "mz"), "header is larger than the file");
	image = mz_image(2, 0x40);
	RzBinFile *bf = open_image(bin, &image, "mz");
	mu_assert_notnull(bf, "header is as large as the file");
	mu_assert_null(first_entry(bf), "no code");
	mu_assert_eq(section_at(bf, 0)->size, 0, "empty segment");
	rz_bin_free(bin);
	mu_end;
}

/** The fields and the resources of a file which cannot be opened. */
static bool test_mz_invalid(void) {
	RzBin *bin = rz_bin_new();
	const struct {
		size_t field;
		ut16 value;
	} invalid[] = {
		{ MZ_BLOCKS, 0 },
		{ MZ_BLOCKS, 3 },
		{ MZ_RELOCS_COUNT, 0xffff },
		{ MZ_RELOCS, 0xffff },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid); i++) {
		Image image = mz_image(2, 0x4);
		rz_write_le16(image.data + invalid[i].field, invalid[i].value);
		mu_assert_null(open_image(bin, &image, "mz"), "invalid field");
	}
	for (size_t size = 0; size < 0x1c; size++) {
		Image image = mz_image(2, 0x4);
		image.size = size;
		mu_assert_null(open_image(bin, &image, "mz"), "truncated header");
	}
	rz_bin_free(bin);
	mu_end;
}

/** \brief Check if a file is recognized which has the entry at the address in the image. */
static bool is_mz(RzBin *bin, size_t blocks, ut16 paragraphs, ut16 cs, ut16 ip) {
	Image image = mz_image(blocks, paragraphs);
	rz_write_le16(image.data + MZ_CS, cs);
	rz_write_le16(image.data + MZ_IP, ip);
	RzBuffer *buf = rz_buf_new_with_pointers(image.data, image.size, true);
	const RzBinPlugin *plugin = ht_sp_find(bin->plugins, "mz", NULL);
	const bool result = plugin->check_buffer(buf);
	rz_buf_free(buf);
	return result;
}

static bool test_mz_recognize(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_true(is_mz(bin, 2, 0x20, 0, 0), "entry at the start");
	mu_assert_true(is_mz(bin, 2, 0x20, 0xfff0, 0x100), "entry in the segment before the image");
	mu_assert_false(is_mz(bin, 2, 0x20, 0x20, 0), "entry after the file");
	mu_assert_true(is_mz(bin, 0x100, 0x20, 0xfe0, 0), "entry after 64 KiB");
	mu_assert_true(is_mz(bin, 0x100, 0x20, 0x1000, 0x10), "entry after 64 KiB in a segment");
	mu_assert_false(is_mz(bin, 2, 0x20, 0x1000, 0), "entry far after the file");
	mu_assert_false(is_mz(bin, 2, 0, 0, 0x10), "entry in the header");
	rz_bin_free(bin);
	mu_end;
}

// TE

#define TE_HEADER_SIZE  0x28
#define TE_SECTION_SIZE 0x28
#define TE_STRIPPED     0x200
#define TE_BASE         0xfff00000ULL
#define TE_MACHINE_X86  0x014c
#define TE_MACHINE_ARM  0x01c0
#define TE_CODE         0x60000000
#define TE_DATA         0xc0000000

/** The distance between addresses in the original PE and addresses in the TE. */
#define TE_DELTA (TE_STRIPPED - TE_HEADER_SIZE)

static Image te_image(ut16 machine, ut8 sections, ut32 entry) {
	Image image = new_image(0x1000);
	memcpy(image.data, "VZ", 2);
	image.at = 2;
	put16(&image, machine);
	put8(&image, sections);
	put8(&image, 11);
	put16(&image, TE_STRIPPED);
	put32(&image, entry);
	put32(&image, 0x1000);
	put64(&image, TE_BASE);
	image.at = TE_HEADER_SIZE;
	return image;
}

/** \brief Write a section, the values are those of the original PE. */
static void put_te_section(Image *image, const char *name, ut32 vaddr, ut32 vsize, ut32 paddr, ut32 size, ut32 flags) {
	strncpy((char *)image->data + image->at, name, 8);
	image->at += 8;
	put32(image, vsize);
	put32(image, vaddr);
	put32(image, size);
	put32(image, paddr);
	image->at += 12;
	put32(image, flags);
}

static bool test_te(void) {
	RzBin *bin = rz_bin_new();
	Image image = te_image(TE_MACHINE_X86, 2, 0x1210);
	put_te_section(&image, "_TEXT_RE", 0x1000, 0x800, 0x400, 0x541, TE_CODE);
	put_te_section(&image, ".data", 0x2000, 0x300, 0xa00, 0x200, TE_DATA);
	const size_t entry_offset = 0x400 + 0x210 - TE_DELTA;
	image.at = entry_offset + 367;
	put8(&image, 0xe8);
	put32(&image, 0x20);

	RzBinFile *bf = open_image(bin, &image, "te");
	mu_assert_notnull(bf, "open");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_streq(info->arch, "x86", "arch");
	mu_assert_streq(info->os, "efi", "os");
	mu_assert_streq(info->machine, "i386", "machine");
	mu_assert_streq(info->subsystem, "EFI Boot Service Driver", "subsystem");
	mu_assert_eq(info->bits, 32, "bits");
	mu_assert_false(info->big_endian, "byte order");

	mu_assert_eq(sections_count(bf), 2, "count of sections");
	const RzBinSection *section = section_at(bf, 0);
	mu_assert_streq(section->name, "_TEXT_RE", "name without a terminator");
	mu_assert_eq(section->paddr, 0x400 - TE_DELTA, "paddr");
	mu_assert_eq(section->vaddr, 0x1000 - TE_DELTA, "vaddr");
	mu_assert_eq(section->size, 0x541, "size");
	mu_assert_eq(section->vsize, 0x800, "vsize");
	mu_assert_eq(section->perm, RZ_PERM_RX, "perm");
	mu_assert_eq(section->bits, RZ_SYS_BITS_16, "bits of the first code");
	mu_assert_eq(section_at(bf, 1)->perm, RZ_PERM_RW, "perm");

	const RzBinAddr *entry = first_entry(bf);
	mu_assert_eq(entry->vaddr, 0x1210 - TE_DELTA, "address of the entry");
	mu_assert_eq(entry->paddr, entry_offset, "offset of the entry");
	const RzBinAddr *main_addr = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_addr, "main");
	mu_assert_eq(main_addr->vaddr, entry->vaddr + 372 + 0x20, "address of main");
	mu_assert_eq(main_addr->paddr, entry->paddr + 372 + 0x20, "offset of main");
	mu_assert_eq(main_addr->hvaddr, 0, "header address of main");
	mu_assert_eq(main_addr->hpaddr, 0, "header offset of main");
	mu_assert_eq(main_addr->type, RZ_BIN_ENTRY_TYPE_PROGRAM, "type of main");
	mu_assert_eq(main_addr->bits, 0, "bits of main");
	rz_bin_free(bin);
	mu_end;
}

/** The entry is in the part of the section which is smaller than the stripped headers. */
static bool test_te_entry_at_start(void) {
	RzBin *bin = rz_bin_new();
	Image image = te_image(TE_MACHINE_ARM, 1, 0x1000);
	put_te_section(&image, ".text", 0x1000, 0x800, 0x400, 0x800, TE_CODE);
	RzBinFile *bf = open_image(bin, &image, "te");
	mu_assert_notnull(bf, "open");
	mu_assert_streq(rz_bin_object_get_info(bf->o)->arch, "arm", "arch");
	const RzBinAddr *entry = first_entry(bf);
	mu_assert_eq(entry->vaddr, 0x1000 - TE_DELTA, "address of the entry");
	mu_assert_eq(entry->paddr, 0x400 - TE_DELTA, "offset of the entry");
	mu_assert_null(rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN), "no main");
	rz_bin_free(bin);
	mu_end;
}

/** The start code can call a function in front of it. */
static bool test_te_main_before_entry(void) {
	RzBin *bin = rz_bin_new();
	Image image = te_image(TE_MACHINE_X86, 1, 0x1210);
	put_te_section(&image, ".text", 0x1000, 0x800, 0x400, 0x800, TE_CODE);
	image.at = 0x400 + 0x210 - TE_DELTA + 367;
	put8(&image, 0xe8);
	put32(&image, -372 - 0x10);
	RzBinFile *bf = open_image(bin, &image, "te");
	mu_assert_notnull(bf, "open");
	const RzBinAddr *main_addr = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_addr, "main");
	mu_assert_eq(main_addr->vaddr, 0x1200 - TE_DELTA, "address of main");
	mu_assert_eq(main_addr->paddr, 0x600 - TE_DELTA, "offset of main");
	rz_bin_free(bin);
	mu_end;
}

/** The size of a section has no sign. */
static bool test_te_large_section(void) {
	RzBin *bin = rz_bin_new();
	Image image = te_image(TE_MACHINE_X86, 1, 0x1210);
	put_te_section(&image, ".text", 0x1000, 0x90000000, 0x400, 0x800, TE_CODE);
	RzBinFile *bf = open_image(bin, &image, "te");
	mu_assert_notnull(bf, "open");
	mu_assert_eq(first_entry(bf)->paddr, 0x610 - TE_DELTA, "offset of the entry");
	rz_bin_free(bin);
	mu_end;
}

/** A file without the complete headers cannot be opened. */
static bool test_te_truncated(void) {
	RzBin *bin = rz_bin_new();
	for (size_t size = 1; size < TE_HEADER_SIZE + 2 * TE_SECTION_SIZE; size++) {
		Image image = te_image(TE_MACHINE_X86, 2, 0x1210);
		image.data = realloc(image.data, size);
		image.size = size;
		mu_assert_null(open_image(bin, &image, "te"), "truncated headers");
	}
	Image image = te_image(TE_MACHINE_X86, 0, 0x1210);
	image.data[0] = 'M';
	mu_assert_null(open_image(bin, &image, "te"), "signature");
	rz_bin_free(bin);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_mz);
	mu_run_test(test_mz_reloc_at_end);
	mu_run_test(test_mz_header_size);
	mu_run_test(test_mz_invalid);
	mu_run_test(test_mz_recognize);
	mu_run_test(test_te);
	mu_run_test(test_te_entry_at_start);
	mu_run_test(test_te_main_before_entry);
	mu_run_test(test_te_large_section);
	mu_run_test(test_te_truncated);
	mu_run_test(test_mz_many_segments);
	return tests_passed != tests_run;
}

mu_main(all_tests)
