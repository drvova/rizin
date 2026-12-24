// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/mbn/mbn.h"
#include "../../librz/bin/format/mtk/md1img.h"

/**
 * \file
 * Small generated firmware images of Qualcomm (mbn) and MediaTek (mtk, md1img).
 */

#define LOAD_ADDR   0x10000
#define HEADERS     0x100
#define CODE_SIZE   0x80
#define ROM_SIZE    (HEADERS + CODE_SIZE)
#define SECTION_MAX 0x1000

/** \brief Open a copy of the data. */
static RzBinFile *open_data(RzBin *bin, const char *plugin, const ut8 *data, size_t size) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "file";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static char *structure_text(RzBinFile *bf) {
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = structure ? rz_structured_data_to_json(structure) : NULL;
	rz_structured_data_free(structure);
	return text;
}

static bool check_section(RzBinFile *bf, size_t index, const char *name, ut64 paddr, ut64 vaddr, ut64 size) {
	RzBinSection *section = rz_pvector_at(bf->o->sections, index);
	mu_assert_streq(section->name, name, "name of the section");
	mu_assert_eq(section->paddr, paddr, "offset of the section");
	mu_assert_eq(section->vaddr, vaddr, "address of the section");
	mu_assert_eq(section->size, size, "size of the section");
	return true;
}

static bool test_mbn(void) {
	const ut32 fields[] = { RZ_MBN_kMbnImageMba, 3, 0, 0x8000, 0x20, 0x10, 0x8020, 0x30, 0x8050, 0x40 };
	ut8 data[0x100] = { 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_write_le32(data + i * sizeof(ut32), fields[i]);
	}
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_data(bin, "mbn", data, sizeof(data));
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->arch, "arm", "architecture");
	mu_assert_eq(bf->o->plugin->size(bf), sizeof(SblHeader) + 0x20, "size");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	mu_assert_true(check_section(bf, 0, "text", 0x28, 0x8000, 0x20), "text");
	mu_assert_true(check_section(bf, 1, "sign", 0x20, 0x8020, 0x30), "signature");
	mu_assert_true(check_section(bf, 2, "cert", 0x50, 0x8050, 0x40), "certificate");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, 0x38, "offset of the entry");
	mu_assert_eq(entry->vaddr, 0x8038, "address of the entry");
	char *text = structure_text(bf);
	mu_assert_streq(text, "{\"mbn\":{\"image\":{\"name\":\"kMbnImageMba\",\"id\":31},\"version\":3,\"paddr\":0,\"vaddr\":32768,\"psize\":32,\"code_pa\":16,\"sign_va\":32800,\"sign_sz\":48,\"cert_va\":32848,\"cert_sz\":64}}", "structure");
	free(text);

	const struct {
		size_t field;
		ut32 value;
	} invalid[] = {
		{ 0, RZ_MBN_kMbnImageNone },
		{ 0, RZ_MBN_kMbnImageLast + 1 },
		{ 1, 2 },
		{ 2, 1 },
		{ 3, 0xff },
		{ 4, 0x29 },
		{ 6, 0x7fff },
		{ 7, 0xf0000 },
		{ 8, 0x7fff },
		{ 9, 0xf0000 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid); i++) {
		rz_write_le32(data + invalid[i].field * sizeof(ut32), invalid[i].value);
		RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
		mu_assert_false(bf->o->plugin->check_buffer(buf), "invalid header");
		rz_buf_free(buf);
		rz_write_le32(data + invalid[i].field * sizeof(ut32), fields[invalid[i].field]);
	}
	mu_assert_null(open_data(bin, "mbn", data, sizeof(SblHeader) - 1), "truncated header");
	rz_bin_free(bin);
	mu_end;
}

static void put_gfh_header(ut8 *data, ut16 size, ut16 type) {
	rz_write_le32(data, 0x01000000 | MTK_GFH_MAGIC);
	rz_write_le16(data + 4, size);
	rz_write_le16(data + 6, type);
}

/** \brief Write an image of ROM_SIZE bytes. */
static void put_rom(ut8 *data, ut32 load_addr, ut32 jump_offset) {
	put_gfh_header(data, MTK_GFH_MIN_FILE_SIZE, MTK_GFH_TYPE_FILE_INFO);
	ut8 *info = data + MTK_GFH_COMMON_HDR_SIZE;
	memcpy(info, "FILE_INFO", 9);
	rz_write_le16(info + 16, 0x12);
	rz_write_le32(info + 20, load_addr);
	rz_write_le32(info + 24, ROM_SIZE);
	rz_write_le32(info + 32, HEADERS);
	rz_write_le32(info + 40, jump_offset);
	put_gfh_header(data + MTK_GFH_MIN_FILE_SIZE, 0x10, MTK_GFH_TYPE_BL_INFO);
	put_gfh_header(data + MTK_GFH_MIN_FILE_SIZE + 0x10, MTK_GFH_COMMON_HDR_SIZE, 0x1234);
}

static bool check_entry(RzBinFile *bf, ut64 paddr, ut64 vaddr) {
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, paddr, "offset of the entry");
	mu_assert_eq(entry->vaddr, vaddr, "address of the entry");
	return true;
}

static bool check_maps(RzBinFile *bf, const char *name, const char *vfile, ut64 paddr, ut64 second_address) {
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	for (size_t i = 0; i < 2; i++) {
		RzBinMap *map = rz_pvector_at(bf->o->maps, i);
		char *expected = rz_str_newf("%s%s", name, i ? ".kuseg" : "");
		mu_assert_streq(map->name, expected, "name of the map");
		free(expected);
		mu_assert_streq(map->vfile_name, vfile, "file of the map");
		mu_assert_eq(map->paddr, paddr, "offset of the map");
		mu_assert_eq(map->vaddr, i ? second_address : MTK_MODEM_BADDR, "address of the map");
		mu_assert_eq(map->psize, CODE_SIZE, "size of the map");
		mu_assert_eq(map->vsize, CODE_SIZE, "size of the map in memory");
	}
	return true;
}

static bool test_mtk(void) {
	RzBin *bin = rz_bin_new();
	const size_t offsets[] = { 0, 0x200 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(offsets); i++) {
		const size_t offset = offsets[i];
		ut8 data[0x200 + ROM_SIZE] = { 0 };
		put_rom(data + offset, LOAD_ADDR, HEADERS + 0x10);
		RzBinFile *bf = open_data(bin, "mtk", data, offset + ROM_SIZE);
		mu_assert_notnull(bf, "opened");
		mu_assert_true(check_entry(bf, offset + HEADERS + 0x10, MTK_MODEM_BADDR + 0x10), "entry");
		mu_assert_true(check_maps(bf, "code", NULL, offset + HEADERS, LOAD_ADDR + HEADERS), "maps");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
		mu_assert_true(check_section(bf, 0, "header", 0, 0, offset + HEADERS), "header");
		mu_assert_true(check_section(bf, 1, "code", offset + HEADERS, MTK_MODEM_BADDR, CODE_SIZE), "code");
		char *text = structure_text(bf);
		mu_assert_notnull(strstr(text, "\"name\":\"FILE_INFO\""), "name of the image");
		mu_assert_notnull(strstr(text, "\"type\":\"bl_info\""), "second header");
		mu_assert_notnull(strstr(text, "\"type\":\"unknown\",\"type_id\":4660"), "third header");
		free(text);
	}
	rz_bin_free(bin);
	mu_end;
}

/** Headers of the minimum size until the code, only the first 100 are used. */
static bool test_mtk_with_many_headers(void) {
	const size_t headers = MTK_GFH_MIN_FILE_SIZE + 0x200 * MTK_GFH_COMMON_HDR_SIZE;
	ut8 *data = calloc(1, headers);
	put_rom(data, LOAD_ADDR, 0);
	rz_write_le32(data + MTK_GFH_COMMON_HDR_SIZE + 32, headers);
	for (size_t i = MTK_GFH_MIN_FILE_SIZE; i < headers; i += MTK_GFH_COMMON_HDR_SIZE) {
		put_gfh_header(data + i, MTK_GFH_COMMON_HDR_SIZE, MTK_GFH_TYPE_BROM_CFG);
	}
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_data(bin, "mtk", data, headers);
	mu_assert_notnull(bf, "opened");
	char *text = structure_text(bf);
	size_t count = 0;
	for (const char *type = text; (type = strstr(type, "\"type\":\"brom_cfg\"")); type++) {
		count++;
	}
	free(text);
	mu_assert_eq(count, 100, "headers");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 0, "maps without code");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections without code");
	rz_write_le32(data + MTK_GFH_COMMON_HDR_SIZE + 32, headers + 1);
	mu_assert_null(open_data(bin, "mtk", data, headers), "code behind the end");
	free(data);
	rz_bin_free(bin);
	mu_end;
}

/**
 * \brief Write a section of an md1img container.
 * \return Size of the section with its header
 */
static size_t put_section(ut8 *data, const char *name, const ut8 *content, ut32 size, ut32 align) {
	memcpy(data, MD1IMG_MAGIC, MD1IMG_MAGIC_SIZE);
	rz_write_le32(data + 4, size);
	rz_str_ncpy((char *)data + 8, name, MD1IMG_NAME_SIZE);
	rz_write_le32(data + 40, 0x4000);
	memcpy(data + 48, MD1IMG_EXT_MAGIC, MD1IMG_EXT_MAGIC_SIZE);
	rz_write_le32(data + 52, MD1IMG_MIN_HDR_SIZE);
	rz_write_le32(data + 68, align);
	memcpy(data + MD1IMG_MIN_HDR_SIZE, content, size);
	return MD1IMG_MIN_HDR_SIZE + (align ? RZ_ROUND(size, align) : size);
}

static size_t put_symbol(ut8 *data, const char *name, ut32 start, ut32 end) {
	const size_t length = strlen(name) + 1;
	memcpy(data, name, length);
	rz_write_le32(data + length, start);
	rz_write_le32(data + length + 4, end);
	return length + 8;
}

/** \brief Write the debug information with the symbols of the test. */
static size_t put_debug(ut8 *data, ut32 load_addr) {
	memcpy(data, MTK_CATI_MAGIC, MTK_CATI_MAGIC_SIZE);
	rz_write_le32(data + 4, MTK_CATI_TYPE_CONTAINER);
	size_t size = 16;
	memcpy(data + size, MTK_CATI_MAGIC, MTK_CATI_MAGIC_SIZE);
	rz_write_le32(data + size + 4, MTK_CATI_TYPE_DEBUG);
	// An integer, four strings and two integers
	size += 8 + 4;
	memcpy(data + size, "a\0b\0c\0d", 8);
	size += 8 + 8;
	size += put_symbol(data + size, "run", MTK_MODEM_BADDR + 0x10, MTK_MODEM_BADDR + 0x18);
	size += put_symbol(data + size, "boot", load_addr + HEADERS + 0x20, load_addr + HEADERS + 0x20);
	size += put_symbol(data + size, "outside", 0x100, 0x80);
	size += 1;
	rz_write_le32(data + 12, size);
	return size;
}

static bool check_symbol(RzBinFile *bf, size_t index, const char *name, ut64 paddr, ut64 vaddr, ut32 size) {
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, index);
	mu_assert_streq(symbol->name, name, "name of the symbol");
	mu_assert_eq(symbol->paddr, paddr, "offset of the symbol");
	mu_assert_eq(symbol->vaddr, vaddr, "address of the symbol");
	mu_assert_eq(symbol->size, size, "size of the symbol");
	return true;
}

/**
 * The image is not at the start of its section. In the second case there is
 * another block before it, which has the same magic but is not a file info.
 */
static bool test_md1img(void) {
	const size_t before[] = { 0, 0x40 };
	RzBin *bin = rz_bin_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(before); i++) {
		const size_t rom_offset = 0x20 + before[i];
		ut8 rom[0x60 + ROM_SIZE] = { 0 };
		ut8 debug[0x200] = { 0 };
		if (before[i]) {
			put_gfh_header(rom + 0x20, MTK_GFH_COMMON_HDR_SIZE, MTK_GFH_TYPE_BL_INFO);
		}
		put_rom(rom + rom_offset, LOAD_ADDR, HEADERS + 0x10);
		const size_t debug_size = put_debug(debug, LOAD_ADDR);
		ut8 data[SECTION_MAX] = { 0 };
		size_t size = put_section(data, "md1rom", rom, rom_offset + ROM_SIZE, 0x100);
		size += put_section(data + size, "md1_dbginfo", debug, debug_size, 0);
		size += put_section(data + size, "md1_dbginfo", debug, debug_size, 0);

		RzBinFile *bf = open_data(bin, "md1img", data, size);
		mu_assert_notnull(bf, "opened");
		mu_assert_true(check_entry(bf, rom_offset + HEADERS + 0x10, MTK_MODEM_BADDR + 0x10), "entry");
		mu_assert_true(check_maps(bf, "md1rom", "md1rom", rom_offset + HEADERS, LOAD_ADDR + HEADERS), "maps");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections");
		mu_assert_true(check_section(bf, 0, "md1rom.code", rom_offset + HEADERS, MTK_MODEM_BADDR, CODE_SIZE), "code");
		mu_assert_eq(rz_pvector_len(bf->o->vfiles), 3, "virtual files");
		mu_assert_eq(rz_pvector_len(bf->o->symbols), 6, "symbols");
		mu_assert_true(check_symbol(bf, 0, "run", rom_offset + HEADERS + 0x10, MTK_MODEM_BADDR + 0x10, 8), "symbol of the code");
		mu_assert_true(check_symbol(bf, 1, "boot", rom_offset + HEADERS + 0x20, LOAD_ADDR + HEADERS + 0x20, 0), "symbol of the second map");
		mu_assert_true(check_symbol(bf, 2, "outside", 0, 0x100, 0), "symbol which is not mapped");
	}
	rz_bin_free(bin);
	mu_end;
}

/** The entry is before the code and its address does not get more than 32 bits. */
static bool test_md1img_with_entry_in_header(void) {
	ut8 rom[ROM_SIZE] = { 0 };
	put_rom(rom, LOAD_ADDR, HEADERS - 0x10);
	ut8 data[SECTION_MAX] = { 0 };
	const size_t size = put_section(data, "md1rom", rom, ROM_SIZE, 0);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_data(bin, "md1img", data, size);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(check_entry(bf, HEADERS - 0x10, MTK_MODEM_BADDR - 0x10), "entry");
	rz_bin_free(bin);
	mu_end;
}

/** Data and headers which end behind the end of the file. */
static bool test_md1img_truncated(void) {
	const ut8 content[0x40] = { 0 };
	RzBin *bin = rz_bin_new();
	ut8 data[SECTION_MAX] = { 0 };
	const size_t size = put_section(data, "md1dsp", content, sizeof(content), 0);
	RzBinFile *bf = open_data(bin, "md1img", data, size - 0x10);
	mu_assert_notnull(bf, "opened");
	char *text = structure_text(bf);
	mu_assert_notnull(strstr(text, "\"data_size\":48,"), "size of truncated data");
	free(text);

	rz_write_le32(data + 52, size + 0x100);
	bf = open_data(bin, "md1img", data, size);
	mu_assert_notnull(bf, "opened");
	text = structure_text(bf);
	mu_assert_notnull(strstr(text, "\"data_size\":0,"), "size of missing data");
	free(text);
	mu_assert_eq(rz_pvector_len(bf->o->entries), 0, "entries");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 0, "maps");

	rz_write_le32(data + 52, MD1IMG_MIN_HDR_SIZE - 1);
	mu_assert_null(open_data(bin, "md1img", data, size), "invalid size of the header");
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_mbn);
	mu_run_test(test_mtk);
	mu_run_test(test_mtk_with_many_headers);
	mu_run_test(test_md1img);
	mu_run_test(test_md1img_with_entry_in_header);
	mu_run_test(test_md1img_truncated);
	return tests_passed != tests_run;
}

mu_main(all_tests)
