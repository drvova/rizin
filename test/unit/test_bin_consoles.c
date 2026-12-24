// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/nes/nes_specs.h"
#undef RAM_START_ADDRESS
#undef RAM_SIZE
#include "../../librz/bin/format/spc700/spc_specs.h"
// The headers define these variables, which the loaders do as well.
#define gb_nintendo_logo test_gb_nintendo_logo
#define lic_gba          test_lic_gba
#include "../../librz/bin/format/nin/gb.h"
#include "../../librz/bin/format/nin/gba.h"
#include "../../librz/bin/format/nin/n3ds.h"
#include "../../librz/bin/format/nin/nds.h"
#include "../../librz/bin/format/nxo/nxo.h"
#include "../../librz/bin/format/psxexe/psxexe.h"
#include "../../librz/bin/format/vsf/vsf_specs.h"

/**
 * \file
 * Small generated files for the loaders of consoles and home computers.
 */

#define KIB(x) ((x) * 1024)

typedef struct {
	ut8 *data;
	size_t size;
} Image;

static Image new_image(size_t size) {
	Image image = { calloc(1, size), size };
	return image;
}

static void put(Image *image, size_t offset, const void *data, size_t size) {
	memcpy(image->data + offset, data, size);
}

static void put_text(Image *image, size_t offset, const char *text) {
	put(image, offset, text, strlen(text));
}

/** \brief Open a copy of the image with the given plugin. */
static RzBinFile *open_image(RzBin *bin, const Image *image, const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_bytes(image->data, image->size);
	// RzIO reads io.0xff after the end of the file. A letter makes it visible in texts.
	rz_buf_set_overflow_byte(buf, 'A');
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "game.bin";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

/** \brief Whether the plugin recognizes the image, which has \p overflow after its end. */
static bool is_detected(RzBin *bin, const Image *image, const char *plugin, ut8 overflow) {
	RzBuffer *buf = rz_buf_new_with_bytes(image->data, image->size);
	rz_buf_set_overflow_byte(buf, overflow);
	const RzBinPlugin *found = rz_bin_get_binplugin_by_buffer(bin, buf);
	rz_buf_free(buf);
	return found && !strcmp(found->name, plugin);
}

static bool has_header(RzBinFile *bf, const char *text) {
	char *json = rz_structured_data_to_json(bf->o->structured_data);
	bool result = json && strstr(json, text);
	if (!result) {
		eprintf("%s\n", json);
	}
	free(json);
	return result;
}

static RzBinSection *section_at(RzBinFile *bf, size_t index) {
	return rz_pvector_at(bf->o->sections, index);
}

static RzBinMem *find_memory(const RzPVector /*<RzBinMem *>*/ *memory, ut64 address) {
	void **it;
	rz_pvector_foreach (memory, it) {
		RzBinMem *mem = *it;
		if (mem->addr == address) {
			return mem;
		}
	}
	return NULL;
}

#define check_section(section, _name, _paddr, _size, _vaddr, _vsize, _perm) \
	do { \
		const RzBinSection *s = section; \
		mu_assert_notnull(s, "section " _name); \
		mu_assert_streq(s->name, _name, "name of the section"); \
		mu_assert_eq(s->paddr, _paddr, "offset of " _name); \
		mu_assert_eq(s->size, _size, "size of " _name); \
		mu_assert_eq(s->vaddr, _vaddr, "address of " _name); \
		mu_assert_eq(s->vsize, _vsize, "size in memory of " _name); \
		mu_assert_eq(s->perm, _perm, "permissions of " _name); \
	} while (0)

#define check_entry(bf, index, _paddr, _vaddr) \
	do { \
		const RzBinAddr *a = rz_pvector_at((bf)->o->entries, index); \
		mu_assert_notnull(a, "entry"); \
		mu_assert_eq(a->paddr, _paddr, "offset of the entry"); \
		mu_assert_eq(a->vaddr, _vaddr, "address of the entry"); \
	} while (0)

#define check_info(bf, _arch, _os, _bits, _machine) \
	do { \
		const RzBinInfo *i = (bf)->o->info; \
		mu_assert_notnull(i, "info"); \
		mu_assert_streq(i->arch, _arch, "arch"); \
		mu_assert_streq(i->os, _os, "os"); \
		mu_assert_eq(i->bits, _bits, "bits"); \
		mu_assert_streq(i->machine, _machine, "machine"); \
		mu_assert_true(i->has_va, "virtual addresses"); \
	} while (0)

static Image new_nes(ut8 pages, ut8 control) {
	Image image = new_image(INES_HDR_SIZE);
	put(&image, 0, INES_MAGIC, 4);
	image.data[4] = pages;
	image.data[5] = 1;
	image.data[6] = control;
	image.data[7] = 0x20;
	return image;
}

static bool test_nes(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_nes(2, 0x13);
	mu_assert_true(is_detected(bin, &image, "nes", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "nes");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "6502", "nes", 8, "Nintendo NES");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "no mirror");
	check_section(section_at(bf, 0), "ROM", 16, 0x8000, 0x8000, 0x8000, RZ_PERM_RX);
	check_entry(bf, 0, 16, 0x8000);
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 22, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 11);
	mu_assert_streq(symbol->name, "SND_REGISTER", "symbol");
	mu_assert_eq(symbol->vaddr, 0x4000, "address of the symbol");
	mu_assert_eq(symbol->size, 0x15, "size of the symbol");
	mu_assert_eq(rz_pvector_len(bf->o->mem), 4, "memory");
	RzBinMem *registers = rz_pvector_at(bf->o->mem, 1);
	mu_assert_streq(registers->name, "PPU_REG", "registers");
	mu_assert_eq(rz_pvector_len(registers->mirrors), 1023, "mirrors");
	RzBinMem *mirror = rz_pvector_at(registers->mirrors, 1022);
	mu_assert_streq(mirror->name, "PPU_REG_MIRROR_1023", "last mirror");
	mu_assert_eq(mirror->addr, 0x3ff8, "address of the last mirror");
	mu_assert_true(has_header(bf, "\"mapper\":33"), "mapper");
	mu_assert_true(has_header(bf, "\"mirroring\":\"vertical\""), "mirroring");
	free(image.data);

	// The trainer is between the header and the ROM.
	image = new_nes(1, 0x04);
	bf = open_image(bin, &image, "nes");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "mirror");
	check_section(section_at(bf, 0), "ROM", 528, 0x4000, 0x8000, 0x4000, RZ_PERM_RX);
	check_section(section_at(bf, 1), "ROM_MIRROR", 528, 0x4000, 0xc000, 0x8000, RZ_PERM_RX);
	check_entry(bf, 0, 528, 0x8000);
	image.size = 15;
	mu_assert_null(open_image(bin, &image, "nes"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static void put_firm_section(Image *image, size_t index, ut32 offset, ut32 address, ut32 size, ut32 mode) {
	ut8 *header = image->data + 0x40 + index * 0x30;
	rz_write_le32(header, offset);
	rz_write_le32(header + 4, address);
	rz_write_le32(header + 8, size);
	rz_write_le32(header + 12, mode);
	memset(header + 16, index + 1, 32);
}

static bool test_n3ds(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x600);
	put_text(&image, 0, "FIRM");
	rz_write_le32(image.data + 8, 0x1ff80010);
	rz_write_le32(image.data + 12, 0x08006020);
	put_firm_section(&image, 0, 0x200, 0x18000000, 0x200, N3DS_COPY_MODE_XDMA);
	put_text(&image, 0x300, "NCCH");
	put_firm_section(&image, 1, 0x400, 0x1ff80000, 0x100, N3DS_COPY_MODE_MEMCPY);
	put_firm_section(&image, 2, 0x500, 0x08006000, 0x100, N3DS_COPY_MODE_NDMA);
	RzBinFile *bf = open_image(bin, &image, "nin3ds");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "arm", "n3ds", 32, "Nintendo 3DS");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "used sections");
	check_section(section_at(bf, 0), "sysmodule.arm11", 0x200, 0x200, 0x18000000, 0x200, RZ_PERM_RWX);
	check_section(section_at(bf, 1), "entry.arm11", 0x400, 0x100, 0x1ff80000, 0x100, RZ_PERM_RWX);
	check_section(section_at(bf, 2), "entry.arm9", 0x500, 0x100, 0x08006000, 0x100, RZ_PERM_RWX);
	check_entry(bf, 0, 0x520, 0x08006020);
	check_entry(bf, 1, 0x410, 0x1ff80010);
	RzPVector *hashes = bf->o->plugin->hashes(bf);
	mu_assert_eq(rz_pvector_len(hashes), 4, "hashes");
	RzBinFileHash *hash = rz_pvector_at(hashes, 2);
	mu_assert_streq(hash->type, "sha256:arm11", "type of the hash");
	mu_assert_strcontains(hash->hex, "0202020202", "hash");
	rz_pvector_free(hashes);
	char *type = bf->o->plugin->section_type_to_string(section_at(bf, 1)->type);
	mu_assert_streq_free(type, "Arm11 Kernel", "type of the section");
	RzList *flags = bf->o->plugin->section_flag_to_rzlist(section_at(bf, 1)->flags);
	mu_assert_eq(rz_list_length(flags), 1, "flags");
	mu_assert_streq(rz_list_get_n(flags, 0), "memcpy", "flag");
	rz_list_free(flags);

	// The end of this section is the end of the address space.
	put_firm_section(&image, 2, 0x500, 0xffff0000, 0x10000, N3DS_COPY_MODE_NDMA);
	rz_write_le32(image.data + 12, 0xffff0020);
	bf = open_image(bin, &image, "nin3ds");
	mu_assert_notnull(bf, "opened");
	check_section(section_at(bf, 2), "entry.arm9", 0x500, 0x10000, 0xffff0000, 0x10000, RZ_PERM_RWX);
	check_entry(bf, 0, 0x520, 0xffff0020);

	// The magic of the first section is at 4 GiB, not at the start of the file.
	put_firm_section(&image, 0, 0xffffff00, 0x18000000, 0x200, N3DS_COPY_MODE_XDMA);
	mu_assert_null(open_image(bin, &image, "nin3ds"), "section outside of the file");
	put_firm_section(&image, 0, 0x200, 0x18000000, 0x200, N3DS_COPY_MODE_XDMA);

	mu_assert_true(is_detected(bin, &image, "nin3ds", 0xff), "detected");
	image.size = 3;
	mu_assert_false(is_detected(bin, &image, "nin3ds", 'M'), "truncated magic");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_n64(void) {
	for (size_t i = 0; i < 2; i++) {
		const bool big_endian = !i;
		RzBin *bin = rz_bin_new();
		Image image = new_image(0x2000);
		put(&image, 0, "\x80\x37\x12\x40", 4);
		rz_write_be32(image.data + 4, 0x0000000f);
		rz_write_be32(image.data + 8, 0x80000400);
		put(&image, 0x0c, "\0\0\x15G", 4);
		rz_write_be64(image.data + 0x10, 0x0123456789abcdef);
		put_text(&image, 0x20, "A GAME WITH A TITLE.");
		put(&image, 0x34, "\x03\x80\0\xff", 4);
		put(&image, 0x3b, "NEDE\x33", 5);
		if (!big_endian) {
			for (size_t j = 0; j < image.size; j += 4) {
				rz_write_be32(image.data + j, rz_read_le32(image.data + j));
			}
		}
		mu_assert_true(is_detected(bin, &image, "z64", 0xff), "detected");
		RzBinFile *bf = open_image(bin, &image, "z64");
		mu_assert_notnull(bf, "opened");
		check_info(bf, "mips", "n64", 64, "Nintendo 64");
		mu_assert_eq(bf->o->info->big_endian, big_endian, "byte order");
		check_section(section_at(bf, 0), "ipl3", 0, 0x1000, 0x04000000, 0x1000, RZ_PERM_RX);
		check_section(section_at(bf, 1), "text", 0x1000, 0x1000, 0x80000400, 0x1000, RZ_PERM_RX);
		check_entry(bf, 0, 0x40, 0x04000040);
		check_entry(bf, 1, 0x1000, 0x80000400);
		mu_assert_true(has_header(bf, "\"reserved_0\":128,\"PI_BSD_DOM1_RLS\":3,\"PI_BSD_DOM1_PGS\":7,\"PI_BSD_DOM1_PWD\":18,\"PI_BSD_DOM1_LAT\":64"), "bus");
		mu_assert_true(has_header(bf, "\"clock_rate\":62500000"), "default of the clock rate");
		mu_assert_true(has_header(bf, "\"libultra_version\":\"2.1G\""), "version of libultra");
		mu_assert_true(has_header(bf, "\"check_code\":81985529216486895"), "check code");
		mu_assert_true(has_header(bf, "\"game_title\":\"A GAME WITH A TITLE.\""), "title");
		mu_assert_true(has_header(bf, "\"game_unique_code\":\"ED\",\"game_destination\":\"North America\",\"version\":51"), "game code");
		mu_assert_true(has_header(bf, "{\"description\":\"Mouse\",\"value\":128}"), "controller");
		mu_assert_true(has_header(bf, "\"enable_rtc\":true,\"region_free\":true,\"savetype_size\":\"256K SRAM\""), "homebrew");
		image.size = 0xfff;
		mu_assert_null(open_image(bin, &image, "z64"), "truncated header");
		free(image.data);
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_nds(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x400);
	put_text(&image, 0, "TITLEOFGAME!CODE01");
	rz_write_le32(image.data + 0x20, 0x200);
	rz_write_le32(image.data + 0x24, 0x02000010);
	rz_write_le32(image.data + 0x28, 0x02000000);
	rz_write_le32(image.data + 0x2c, 0x80);
	rz_write_le32(image.data + 0x30, 0x280);
	rz_write_le32(image.data + 0x34, 0x037f8004);
	rz_write_le32(image.data + 0x38, 0x037f8000);
	rz_write_le32(image.data + 0x3c, 0x40);
	put(&image, 0xc0, "\x24\xff\xae\x51\x69\x9a", 6);
	// Two files, one overlay with the second of them, and one with an unknown file.
	rz_write_le32(image.data + 0x48, 0x300);
	rz_write_le32(image.data + 0x4c, 16);
	rz_write_le32(image.data + 0x308, 0x380);
	rz_write_le32(image.data + 0x30c, 0x390);
	rz_write_le32(image.data + 0x50, 0x320);
	rz_write_le32(image.data + 0x54, 64);
	rz_write_le32(image.data + 0x320, 7);
	rz_write_le32(image.data + 0x324, 0x02100000);
	rz_write_le32(image.data + 0x328, 0x20);
	rz_write_le32(image.data + 0x338, 1);
	rz_write_le32(image.data + 0x358, 2);
	mu_assert_true(is_detected(bin, &image, "ninds", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "ninds");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "arm", "nds", 32, "Nintendo DS");
	mu_assert_streq(bf->o->info->file, "TITLEOFGAME! - CODE", "title");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	check_section(section_at(bf, 0), "arm9", 0x200, 0x80, 0x02000000, 0x80, RZ_PERM_RWX);
	check_section(section_at(bf, 1), "arm7", 0x280, 0x40, 0x037f8000, 0x40, RZ_PERM_RWX);
	check_section(section_at(bf, 2), "arm9_overlay_7", 0x380, 0x10, 0x02100000, 0x20, RZ_PERM_RWX);
	check_entry(bf, 0, 0x210, 0x02000010);
	check_entry(bf, 1, 0x284, 0x037f8004);
	mu_assert_eq(bf->o->plugin->baddr(bf), 0x02000000, "base address");

	// A table outside of the file is an error, also if its end is above 4 GiB.
	rz_write_le32(image.data + 0x48, 0xfffffff8);
	mu_assert_null(open_image(bin, &image, "ninds"), "file table outside of the file");
	rz_write_le32(image.data + 0x4c, 0);
	rz_write_le32(image.data + 0x50, 0xffffffe0);
	mu_assert_null(open_image(bin, &image, "ninds"), "overlay table outside of the file");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

#define ENDLESS_READS 1000

typedef struct {
	const Image *image;
	st64 position;
	size_t reads;
} Endless;

static bool endless_init(RzBuffer *buf, const void *user) {
	buf->priv = (void *)user;
	return true;
}

static st64 endless_read(RzBuffer *buf, ut8 *output, ut64 size) {
	Endless *endless = buf->priv;
	// The test ends if the loader does not.
	if (++endless->reads > ENDLESS_READS) {
		return -1;
	}
	memset(output, 0, size);
	if (endless->position < endless->image->size) {
		memcpy(output, endless->image->data + endless->position, RZ_MIN(size, endless->image->size - endless->position));
	}
	endless->position += size;
	return size;
}

static ut64 endless_size(RzBuffer *buf) {
	return ((Endless *)buf->priv)->image->size;
}

static st64 endless_seek(RzBuffer *buf, st64 offset, int whence) {
	Endless *endless = buf->priv;
	return endless->position = whence == RZ_BUF_CUR ? endless->position + offset : offset;
}

/** \brief Reads after the end of the file succeed, as those of a sparse overlay. */
static bool test_nds_endless(void) {
	const RzBufferMethods methods = {
		.init = endless_init,
		.read = endless_read,
		.get_size = endless_size,
		.seek = endless_seek,
	};
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x400);
	put(&image, 0xc0, "\x24\xff\xae\x51\x69\x9a", 6);
	RzBinFile *bf = open_image(bin, &image, "ninds");
	mu_assert_notnull(bf, "opened");
	const RzBinPlugin *plugin = bf->o->plugin;
	// The tables of the files and of the overlays of both processors
	for (size_t table = 0x48; table < 0x60; table += 8) {
		rz_write_le32(image.data + table, 0x200);
		rz_write_le32(image.data + table + 4, 0xfffffff0);
		Endless endless = { &image };
		RzBuffer *buf = rz_buf_new_with_methods(&methods, &endless, RZ_BUFFER_CUSTOM);
		mu_assert_notnull(buf, "endless file");
		RzBinObject object = { 0 };
		mu_assert_false(plugin->load_buffer(NULL, &object, buf, NULL), "table of the endless file");
		mu_assert_true(endless.reads <= ENDLESS_READS, "the loader ends");
		rz_buf_free(buf);
		rz_write_le32(image.data + table + 4, 0);
	}
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static Image new_gb(size_t size, const char *title, ut8 color, ut8 rom, ut8 ram) {
	Image image = new_image(size);
	put(&image, 0x100, "\0\xc3\x50\x01", 4);
	put(&image, 0x104, gb_nintendo_logo, sizeof(gb_nintendo_logo));
	put_text(&image, 0x134, title);
	image.data[0x143] = color;
	put_text(&image, 0x144, "01");
	image.data[0x146] = GB_SGB_SUPPORTED;
	image.data[0x147] = GB_ROM_MBC1_RAM;
	image.data[0x148] = rom;
	image.data[0x149] = ram;
	image.data[0x14a] = GB_DEST_CODE_NON_JAPANESE;
	image.data[0x14b] = GB_ROM_OLD_LICENSEE_NEW_LICENSEE;
	ut16 checksum = 0;
	for (size_t i = 0; i < size; i++) {
		checksum += image.data[i];
	}
	rz_write_be16(image.data + 0x14e, checksum);
	return image;
}

static bool test_gb(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_gb(KIB(32), "ABCDEFGHIJKWXYZ", GB_GBC_ONLY, GB_ROM_32_K_BYTES, GB_RAM_2_K_BYTES);
	mu_assert_true(is_detected(bin, &image, "ningb", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "ningb");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "gb", "any", 16, "Super GameBoy");
	mu_assert_streq(bf->o->info->type, "ROM+MBC1+RAM", "type");
	mu_assert_streq(bf->o->info->file, "ABCDEFGHIJK", "title");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	check_section(section_at(bf, 0), "rom_bank00", 0, 0x4000, 0, 0x4000, RZ_PERM_RX);
	check_section(section_at(bf, 1), "rom_bank01", 0x4000, 0x4000, 0x4000, 0x4000, RZ_PERM_RX);
	check_section(section_at(bf, 2), "ram_bank00", 0, 0, 0xa000, 0x800, RZ_PERM_RWX);
	check_entry(bf, 0, 0x100, 0x100);
	check_entry(bf, 1, 0x150, 0x150);
	mu_assert_notnull(bf->o->binsym[RZ_BIN_SPECIAL_SYMBOL_MAIN], "main");
	mu_assert_eq(bf->o->binsym[RZ_BIN_SPECIAL_SYMBOL_MAIN]->vaddr, 0x150, "address of main");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 13, "symbols");
	mu_assert_eq(rz_pvector_len(bf->o->mem), 5, "memory");
	RzBinMem *memory = rz_pvector_at(bf->o->mem, 4);
	mu_assert_streq(memory->name, "iram", "memory");
	mu_assert_eq(rz_pvector_len(memory->mirrors), 1, "mirror");
	mu_assert_true(has_header(bf, "\"manufacturer\":\"WXYZ\""), "manufacturer");
	mu_assert_true(has_header(bf, "\"new_code\":\"01\",\"readable\":\"nintendo\""), "licensee");
	char *checksum = rz_str_newf("\"global_checksum\":%u", rz_read_be16(image.data + 0x14e));
	mu_assert_true(has_header(bf, checksum), "checksum");
	free(checksum);
	free(image.data);

	image = new_gb(KIB(64), "SIXTEENLETTERSAB", 'B', GB_ROM_64_K_BYTES, GB_RAM_32_K_BYTES);
	image.data[0x101] = 0;
	image.data[0x146] = 0;
	bf = open_image(bin, &image, "ningb");
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->machine, "GameBoy", "machine");
	mu_assert_streq(bf->o->info->file, "SIXTEENLETTERSAB", "title without a terminator");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "no main");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 8, "sections");
	check_section(section_at(bf, 3), "rom_bank03", 0xc000, 0x4000, 0x24000, 0x4000, RZ_PERM_RX);
	check_section(section_at(bf, 7), "ram_bank03", 0, 0, 0xa000, 0x2000, RZ_PERM_RWX);
	image.size = 0x14f;
	mu_assert_null(open_image(bin, &image, "ningb"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_gba(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x100);
	rz_write_le32(image.data, 0xea00002e);
	put(&image, 4, lic_gba, sizeof(lic_gba));
	put_text(&image, 0xa0, "TWELVELETTERCODEAB");
	image.data[0xb2] = 0x96;
	mu_assert_true(is_detected(bin, &image, "ningba", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "ningba");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "arm", "any", 32, "GameBoy Advance");
	mu_assert_streq(bf->o->info->file, "TWELVELETTER", "title");
	mu_assert_streq(bf->o->info->type, "CODE", "game code");
	check_section(section_at(bf, 0), "ROM", 0, 0x100, 0x08000000, 0x02000000, RZ_PERM_RX);
	check_entry(bf, 0, 0x08000000, 0x08000000);
	mu_assert_true(has_header(bf, "\"entry_point\":3925868590,\"title\":\"TWELVELETTER\",\"game_code\":\"CODE\",\"maker_code\":\"AB\",\"fixed_value\":150"), "header");
	image.size = 0xbf;
	mu_assert_null(open_image(bin, &image, "ningba"), "truncated header");
	image.size = 4 + sizeof(lic_gba) - 1;
	mu_assert_false(is_detected(bin, &image, "ningba", lic_gba[sizeof(lic_gba) - 1]), "truncated logo");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

#define SNES_DUMPER 512

/** \brief A ROM with its header at \p header, which has a valid checksum. */
static Image new_snes(size_t dumper, size_t size, size_t header, ut8 mode) {
	Image image = new_image(dumper + size);
	const size_t offset = dumper + header;
	put_text(&image, offset, "NAME OF THE GAME     ");
	image.data[offset + 0x15] = mode;
	image.data[offset + 0x17] = 5;
	rz_write_le16(image.data + offset + 0x1c, 0xedcb);
	rz_write_le16(image.data + offset + 0x1e, 0x1234);
	rz_write_le16(image.data + offset + 0x3c, 0x8010);
	return image;
}

static bool test_snes_lorom(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_snes(SNES_DUMPER, KIB(48), 0x7fc0, 0x30);
	mu_assert_true(is_detected(bin, &image, "sfc", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "sfc");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "snes", "snes", 16, "Super NES / Super Famicom");
	// The header of the dumper is not a part of the last bank.
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	check_section(section_at(bf, 0), "rom_80", 0x200, 0x8000, 0x808000, 0x8000, RZ_PERM_RX);
	check_section(section_at(bf, 1), "rom_81", 0x8200, 0x4000, 0x818000, 0x8000, RZ_PERM_RX);
	check_section(section_at(bf, 2), "mirror_00", 0x200, 0x8000, 0x8000, 0x8000, RZ_PERM_RX);
	check_section(section_at(bf, 3), "mirror_01", 0x8200, 0x4000, 0x18000, 0x8000, RZ_PERM_RX);
	check_entry(bf, 0, 0x210, 0x8010);
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 10, "symbols");
	mu_assert_eq(rz_pvector_len(bf->o->mem), 64 * 3 + 48 + 14 * 2 + 2, "memory");
	mu_assert_true(has_header(bf, "\"speed\":\"fast\",\"map_mode\":\"LoROM 32K Banks (LoROM)\",\"cartridge\":\"ROM\",\"size\":\"32 KB\",\"country\""), "header");
	free(image.data);

	image = new_snes(0, KIB(64), 0x7fc0, 0x20);
	put_text(&image, 0x7fc0, "042J");
	image.data[0x7fd7] = 11;
	image.data[0x7fd8] = 32;
	bf = open_image(bin, &image, "sfc");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	mu_assert_true(has_header(bf, "\"cartridge\":\"ROM+SGB2\",\"size\":\"2 MB\",\"sram_size\":\"unknown 0x20\""), "sizes");

	// Without a valid checksum the size of the file must match.
	rz_write_le16(image.data + 0x7fdc, 0);
	mu_assert_false(is_detected(bin, &image, "sfc", 0xff), "different size");
	image.data[0x7fd7] = 6;
	mu_assert_true(is_detected(bin, &image, "sfc", 0xff), "same size");
	image.data[0x7fd7] = 64 + 6;
	mu_assert_false(is_detected(bin, &image, "sfc", 0xff), "size with too many bits");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static ut64 almost_4_gib(RzBuffer *buf) {
	return UT32_MAX - 0xff;
}

/** \brief The sizes at both ends of the 32-bit range, for which the sections are limited as well. */
static bool test_snes_file_sizes(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_snes(SNES_DUMPER, KIB(48), 0x7fc0, 0x30);
	RzBinFile *bf = open_image(bin, &image, "sfc");
	mu_assert_notnull(bf, "opened");
	RzPVector *sections = NULL;

	// The file becomes shorter than the header of the dumper after it was opened.
	mu_assert_true(rz_buf_resize(bf->buf, 0x100), "resize");
	sections = bf->o->plugin->sections(bf);
	mu_assert_eq(rz_pvector_len(sections), 0, "no content");
	rz_pvector_free(sections);

	const RzBufferMethods methods = { .get_size = almost_4_gib };
	RzBuffer *large = rz_buf_new_with_methods(&methods, NULL, RZ_BUFFER_CUSTOM);
	mu_assert_notnull(large, "large file");
	RzBuffer *original = bf->buf;
	bf->buf = large;
	sections = bf->o->plugin->sections(bf);
	bf->buf = original;
	rz_buf_free(large);
	mu_assert_eq(rz_pvector_len(sections), 2 * 0x20000, "sections");
	check_section(rz_pvector_at(sections, 0x1ffff), "rom_2007f", 0xffff8200, 0x7d00, 0x2007f8000, 0x8000, RZ_PERM_RX);
	rz_pvector_free(sections);

	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_snes_hirom(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_snes(0, KIB(96), 0xffc0, 0x21);
	RzBinFile *bf = open_image(bin, &image, "sfc");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 5, "sections");
	check_section(section_at(bf, 1), "rom_c1", 0x10000, 0x8000, 0xc10000, 0x10000, RZ_PERM_RX);
	check_section(section_at(bf, 3), "mirror_01", 0x10000, 0x8000, 0x18000, 0x8000, RZ_PERM_RX);
	check_section(section_at(bf, 4), "mirror_80", 0x8000, 0x8000, 0x808000, 0x8000, RZ_PERM_RX);
	// All addresses have 24 bits.
	void **it;
	rz_pvector_foreach (bf->o->mem, it) {
		RzBinMem *memory = *it;
		mu_assert_true(memory->addr < 0x1000000, "address of the memory");
	}
	RzBinMem *memory = find_memory(bf->o->mem, 0xff8000);
	mu_assert_notnull(memory, "upper half of the last bank");
	mu_assert_streq(memory->name, "ROM_ff", "name of the memory");
	RzBinMem *mirror = rz_pvector_at(memory->mirrors, 0);
	mu_assert_eq(mirror->addr, 0xbf8000, "mirror");
	free(image.data);

	// This mode has neither sections nor memory.
	image = new_snes(0, KIB(64), 0x7fc0, 0x25);
	bf = open_image(bin, &image, "sfc");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "no sections");
	mu_assert_eq(rz_pvector_len(bf->o->mem), 0, "no memory");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

#define MODULE_OFFSET 0x80

/**
 * \brief Write a module with an import, a symbol and a third one whose name has no terminator.
 *
 * It is at MODULE_OFFSET and extends to the end of the image, which has 0x200 bytes or more.
 */
static void put_module(Image *image) {
	ut8 *data = image->data;
	const size_t symbols = 0x120;
	const size_t strings = image->size - 12;
	rz_write_le32(data + 4, MODULE_OFFSET);
	put_text(image, MODULE_OFFSET, "MOD0");
	rz_write_le32(data + MODULE_OFFSET + 24, 0x20);
	ut8 *object = data + MODULE_OFFSET + 0x20;
	const ut64 base = 0x1000;
	rz_write_le64(object + rz_offsetof(MODObject, base), base);
	rz_write_le64(object + rz_offsetof(MODObject, relplt), base + 0x180);
	rz_write_le64(object + rz_offsetof(MODObject, symtab), base + symbols);
	rz_write_le64(object + rz_offsetof(MODObject, strtab), base + strings);
	put_text(image, strings, "imp");
	put_text(image, strings + 4, "sym");
	put_text(image, strings + 8, "last");
	rz_write_le64(data + 0x180 + 24, 0x48);
	const ut64 addresses[] = { 0, 0x10, 0x20 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(addresses); i++) {
		ut8 *symbol = data + symbols + 8 + i * 24;
		rz_write_le64(symbol, addresses[i]);
		rz_write_le64(symbol + 8, i + 5);
		rz_write_le32(symbol + 16, i * 4);
	}
	// No string is at this offset.
	rz_write_le32(data + symbols + 8 + 3 * 24 + 16, 0x1000);
}

static Image new_nro(void) {
	Image image = new_image(0x400);
	put_module(&image);
	put_text(&image, 0x10, "NRO0");
	rz_write_le32(image.data + 0x18, 0x300);
	rz_write_le32(image.data + 0x304, 0x10);
	const ut32 segments[] = { 0, 0x200, 0x200, 0x80, 0x280, 0x40 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(segments); i++) {
		rz_write_le32(image.data + 0x20 + i * 4, segments[i]);
	}
	return image;
}

static bool test_nro(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_nro();
	mu_assert_true(is_detected(bin, &image, "nro", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "nro");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "arm", "switch", 64, "Nintendo Switch");
	mu_assert_streq(bf->o->info->rclass, "nro0", "class");
	check_entry(bf, 0, 0x80, 0x80 + MODULE_OFFSET);
	mu_assert_eq(rz_pvector_len(bf->o->maps), 4, "maps");
	RzBinMap *map = rz_pvector_at(bf->o->maps, 0);
	mu_assert_streq(map->name, "sig0", "map");
	mu_assert_eq(map->psize, 0x10, "size of the map");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 6, "sections");
	check_section(section_at(bf, 1), "mod0", 0x80, 0, 0x100, 0, RZ_PERM_R);
	check_section(section_at(bf, 5), "data", 0x280, 0x40, 0x300, 0x40, RZ_PERM_RW);
	mu_assert_eq(rz_pvector_len(bf->o->imports), 1, "imports");
	RzBinImport *import = rz_pvector_at(bf->o->imports, 0);
	mu_assert_streq(import->name, "imp", "import");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_true(symbol->is_imported, "imported");
	mu_assert_eq(symbol->paddr, 0x40, "offset of the import");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "sym", "symbol");
	mu_assert_eq(symbol->paddr, 0x10, "offset of the symbol");
	mu_assert_eq(symbol->vaddr, 0x90, "address of the symbol");
	mu_assert_eq(symbol->size, 6, "size of the symbol");
	symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "last", "name at the end of the file");

	// Offsets close to 4 GiB are not in the file.
	rz_write_le32(image.data + 0x18, 0xfffffff8);
	bf = open_image(bin, &image, "nro");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 3, "maps without the invalid one");
	rz_write_le32(image.data + 4, 0xfffffff8);
	bf = open_image(bin, &image, "nro");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections without the invalid one");
	free(image.data);

	// Offsets of names are not truncated to 32 bits.
	image = new_nro();
	const size_t strtab = MODULE_OFFSET + 0x20 + rz_offsetof(MODObject, strtab);
	rz_write_le64(image.data + strtab, rz_read_le64(image.data + strtab) + UT32_MAX + 1);
	bf = open_image(bin, &image, "nro");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 0, "no symbols");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief The headers of SIG0 and MOD0 are at both sides of the offset 4 GiB. */
static bool test_nro_large(void) {
	const ut32 offset = 0xfffffffc;
	RzBin *bin = rz_bin_new();
	Image image = new_nro();
	rz_write_le32(image.data + 4, offset);
	rz_write_le32(image.data + 0x18, offset);
	RzBuffer *large = rz_buf_new_sparse(0xff);
	mu_assert_notnull(large, "large file");
	mu_assert_eq(rz_buf_write_at(large, 0, image.data, image.size), image.size, "start of the file");
	// The object of the module is at the start of the file, as its offset has 32 bits.
	ut8 header[0x40] = "MOD0";
	rz_write_le32(header + 4, 0x30);
	rz_write_le32(header + 24, MODULE_OFFSET + 0x20 - offset);
	mu_assert_eq(rz_buf_write_at(large, offset, header, sizeof(header)), sizeof(header), "headers");

	RzBinFile *bf = open_image(bin, &image, "nro");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 0, "no symbols in the short file");
	const RzBinPlugin *plugin = bf->o->plugin;
	RzBuffer *original = bf->buf;
	RzBinObject *original_object = bf->o;
	RzBinObject object = { 0 };
	bf->buf = large;
	bf->o = &object;
	RzPVector *maps = plugin->maps(bf);
	RzPVector *sections = plugin->sections(bf);
	mu_assert_true(plugin->load_buffer(bf, &object, large, NULL), "loaded");
	RzPVector *symbols = plugin->symbols(bf);
	RzPVector *imports = plugin->imports(bf);
	plugin->destroy(bf);
	bf->buf = original;
	bf->o = original_object;

	RzBinMap *map = rz_pvector_at(maps, 0);
	mu_assert_streq(map->name, "sig0", "map");
	mu_assert_eq(map->paddr, offset, "offset of the map");
	mu_assert_eq(map->psize, 0x30, "size of the map");
	check_section(rz_pvector_at(sections, 1), "mod0", offset, 0x30, 2 * (ut64)offset, 0x30, RZ_PERM_R);
	mu_assert_eq(rz_pvector_len(symbols), 3, "symbols");
	mu_assert_eq(rz_pvector_len(imports), 1, "imports");
	rz_pvector_free(symbols);
	rz_pvector_free(imports);
	rz_pvector_free(maps);
	rz_pvector_free(sections);
	rz_buf_free(large);
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief Write an LZ4 block with literals only, and return its size. */
static size_t put_block(ut8 *output, const ut8 *data, size_t size) {
	size_t length = 0;
	if (size < 15) {
		output[length++] = size << 4;
	} else {
		output[length++] = 0xf0;
		size_t rest = size - 15;
		for (; rest >= 255; rest -= 255) {
			output[length++] = 255;
		}
		output[length++] = rest;
	}
	memcpy(output + length, data, size);
	return length + size;
}

/** \brief A file with the parts of \p content in its three sections. */
static Image new_nso(const Image *content, size_t text, size_t ro) {
	Image image = new_image(0x100 + content->size + 64);
	const size_t sizes[] = { text, ro, content->size - text - ro };
	const ut8 *data = content->data;
	size_t offset = 0x100;
	put_text(&image, 0, "NSO0");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		rz_write_le32(image.data + 0x10 + i * 16, offset);
		rz_write_le32(image.data + 0x14 + i * 16, i * 0x1000);
		rz_write_le32(image.data + 0x18 + i * 16, sizes[i]);
		offset += put_block(image.data + offset, data, sizes[i]);
		data += sizes[i];
	}
	image.size = offset;
	return image;
}

static bool test_nso(void) {
	RzBin *bin = rz_bin_new();
	Image content = new_image(0x200);
	put_module(&content);
	Image image = new_nso(&content, 0x180, 0x40);
	mu_assert_true(is_detected(bin, &image, "nso", 0xff), "detected");
	// The module has an import.
	RzBinFile *bf = open_image(bin, &image, "nso");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "arm", "switch", 64, "Nintendo Switch");
	check_entry(bf, 0, 0x100, 0x08000000);
	mu_assert_eq(rz_pvector_len(bf->o->vfiles), 1, "virtual files");
	RzBinVirtualFile *file = rz_pvector_at(bf->o->vfiles, 0);
	ut8 decompressed[0x200];
	mu_assert_eq(rz_buf_size(file->buf), content.size, "size of the content");
	rz_buf_read_at(file->buf, 0, decompressed, sizeof(decompressed));
	mu_assert_memeq(decompressed, content.data, content.size, "content");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 3, "maps");
	RzBinMap *map = rz_pvector_at(bf->o->maps, 2);
	mu_assert_streq(map->name, "data", "map");
	mu_assert_streq(map->vfile_name, "decompressed", "file of the map");
	mu_assert_eq(map->paddr, 0x1c0, "offset of the map");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	check_section(section_at(bf, 0), "header", 0, 0x100, 0, 0x100, RZ_PERM_R);
	check_section(section_at(bf, 2), "ro", 0x180, 0x40, 0x08001000, 0x40, RZ_PERM_R);
	// The file becomes shorter than the header after it was opened.
	mu_assert_true(rz_buf_resize(bf->buf, 0x10), "resize");
	mu_assert_null(bf->o->plugin->sections(bf), "no sections");
	free(image.data);
	free(content.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief The sum of the sizes has more than 32 bits. */
static bool test_nso_sizes(void) {
	RzBin *bin = rz_bin_new();
	Image content = new_image(0x200);
	Image image = new_nso(&content, 0x180, 0x40);
	rz_write_le32(image.data + 0x28, 0x7fffffff);
	rz_write_le32(image.data + 0x38, 0x80000001);
	mu_assert_null(open_image(bin, &image, "nso"), "sum of the sizes");
	free(image.data);
	free(content.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief The offset of the module is after the end of the content. */
static bool test_nso_small(void) {
	RzBin *bin = rz_bin_new();
	Image content = new_image(3);
	Image image = new_nso(&content, 1, 1);
	mu_assert_null(open_image(bin, &image, "nso"), "content without a header");
	free(image.data);
	free(content.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_dol(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x200);
	rz_write_be32(image.data, 0x100);
	rz_write_be32(image.data + 0x48, 0x80003100);
	rz_write_be32(image.data + 0x90, 0x40);
	// The last data section, one without a size and one without an address.
	rz_write_be32(image.data + 0x44, 0x180);
	rz_write_be32(image.data + 0x8c, 0x80010000);
	rz_write_be32(image.data + 0xd4, 0x20);
	rz_write_be32(image.data + 4, 0x140);
	rz_write_be32(image.data + 0x4c, 0x80005000);
	rz_write_be32(image.data + 8, 0x140);
	rz_write_be32(image.data + 0x98, 0x40);
	rz_write_be32(image.data + 0xd8, 0x80020000);
	rz_write_be32(image.data + 0xdc, 0x1000);
	rz_write_be32(image.data + 0xe0, 0x80003120);
	mu_assert_true(is_detected(bin, &image, "dol", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "dol");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "ppc", "wii-ios", 32, "Nintendo Wii/GC");
	mu_assert_true(bf->o->info->big_endian, "byte order");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	check_section(section_at(bf, 0), ".text0", 0x100, 0x40, 0x80003100, 0x40, RZ_PERM_RX);
	check_section(section_at(bf, 1), ".data10", 0x180, 0x20, 0x80010000, 0x20, RZ_PERM_R);
	check_section(section_at(bf, 2), ".bss", UT64_MAX, 0x1000, 0x80020000, 0x1000, RZ_PERM_RW);
	check_entry(bf, 0, 0x120, 0x80003120);
	mu_assert_true(has_header(bf, "\"text_paddr\":[256,320,320,0,0,0,0]"), "header");
	image.size = 0xff;
	mu_assert_null(open_image(bin, &image, "dol"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_smd(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x400);
	rz_write_be32(image.data, 0xffff00);
	rz_write_be32(image.data + 4, 0x210);
	rz_write_be32(image.data + 0xfc, 0x220);
	put_text(&image, 0x100, "SEGA GENESIS XYZ");
	put_text(&image, 0x180, "GM 00001234-00");
	rz_write_be16(image.data + 0x18e, 0xabcd);
	rz_write_be32(image.data + 0x1a4, 0x3ff);
	rz_write_be32(image.data + 0x1a8, 0xff0000);
	rz_write_be32(image.data + 0x1ac, 0xffffff);
	mu_assert_true(is_detected(bin, &image, "smd", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "smd");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "m68k", "smd", 32, "Sega Megadrive");
	mu_assert_streq(bf->o->info->bclass, "SEGA GENESIS XYZ", "system without a terminator");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "vectors");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "Reserv3F", "last vector");
	mu_assert_eq(symbol->ordinal, 63, "index of the vector");
	mu_assert_eq(symbol->vaddr, 0x220, "address of the vector");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	check_section(section_at(bf, 2), ".text", 0x200, 0x3ff, 0x200, 0x3ff, RZ_PERM_RX);
	check_section(section_at(bf, 3), ".ram", UT64_MAX, 0, 0xff0000, 0xfdff, RZ_PERM_RWX);
	check_entry(bf, 0, 0x210, 0x210);
	mu_assert_true(has_header(bf, "\"SerialNumber\":\"GM 00001234-00\",\"CheckSum\":43981"), "header");
	image.size = 0x1ff;
	mu_assert_null(open_image(bin, &image, "smd"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_sms(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x4000);
	put_text(&image, 0x3ff0, "TMR SEGA");
	put(&image, 0x3ff8, "\1\2\x34\x12\x26\x70\xa5\x4c", 8);
	mu_assert_true(is_detected(bin, &image, "sms", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "sms");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "z80", "sms", 8, "SEGA Sega Master System");
	mu_assert_true(has_header(bf, "\"checksum\":4660,\"product_code\":\"107026\",\"version\":5,\"console\":\"Sega Master System\",\"region\":\"Export\",\"size_kb\":32}"), "header");

	put_text(&image, 0x3fe0, "SDSC");
	put(&image, 0x3fe4, "\x01\x23\x31\x12\x99\x19", 6);
	put_text(&image, 0x100, "somebody");
	rz_write_le16(image.data + 0x3fea, 0x100);
	rz_write_le16(image.data + 0x3fec, 0xffff);
	// This text ends with the file.
	rz_write_le16(image.data + 0x3fee, 0x3ffd);
	put(&image, 0x3ffd, "\x70\x25", 2);
	image.data[0x3fff] = 'L';
	bf = open_image(bin, &image, "sms");
	mu_assert_notnull(bf, "opened");
	mu_assert_true(has_header(bf, "\"version\":\"01.23\\n\",\"date\":\"1999-12-31\\n\",\"author\":\"somebody\",\"name\":\"\",\"description\":\"p%L\"}"), "homebrew");
	image.size = 0x3fff;
	mu_assert_null(open_image(bin, &image, "sms"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_psxexe(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x900);
	put_text(&image, 0, PSXEXE_ID);
	rz_write_le32(image.data + 0x10, 0x80010020);
	rz_write_le32(image.data + 0x18, 0x80010000);
	rz_write_le32(image.data + 0x1c, 0x100);
	mu_assert_true(is_detected(bin, &image, "psxexe", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "psxexe");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "mips", "psx", 32, "Sony PlayStation 1");
	mu_assert_streq(bf->o->info->cpu, "mips3", "cpu");
	check_section(section_at(bf, 0), "TEXT", 0x800, 0x100, 0x80010000, 0x100, RZ_PERM_RX);
	mu_assert_true(section_at(bf, 0)->has_strings, "strings");
	check_entry(bf, 0, 0x820, 0x80010020);
	mu_assert_true(has_header(bf, "\"id\":\"PS-X EXE\""), "header");
	image.size = 0x100;
	bf = open_image(bin, &image, "psxexe");
	mu_assert_notnull(bf, "opened");
	check_section(section_at(bf, 0), "TEXT", 0x800, 0, 0x80010000, 0x100, RZ_PERM_RX);
	// The file becomes shorter than the header after it was opened.
	mu_assert_true(rz_buf_resize(bf->buf, 0x20), "resize");
	mu_assert_null(bf->o->plugin->info(bf), "no info");
	mu_assert_null(bf->o->plugin->sections(bf), "no sections");
	mu_assert_null(bf->o->plugin->entries(bf), "no entries");
	image.size = sizeof(psxexe_header) - 1;
	mu_assert_null(open_image(bin, &image, "psxexe"), "truncated header");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_prg(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(8);
	put(&image, 0, "\x01\x08", 2);
	mu_assert_false(is_detected(bin, &image, "prg", 0xff), "no magic");
	RzBinFile *bf = open_image(bin, &image, "prg");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "6502", "c64", 8, "Commodore 64");
	check_section(section_at(bf, 0), "prg", 2, 6, 0x801, 6, RZ_PERM_RWX);
	check_entry(bf, 0, 2, 0x801);
	image.size = 1;
	bf = open_image(bin, &image, "prg");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "no content");
	check_entry(bf, 0, 2, 0);
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_spc700(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x10200);
	put_text(&image, 0, "SNES-SPC700 Sound File Data v0.30\x1a\x1a\x1a\x1e");
	mu_assert_true(is_detected(bin, &image, "spc700", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "spc700");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "spc700", "spc700", 16, "SPC700");
	check_section(section_at(bf, 0), "RAM", 0x100, 0x10000, 0, 0x10000, RZ_PERM_R);
	check_entry(bf, 0, 0x100, 0);
	mu_assert_true(has_header(bf, "\"signature\":\"SNES-SPC700 Sound File Data v0.30\",\"signature2\":\"1a1a\",\"has_id666\":true,\"version\":30"), "header");
	// The magic is complete, but not the header.
	image.size = 30;
	bf = open_image(bin, &image, "spc700");
	mu_assert_notnull(bf, "opened");
	mu_assert_null(bf->o->info, "no info");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "no sections");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief Add a module with \p size bytes of content, and return the offset of the content. */
static size_t add_vsf_module(Image *image, const char *name, ut8 major, size_t size) {
	const size_t offset = image->size;
	const size_t header = sizeof(struct vsf_module);
	image->size += header + size;
	image->data = realloc(image->data, image->size);
	memset(image->data + offset, 0, header + size);
	put_text(image, offset, name);
	image->data[offset + 16] = major;
	rz_write_le32(image->data + offset + 18, header + size);
	return offset + header;
}

static Image new_vsf(const char *machine) {
	Image image = new_image(sizeof(struct vsf_hdr));
	put_text(&image, 0, "VICE Snapshot File\032");
	put_text(&image, 21, machine);
	return image;
}

static void put_vsf_registers(Image *image, size_t offset, ut16 pc) {
	rz_write_le32(image->data + offset, 1000);
	put(image, offset + 4, "\1\2\3\4", 4);
	rz_write_le16(image->data + offset + 8, pc);
}

static bool test_vsf(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_vsf("C64");
	size_t registers = add_vsf_module(&image, "MAINCPU", 1, sizeof(struct vsf_maincpu));
	put_vsf_registers(&image, registers, 0x1234);
	// The last module with a name is used.
	registers = add_vsf_module(&image, "MAINCPU", 1, sizeof(struct vsf_maincpu));
	put_vsf_registers(&image, registers, 0xc000);
	const ut64 memory = add_vsf_module(&image, "C64MEM", 0, KIB(64) + 4);
	const ut64 rom = add_vsf_module(&image, "C64ROM", 0, KIB(20));
	mu_assert_true(is_detected(bin, &image, "vsf", 0xff), "detected");
	RzBinFile *bf = open_image(bin, &image, "vsf");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "6502", "C64", 8, "Commodore 64");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	check_section(section_at(bf, 0), "BASIC", rom + KIB(8), KIB(8), 0xa000, KIB(8), RZ_PERM_RX);
	check_section(section_at(bf, 1), "KERNAL", rom, KIB(8), 0xe000, KIB(8), RZ_PERM_RX);
	check_section(section_at(bf, 2), "RAM", memory + 4, KIB(64), 0, KIB(64), RZ_PERM_RWX);
	check_entry(bf, 0, memory + 4, 0xc000);
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 100, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 99);
	mu_assert_streq(symbol->name, "CIA2_CRB", "last symbol");
	mu_assert_eq(symbol->paddr, memory + 4 + 0xdd0f, "offset of the symbol");
	RzBinMem *ram = rz_pvector_at(bf->o->mem, 0);
	mu_assert_eq(ram->size, KIB(64), "size of the memory");
	mu_assert_eq(sdb_num_get(bf->o->kv, "vsf.reg_pc"), 0xc000, "program counter");
	mu_assert_eq(sdb_num_get(bf->o->kv, "vsf.reg_sp"), 4, "stack pointer");
	mu_assert_eq(sdb_num_get(bf->o->kv, "vsf.clock"), 1000, "clock");

	// The last module is longer than the file.
	registers = add_vsf_module(&image, "MAINCPU", 1, sizeof(struct vsf_maincpu));
	image.size -= 1;
	bf = open_image(bin, &image, "vsf");
	mu_assert_notnull(bf, "opened");
	check_entry(bf, 0, memory + 4, 0);
	image.size = registers - 1;
	mu_assert_null(open_image(bin, &image, "vsf"), "truncated module");
	free(image.data);

	image = new_vsf("C128");
	const ut64 rom128 = add_vsf_module(&image, "C128ROM", 0, KIB(48));
	const ut64 memory128 = add_vsf_module(&image, "C128MEM", 0, KIB(128) + 12);
	bf = open_image(bin, &image, "vsf");
	mu_assert_notnull(bf, "opened");
	check_info(bf, "6502", "C128", 8, "Commodore 128");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 6, "sections");
	check_section(section_at(bf, 0), "BASIC", rom128 + KIB(8), KIB(28), 0x4000, KIB(28), RZ_PERM_RX);
	check_section(section_at(bf, 1), "MONITOR", rom128 + KIB(36), KIB(4), 0xb000, KIB(4), RZ_PERM_RX);
	check_section(section_at(bf, 2), "EDITOR", rom128 + KIB(40), KIB(4), 0xc000, KIB(4), RZ_PERM_RX);
	check_section(section_at(bf, 3), "KERNAL", rom128, KIB(8), 0xe000, KIB(8), RZ_PERM_RX);
	check_section(section_at(bf, 5), "RAM BANK 1", memory128 + 12 + KIB(64), KIB(64), 0, KIB(64), RZ_PERM_RWX);
	free(image.data);

	rz_bin_free(bin);
	mu_end;
}

static bool test_vsf_unsupported(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_vsf("PET");
	mu_assert_null(open_image(bin, &image, "vsf"), "other machine");
	put_text(&image, 0, "vice");
	mu_assert_null(open_image(bin, &image, "vsf"), "other magic");
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

/** \brief The layouts which the Odin version mirrors. */
static bool test_layout(void) {
#define check_offset(type, member, offset) mu_assert_eq(rz_offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)
	check_offset(ines_hdr, ram_bank_count_8k, 8);
	check_size(ines_hdr, 16);
	check_offset(gb_header_t, title, 52);
	check_offset(gb_header_t, cgb_flag, 72);
	check_offset(gb_header_t, sgb_flag, 75);
	check_offset(gb_header_t, header_checksum, 82);
	check_offset(gb_header_t, global_checksum, 84);
	check_size(gb_header_t, 88);
	check_offset(gba_header_t, title, 160);
	check_offset(gba_header_t, fixed_value, 178);
	check_offset(gba_header_t, software_version, 188);
	check_size(gba_header_t, 192);
	check_offset(N3DSFirmSectHdr, sha256, 16);
	check_offset(N3DSFirmSectHdr, type, 48);
	check_size(N3DSFirmSectHdr, 52);
	check_offset(N3DSFirmHdr, sections, 64);
	check_offset(N3DSFirmHdr, rsa2048, 272);
	check_size(N3DSFirmHdr, 528);
	check_size(NDSOverlayTblEntry, 32);
	check_size(NDSFatEntry, 8);
	check_offset(NDSHeader, arm9_rom_offset, 32);
	check_offset(NDSHeader, secure_area_crc, 108);
	check_offset(NDSHeader, secure_disable, 120);
	check_offset(NDSHeader, logo, 192);
	check_offset(NDSHeader, header_crc, 350);
	check_size(NDSHeader, 352);
	check_size(NXOStart, 16);
	check_size(MODHeader, 28);
	check_offset(MODObject, strtab_size, 112);
	check_size(MODObject, 184);
	check_offset(psxexe_header, t_addr, 24);
	check_size(psxexe_header, 76);
	check_offset(spc_hdr, has_id666, 35);
	check_size(spc_hdr, 37);
	check_size(struct vsf_hdr, 37);
	check_offset(struct vsf_module, length, 18);
	check_size(struct vsf_module, 22);
	check_offset(struct vsf_maincpu, pc, 8);
	check_size(struct vsf_maincpu, 19);
	check_offset(struct vsf_c64mem, ram, 4);
	check_offset(struct vsf_c64rom, basic, 0x2000);
	check_offset(struct vsf_c128mem, ram, 12);
	check_offset(struct vsf_c128rom, basic, 0x2000);
	check_offset(struct vsf_c128rom, editor, 0xa000);
#if UINTPTR_MAX == UINT64_MAX
	check_offset(RzBinNXOObj, decompressed, 24);
	check_size(RzBinNXOObj, 40);
	check_offset(struct rz_bin_vsf_obj, rom, 8);
	check_offset(struct rz_bin_vsf_obj, kv, 32);
	check_size(struct rz_bin_vsf_obj, 40);
#endif
#undef check_offset
#undef check_size
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_nes);
	mu_run_test(test_n3ds);
	mu_run_test(test_n64);
	mu_run_test(test_nds);
	mu_run_test(test_nds_endless);
	mu_run_test(test_gb);
	mu_run_test(test_gba);
	mu_run_test(test_snes_lorom);
	mu_run_test(test_snes_file_sizes);
	mu_run_test(test_snes_hirom);
	mu_run_test(test_nro);
	mu_run_test(test_nro_large);
	mu_run_test(test_nso);
	mu_run_test(test_nso_sizes);
	mu_run_test(test_nso_small);
	mu_run_test(test_dol);
	mu_run_test(test_smd);
	mu_run_test(test_sms);
	mu_run_test(test_psxexe);
	mu_run_test(test_prg);
	mu_run_test(test_spc700);
	mu_run_test(test_vsf);
	mu_run_test(test_vsf_unsupported);
	mu_run_test(test_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
