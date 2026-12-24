// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * Small generated files for the loaders of firmware and kernel images, of the
 * executables of Mac OS, MenuetOS, Pebble, Plan 9, QNX and uClinux, and for CaRT.
 */

#include <rz_bin.h>
#include <rz_util.h>
#include <rz_crypto/rz_rc4.h>
#include "minunit.h"
#include "../../librz/bin/format/bflt/bflt.h"
#include "../../librz/bin/format/cart/cart.h"
#include "../../librz/bin/format/pef/pef.h"
#include "../../librz/bin/format/qnx/qnx.h"

#define FIELD(object, type, field) (((type *)(object)->bin_obj)->field)

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf, const char *filename, bool patch_relocs) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, patch_relocs);
	opt.filename = filename;
	return rz_bin_open_buf(bin, buf, &opt);
}

static RzBinFile *open_bytes(RzBin *bin, const ut8 *data, size_t size) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzBinFile *bf = open_buffer(bin, buf, "image", true);
	rz_buf_free(buf);
	return bf;
}

static bool is_loaded_as(RzBinFile *bf, const char *plugin) {
	return bf && bf->o && RZ_STR_EQ(bf->o->plugin->name, plugin);
}

static RzBinSection *section_at(RzBinFile *bf, size_t index) {
	return rz_pvector_at(bf->o->sections, index);
}

static RzBinSection *section_named(RzBinFile *bf, const char *name) {
	void **it;
	rz_pvector_foreach (bf->o->sections, it) {
		RzBinSection *section = *it;
		if (RZ_STR_EQ(section->name, name)) {
			return section;
		}
	}
	return NULL;
}

#define mu_assert_section(section, start, address, file_size, memory_size, flags) \
	do { \
		RzBinSection *_section = (section); \
		mu_assert_notnull(_section, "section " #section); \
		mu_assert_eq(_section->paddr, start, "offset of " #section); \
		mu_assert_eq(_section->vaddr, address, "address of " #section); \
		mu_assert_eq(_section->size, file_size, "size in the file of " #section); \
		mu_assert_eq(_section->vsize, memory_size, "size in memory of " #section); \
		mu_assert_eq(_section->perm, flags, "permissions of " #section); \
	} while (0)

/** \brief The structure of the object as JSON, without spaces. */
static char *structure_of(RzBinFile *bf) {
	return bf->o->structured_data ? rz_structured_data_to_json(bf->o->structured_data) : NULL;
}

#define mu_assert_structure_has(bf, text) \
	do { \
		char *_json = structure_of(bf); \
		mu_assert_notnull(_json, "structure"); \
		mu_assert_notnull(strstr(_json, text), "member of the structure"); \
		free(_json); \
	} while (0)

// Unknown files

static bool test_any(void) {
	RzBin *bin = rz_bin_new();
	const char *text = "just some text which no loader knows";
	RzBinFile *bf = open_bytes(bin, (const ut8 *)text, strlen(text));
	mu_assert_true(is_loaded_as(bf, "any"), "plugin");
	mu_assert_streq(bf->o->info->file, "image", "file");
	mu_assert_streq(bf->o->info->lang, "", "language");
	mu_assert_false(bf->o->info->big_endian, "endianness");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "sections");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 0, "entries");
	rz_bin_free(bin);
	mu_end;
}

// bFLT

#define BFLT_SIZE       0x200
#define BFLT_DATA       0x100
#define BFLT_DATA_END   0x180
#define BFLT_BSS_END    0x1c0
#define BFLT_RELOCS     0x180
#define BFLT_BASE       0x10000
#define BFLT_DATA_VADDR 0x120 ///< After the pointer to the shared library, aligned to 32 bytes

static void bflt_init(ut8 *data, ut32 flags, ut32 reloc_count) {
	const ut32 fields[] = { FLAT_VERSION, 0x44, BFLT_DATA, BFLT_DATA_END, BFLT_BSS_END, 0x1000, BFLT_RELOCS, reloc_count, flags };
	memset(data, 0, BFLT_SIZE);
	memcpy(data, "bFLT", 4);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_write_be32(data + 4 + i * 4, fields[i]);
	}
}

static bool test_bflt(void) {
	ut8 data[BFLT_SIZE];
	bflt_init(data, 0, 2);
	rz_write_be32(data + BFLT_RELOCS, 0x50 - BFLT_HDR_SIZE);
	rz_write_be32(data + BFLT_RELOCS + 4, 0x110 - BFLT_HDR_SIZE);
	rz_write_be32(data + 0x50, 0x130 - BFLT_HDR_SIZE);
	rz_write_be32(data + 0x110, 0x60 - BFLT_HDR_SIZE);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "bflt"), "plugin");
	mu_assert_streq(bf->o->info->arch, "arm", "arch");
	mu_assert_false(bf->o->info->big_endian, "endianness");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0x44, "entry");

	mu_assert_eq(rz_pvector_len(bf->o->sections), 6, "sections");
	mu_assert_section(section_named(bf, "TEXT"), 0, 0, 0x100, 0x100, RZ_PERM_RWX);
	mu_assert_section(section_named(bf, "DATA"), 0x100, BFLT_DATA_VADDR, 0x80, 0xc0, RZ_PERM_RWX);
	mu_assert_section(section_named(bf, "text"), 0x40, 0x40, 0xc0, 0xc0, RZ_PERM_RWX);
	mu_assert_section(section_named(bf, "data"), 0x100, BFLT_DATA_VADDR, 0x80, 0x80, RZ_PERM_RWX);
	mu_assert_section(section_named(bf, "bss"), 0x180, BFLT_DATA_VADDR + 0x80, 0, 0x40, RZ_PERM_RWX);

	mu_assert_eq(bf->o->relocs->relocs_count, 2, "relocs");
	RzBinReloc *reloc = bf->o->relocs->relocs[0];
	mu_assert_eq(reloc->paddr, 0x50, "offset of the first reloc");
	mu_assert_eq(reloc->target_vaddr, BFLT_DATA_VADDR + 0x30, "target of the first reloc");
	reloc = bf->o->relocs->relocs[1];
	mu_assert_eq(reloc->vaddr, BFLT_DATA_VADDR + 0x10, "address of the second reloc");
	mu_assert_eq(reloc->target_vaddr, 0x60, "target of the second reloc");

	mu_assert_eq(rz_pvector_len(bf->o->vfiles), 1, "virtual files");
	RzBinVirtualFile *patched = rz_pvector_at(bf->o->vfiles, 0);
	ut32 value;
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x50, &value), "read the first reloc");
	mu_assert_eq(value, BFLT_DATA_VADDR + 0x30, "patched value in the text");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x110, &value), "read the second reloc");
	mu_assert_eq(value, 0x60, "patched value in the data");
	mu_assert_structure_has(bf, "\"BssEnd\":448");
	rz_bin_free(bin);
	mu_end;
}

static bool test_bflt_got(void) {
	ut8 data[BFLT_SIZE];
	bflt_init(data, FLAT_FLAG_GOTPIC, 0);
	// movea.l, which is m68k
	data[0x44] = 0x20;
	data[0x45] = 0x40;
	rz_write_be32(data + BFLT_DATA, 0x10);
	rz_write_be32(data + BFLT_DATA + 8, 0xc8);
	rz_write_be32(data + BFLT_DATA + 12, UT32_MAX);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "bflt"), "plugin");
	mu_assert_streq(bf->o->info->arch, "m68k", "arch");
	mu_assert_true(bf->o->info->big_endian, "endianness");
	mu_assert_eq(bf->o->relocs->relocs_count, 3, "relocs");
	mu_assert_eq(bf->o->relocs->relocs[0]->target_vaddr, 0x50, "target in the text");
	mu_assert_eq(bf->o->relocs->relocs[1]->target_vaddr, 0, "0 has no target");
	mu_assert_eq(bf->o->relocs->relocs[2]->target_vaddr, BFLT_DATA_VADDR + 8, "target in the data");
	rz_bin_free(bin);
	mu_end;
}

/** No size is negative if the parts in the header overlap. */
static bool test_bflt_inverted_header(void) {
	ut8 data[BFLT_SIZE];
	bflt_init(data, 0, 0);
	rz_write_be32(data + 12, 0x20);
	rz_write_be32(data + 16, 0x10);
	rz_write_be32(data + 20, 0x8);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "bflt"), "plugin");
	mu_assert_eq(section_named(bf, "text")->size, 0, "text");
	mu_assert_eq(section_named(bf, "DATA")->size, 0, "DATA in the file");
	mu_assert_eq(section_named(bf, "DATA")->vsize, 0, "DATA in memory");
	mu_assert_eq(section_named(bf, "data")->size, 0, "data");
	mu_assert_eq(section_named(bf, "bss")->vsize, 0, "bss");
	void **it;
	rz_pvector_foreach (bf->o->maps, it) {
		RzBinMap *map = *it;
		mu_assert_true(map->psize <= sizeof(data) && map->vsize <= sizeof(data), "size of a map");
	}
	rz_bin_free(bin);
	mu_end;
}

/** The offset of a relocation is relative to the end of the header, the sum does not wrap around. */
static bool test_bflt_reloc_out_of_range(void) {
	ut8 data[BFLT_SIZE];
	bflt_init(data, 0, 1);
	rz_write_be32(data + BFLT_RELOCS, UT32_MAX - BFLT_HDR_SIZE + 1 + 0x10);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "bflt"), "plugin");
	mu_assert_eq(bf->o->relocs->relocs_count, 0, "relocs");
	rz_bin_free(bin);
	mu_end;
}

// BIOS

#define BIOS_VECTOR 0x10 ///< Distance of the reset vector to the end

static bool test_bios(void) {
	const size_t size = 0x20000;
	ut8 *data = calloc(1, size);
	mu_assert_notnull(data, "allocated");
	data[size - BIOS_VECTOR] = 0xea;
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, size);
	mu_assert_true(is_loaded_as(bf, "bios"), "plugin");
	mu_assert_eq(bf->o->info->bits, 16, "bits");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	mu_assert_section(section_at(bf, 0), 0x10000, 0xf0000, 0x10000, 0x10000, RZ_PERM_RWX);
	mu_assert_section(section_at(bf, 1), 0, 0xe0000, 0x10000, 0x10000, RZ_PERM_RWX);
	mu_assert_structure_has(bf, "\"type\":\"far jump\"");
	rz_bin_free(bin);

	data[size - BIOS_VECTOR] = 0xe9;
	bin = rz_bin_new();
	bf = open_bytes(bin, data + 0x10000, size - 0x10000);
	mu_assert_true(is_loaded_as(bf, "bios"), "plugin");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections of a small image");
	mu_assert_structure_has(bf, "\"type\":\"near jump\"");
	rz_bin_free(bin);

	bin = rz_bin_new();
	bf = open_bytes(bin, data + 0x10001, size - 0x10001);
	mu_assert_true(is_loaded_as(bf, "any"), "less than 64 KiB");
	rz_bin_free(bin);
	free(data);
	mu_end;
}

/** The offset of the reset vector does not fit into 32 bits. */
static bool test_bios_large(void) {
	const ut64 size = 0x100000000ULL + 0x20000;
	ut8 vector[BIOS_VECTOR] = { 0xea };
	const ut8 start[4] = { 0 };
	RzBuffer *buf = rz_buf_new_sparse(0);
	mu_assert_eq(rz_buf_write_at(buf, 0, start, sizeof(start)), sizeof(start), "written");
	mu_assert_eq(rz_buf_write_at(buf, size - sizeof(vector), vector, sizeof(vector)), sizeof(vector), "written");
	mu_assert_eq(rz_buf_size(buf), size, "size");
	RzBin *bin = rz_bin_new();
	RzBinPlugin *plugin = ht_sp_find(bin->plugins, "bios", NULL);
	mu_assert_notnull(plugin, "plugin");
	mu_assert_true(plugin->check_buffer(buf), "recognized");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

// Android boot images

#define BOOT_SIZE 0x4000
#define BOOT_PAGE 0x800

static void bootimg_init(ut8 *data, ut32 version) {
	memset(data, 0, BOOT_SIZE);
	memcpy(data, "ANDROID!", 8);
	const ut32 fields[] = { 0x801, 0x8000, 0x1, 0x1000000, 0x10, 0xf00000, 0x100, BOOT_PAGE, version, 7 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_write_le32(data + 8 + i * 4, fields[i]);
	}
	// neither the name nor the command line have a terminator
	memset(data + 48, 'n', 16);
	memset(data + 64, 'c', 512);
	rz_write_le32(data + 576, 0x1234);
	strcpy((char *)data + 608, "extra");
	rz_write_le32(data + 1632, 5);
	rz_write_le64(data + 1636, 0x123456789aULL);
	rz_write_le32(data + 1644, 0x670);
	rz_write_le32(data + 1648, 0x99);
	rz_write_le64(data + 1652, 0x1f00000);
}

static bool test_bootimg_with_addresses(void) {
	const ut32 header_sizes[] = { 1632, 1648, 1660 };
	ut8 *data = malloc(BOOT_SIZE);
	mu_assert_notnull(data, "allocated");
	for (ut32 version = 0; version < RZ_ARRAY_SIZE(header_sizes); version++) {
		bootimg_init(data, version);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, BOOT_SIZE);
		mu_assert_true(is_loaded_as(bf, "bootimg"), "plugin");
		mu_assert_streq(bf->o->info->os, "android", "os");
		RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->paddr, BOOT_PAGE, "entry in the file");
		mu_assert_eq(entry->vaddr, 0x8000, "entry in memory");
		char name[17];
		memset(name, 'n', 16);
		name[16] = 0;
		mu_assert_streq(sdb_const_get(bf->o->kv, "name"), name, "name");
		mu_assert_eq(strlen(sdb_const_get(bf->o->kv, "cmdline")), 512, "command line");
		mu_assert_streq(sdb_const_get(bf->o->kv, "extra_cmdline"), "extra", "more of the command line");
		mu_assert_eq(sdb_num_get(bf->o->kv, "header_version"), version, "version");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
		mu_assert_section(section_at(bf, 0), 0, 0, header_sizes[version], BOOT_PAGE, RZ_PERM_R);
		mu_assert_section(section_at(bf, 1), BOOT_PAGE, 0x8000, 0x801, 0x802, RZ_PERM_R);
		mu_assert_section(section_at(bf, 2), 3 * BOOT_PAGE, 0x1000000, 1, 2, RZ_PERM_RX);
		// each part starts at a page of its own
		mu_assert_section(section_at(bf, 3), 4 * BOOT_PAGE, 0xf00000, 0x10, 0x20, RZ_PERM_RX);
		mu_assert_structure_has(bf, "\"extra_cmdline\":\"extra\"");
		if (version > 0) {
			mu_assert_structure_has(bf, "\"recovery_dtbo_acpio_offset\":78187493530");
		}
		if (version > 1) {
			mu_assert_structure_has(bf, "\"dtb_addr\":32505856");
		}
		rz_bin_free(bin);
	}
	free(data);
	mu_end;
}

static bool test_bootimg_without_addresses(void) {
	const ut32 header_sizes[] = { 1580, 1584 };
	ut8 *data = malloc(BOOT_SIZE);
	mu_assert_notnull(data, "allocated");
	for (ut32 version = 3; version <= 4; version++) {
		memset(data, 0, BOOT_SIZE);
		memcpy(data, "ANDROID!", 8);
		rz_write_le32(data + 8, 0x1001);
		rz_write_le32(data + 12, 0x20);
		rz_write_le32(data + 40, version);
		strcpy((char *)data + 44, "console=ttyS0");
		rz_write_le32(data + 1580, 0x77);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, BOOT_SIZE);
		mu_assert_true(is_loaded_as(bf, "bootimg"), "plugin");
		mu_assert_streq(sdb_const_get(bf->o->kv, "cmdline"), "console=ttyS0", "command line");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
		mu_assert_section(section_at(bf, 0), 0, 0, header_sizes[version - 3], 0x1000, RZ_PERM_R);
		mu_assert_section(section_at(bf, 1), 0x1000, 0x8000, 0x1001, 0x1002, RZ_PERM_R);
		mu_assert_section(section_at(bf, 2), 0x3000, 0x1000000, 0x20, 0x40, RZ_PERM_RX);
		if (version == 4) {
			mu_assert_structure_has(bf, "\"signature_size\":119");
		}
		rz_bin_free(bin);
	}
	free(data);
	mu_end;
}

/** Without a page size the parts follow each other. */
static bool test_bootimg_without_page_size(void) {
	ut8 *data = malloc(BOOT_SIZE);
	mu_assert_notnull(data, "allocated");
	bootimg_init(data, 0);
	rz_write_le32(data + 8, 0);
	rz_write_le32(data + 36, 0);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, BOOT_SIZE);
	mu_assert_true(is_loaded_as(bf, "bootimg"), "plugin");
	mu_assert_section(section_named(bf, "ramdisk"), 0, 0x1000000, 1, 1, RZ_PERM_RX);
	mu_assert_section(section_named(bf, "second"), 1, 0xf00000, 0x10, 0x10, RZ_PERM_RX);
	rz_bin_free(bin);

	bootimg_init(data, 5);
	bin = rz_bin_new();
	mu_assert_null(open_bytes(bin, data, BOOT_SIZE), "unknown version");
	rz_bin_free(bin);
	free(data);
	mu_end;
}

// MenuetOS

static bool test_menuet(void) {
	const size_t size = 0x80;
	ut8 data[0x80] = { 0 };
	const ut32 fields[] = { 1, 0x40, 0x60, 0x1000, 0x2000, 0x30, 0x34, 0, 0x50, 0x58, 0x44 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_write_le32(data + 8 + i * 4, fields[i]);
	}
	for (char version = '0'; version <= '2'; version++) {
		memcpy(data, "MENUET0", 7);
		data[7] = version;
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, size);
		mu_assert_true(is_loaded_as(bf, "menuet"), "plugin");
		mu_assert_eq(bf->o->size, 0x60, "size");
		RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->paddr, 0x40, "entry");
		mu_assert_section(section_at(bf, 0), 0x40, 0x40, 0x60, 0xc0, RZ_PERM_RX);
		// only this version has a table of imports, the others have code there
		mu_assert_eq(rz_pvector_len(bf->o->sections), version == '2' ? 2 : 1, "sections");
		if (version == '2') {
			mu_assert_section(section_at(bf, 1), 0x50, 0x50, 8, 0x10, RZ_PERM_R);
			mu_assert_structure_has(bf, "\"import_end\":88");
		} else {
			mu_assert_structure_has(bf, version == '0' ? "\"reserved\":8192" : "\"stack_pointer\":8192");
		}
		rz_bin_free(bin);
	}
	rz_write_le32(data + 44, 0x48);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, size);
	mu_assert_section(section_at(bf, 1), 0x50, 0x50, 0, 0, RZ_PERM_R);
	rz_bin_free(bin);

	bin = rz_bin_new();
	bf = open_bytes(bin, data, 40);
	mu_assert_true(is_loaded_as(bf, "menuet"), "plugin of a truncated file");
	mu_assert_structure_has(bf, "\"truncated\":true");
	rz_bin_free(bin);
	mu_end;
}

static bool test_menuet_create(void) {
	const ut8 code[] = { 0x90, 0x91, 0x92, 0x93, 0x94 };
	RzBin *bin = rz_bin_new();
	RzBinArchOptions options = { "x86", 32 };
	RzBuffer *buf = rz_bin_create(bin, "menuet", code, sizeof(code), NULL, 0, &options);
	mu_assert_notnull(buf, "created");
	RzBinFile *bf = open_buffer(bin, buf, "created", false);
	mu_assert_true(is_loaded_as(bf, "menuet"), "plugin");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	ut8 start[sizeof(code)];
	mu_assert_eq(rz_buf_read_at(buf, entry->paddr, start, sizeof(start)), sizeof(start), "code");
	mu_assert_memeq(start, code, sizeof(code), "code");
	mu_assert_structure_has(bf, "\"stack_pointer\":4096,\"parameters\":0,\"path\":0");
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

// Plan 9

static bool test_p9(void) {
	const struct {
		ut32 magic;
		const char *arch;
		int bits;
	} machines[] = {
		{ 0x1eb, "x86", 32 },
		{ 0x8000 | 0xa97, "x86", 64 },
		{ 0x647, "arm", 32 },
		{ 0x2ab, "sparc", 32 },
		{ 0x9cb, "sparc", 64 },
		{ 0x407, "mips", 32 },
		{ 0x6eb, "ppc", 32 },
		{ 0x8000 | 0xb6b, "ppc", 64 },
	};
	const ut32 sizes[] = { 0x1002, 0x20, 0x4000, 0x30, 0x1020, 0x40, 0x50 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(machines); i++) {
		ut8 data[0x100] = { 0 };
		rz_write_be32(data, machines[i].magic);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(sizes); j++) {
			rz_write_be32(data + 4 + j * 4, sizes[j]);
		}
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, sizeof(data));
		mu_assert_true(is_loaded_as(bf, "p9"), "plugin");
		mu_assert_streq(bf->o->info->arch, machines[i].arch, "arch");
		mu_assert_eq(bf->o->info->bits, machines[i].bits, "bits");
		mu_assert_eq(bf->o->size, 0x20 + 0x1002 + 0x20 + 0x30 + 0x40 + 0x50, "size");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 5, "sections");
		mu_assert_section(section_named(bf, "text"), 0x20, 0x20, 0x1002, 0x1004, RZ_PERM_RX);
		mu_assert_section(section_named(bf, "data"), 0x1022, 0x1022, 0x20, 0x40, RZ_PERM_RW);
		mu_assert_section(section_named(bf, "syms"), 0x1042, 0x1042, 0x30, 0x60, RZ_PERM_R);
		mu_assert_section(section_named(bf, "spsz"), 0x1072, 0x1072, 0x40, 0x80, RZ_PERM_R);
		mu_assert_section(section_named(bf, "pcsz"), 0x10b2, 0x10b2, 0x50, 0xa0, RZ_PERM_R);
		rz_bin_free(bin);
	}
	mu_end;
}

/** The sums of the sizes do not fit into 32 bits. */
static bool test_p9_large_sizes(void) {
	ut8 data[0x100];
	memset(data, 0xff, sizeof(data));
	rz_write_be32(data, 0x1eb);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "p9"), "plugin");
	mu_assert_eq(bf->o->size, 0x20 + 5 * (ut64)UT32_MAX, "size");
	mu_assert_section(section_named(bf, "text"), 0x20, 0x20, UT32_MAX, UT32_MAX + 0xfffULL, RZ_PERM_RX);
	mu_assert_section(section_named(bf, "pcsz"), 0x20 + 4 * (ut64)UT32_MAX, 0x20 + 4 * (ut64)UT32_MAX, UT32_MAX, UT32_MAX + 0xfffULL, RZ_PERM_R);
	rz_bin_free(bin);
	mu_end;
}

static bool test_p9_create(void) {
	const ut8 code[] = { 0x90, 0x91, 0x92 };
	const ut8 content[] = { 1, 2, 3, 4 };
	RzBin *bin = rz_bin_new();
	RzBinArchOptions options = { "x86", 32 };
	RzBuffer *buf = rz_bin_create(bin, "p9", code, sizeof(code), content, sizeof(content), &options);
	mu_assert_notnull(buf, "created");
	RzBinFile *bf = open_buffer(bin, buf, "created", false);
	mu_assert_true(is_loaded_as(bf, "p9"), "plugin");
	mu_assert_section(section_named(bf, "text"), 0x20, 0x20, sizeof(code), 2 * sizeof(code), RZ_PERM_RX);
	mu_assert_section(section_named(bf, "data"), 0x20 + sizeof(code), 0x20 + sizeof(code), sizeof(content), 2 * sizeof(content), RZ_PERM_RW);
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

// Pebble

static void pebble_init(ut8 *data, size_t size) {
	memset(data, 0, size);
	memcpy(data, "PBLAPP", 6);
	rz_write_le32(data + 16, 0x99);
	// neither name has a terminator
	memset(data + 24, 'n', 32);
	memset(data + 56, 'c', 32);
	rz_write_le32(data + 92, 0xa0);
	rz_write_le32(data + 100, 0xc0);
	rz_write_le32(data + 104, 3);
}

static bool test_pebble(void) {
	ut8 data[0x100];
	pebble_init(data, sizeof(data));
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "pebble"), "plugin");
	mu_assert_eq(strlen(bf->o->info->bclass), 32, "name");
	mu_assert_eq(strlen(bf->o->info->rclass), 32, "company");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0x99, "entry");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	mu_assert_section(section_named(bf, "relocs"), 0xc0, 0xc0, 12, 12, RZ_PERM_RW);
	mu_assert_section(section_named(bf, "symtab"), 0xa0, 0xa0, 0, 0, RZ_PERM_R);
	mu_assert_section(section_named(bf, "text"), 0x80, 0x80, 0x20, 0x20, RZ_PERM_RWX);
	mu_assert_section(section_named(bf, "header"), 0, 0, 124, 124, RZ_PERM_R);
	rz_bin_free(bin);

	// the system writes the address of the symbol table when it loads the file
	rz_write_le32(data + 92, 0);
	bin = rz_bin_new();
	bf = open_bytes(bin, data, sizeof(data));
	mu_assert_section(section_named(bf, "text"), 0x80, 0x80, 0, 0, RZ_PERM_RWX);
	rz_bin_free(bin);
	mu_end;
}

static int warning_count;

static void count_warnings(const char *output, const char *funcname, const char *filename, ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	warning_count += level >= RZ_LOGLVL_WARN;
}

/** A truncated file is no error of the programmer. */
static bool test_pebble_truncated(void) {
	ut8 data[0x100];
	pebble_init(data, sizeof(data));
	RzBin *bin = rz_bin_new();
	warning_count = 0;
	rz_log_add_callback(count_warnings);
	RzBinFile *bf = open_bytes(bin, data, 100);
	rz_log_del_callback(count_warnings);
	mu_assert_null(bf, "opened");
	mu_assert_eq(warning_count, 0, "warnings");
	rz_bin_free(bin);
	mu_end;
}

// PEF

static void pef_put_section(ut8 *data, size_t index, ut32 address, ut8 kind, ut8 share) {
	ut8 *section = data + PEF_HDR_SIZE + index * PEF_SECTION_HEADER_SIZE;
	const ut32 fields[] = { UT32_MAX, address, 0x40, 0x30, 0x20, 0x100 + index * 0x20 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_write_be32(section + i * 4, fields[i]);
	}
	section[24] = kind;
	section[25] = share;
	section[26] = 4;
}

static bool test_pef(void) {
	const struct {
		const char *name;
		ut32 perm;
	} expected[] = {
		{ "section_0", RZ_PERM_R },
		{ ".text", RZ_PERM_RX },
		{ ".data", RZ_PERM_RW },
		{ "section_3", RZ_PERM_R },
		{ ".rodata", RZ_PERM_R },
		{ ".loader", RZ_PERM_R },
		{ "section_6", RZ_PERM_RWX },
		{ "section_7", RZ_PERM_R },
	};
	const ut8 kinds[] = { DEBUG_RESERVED, EXECUTABLE_READONLY, UNPACKED_DATA, PATTERN_DATA, CONSTANT, LOADER, EXECUTABLE_READWRITE, 0x99 };
	ut8 data[0x200] = { 0 };
	memcpy(data, "Joy!peffpwpc", 12);
	rz_write_be32(data + 12, 1);
	rz_write_be16(data + 32, RZ_ARRAY_SIZE(kinds));
	for (size_t i = 0; i < RZ_ARRAY_SIZE(kinds); i++) {
		pef_put_section(data, i, 0x1000 * i, kinds[i], i);
	}
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "pef"), "plugin");
	mu_assert_streq(bf->o->info->arch, "ppc", "arch");
	mu_assert_true(bf->o->info->big_endian, "endianness");
	mu_assert_eq(rz_pvector_len(bf->o->sections), RZ_ARRAY_SIZE(expected), "sections");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		RzBinSection *section = section_at(bf, i);
		mu_assert_streq(section->name, expected[i].name, "name of a section");
		mu_assert_section(section, 0x100 + i * 0x20, 0x1000 * i, 0x20, 0x40, expected[i].perm);
	}
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0x1000, "entry");
	mu_assert_structure_has(bf, "\"share_kind_name\":\"protected\"");
	mu_assert_structure_has(bf, "\"section_kind_name\":\"reserved\"");
	rz_bin_free(bin);

	memcpy(data + 8, "m68k", 4);
	bin = rz_bin_new();
	bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "pef"), "plugin");
	mu_assert_streq(bf->o->info->arch, "m68k", "arch");
	rz_bin_free(bin);

	// the headers do not fit into the file
	rz_write_be16(data + 32, UT16_MAX);
	bin = rz_bin_new();
	mu_assert_null(open_bytes(bin, data, sizeof(data)), "too many sections");
	rz_bin_free(bin);
	mu_end;
}

// QNX

#define QNX_HEADER_BYTES 0x38 ///< The magic has this size, which is more than the fields use

static size_t qnx_put_record(ut8 *data, size_t offset, ut8 type, ut16 size) {
	data[offset] = type;
	rz_write_le16(data + offset + 2, size);
	return offset + 6;
}

static size_t qnx_init(ut8 *data, size_t size) {
	memset(data, 0, size);
	size_t offset = qnx_put_record(data, 0, LMF_HEADER_REC, QNX_HEADER_BYTES);
	rz_write_le16(data + offset, 400);
	rz_write_le16(data + offset + 4, 386);
	rz_write_le32(data + offset + 24, 0x10);
	rz_write_le32(data + offset + 36, 0xa000);
	offset += QNX_HEADER_BYTES;

	offset = qnx_put_record(data, offset, LMF_LOAD_REC, LMF_DATA_SIZE + 0x20);
	rz_write_le32(data + offset + 2, 0x3000);
	offset += LMF_DATA_SIZE + 0x20;
	offset = qnx_put_record(data, offset, LMF_LOAD_REC, LMF_DATA_SIZE + 0x10);
	offset += LMF_DATA_SIZE + 0x10;
	offset = qnx_put_record(data, offset, LMF_RESOURCE_REC, LMF_RESOURCE_SIZE + 4);
	offset += LMF_RESOURCE_SIZE + 4;
	offset = qnx_put_record(data, offset, LMF_FIXUP_REC, LMF_DATA_SIZE);
	rz_write_le32(data + offset + 2, 0x48);
	offset += LMF_DATA_SIZE;
	offset = qnx_put_record(data, offset, LMF_8087_FIXUP_REC, LMF_DATA_SIZE);
	rz_write_le32(data + offset + 2, 0x50);
	offset += LMF_DATA_SIZE;
	offset = qnx_put_record(data, offset, LMF_RW_END_REC, LMF_DATA_SIZE);
	rz_write_le32(data + offset + 2, 123456);
	offset += LMF_DATA_SIZE;
	return qnx_put_record(data, offset, LMF_IMAGE_END_REC, 0);
}

static bool test_qnx(void) {
	ut8 data[0x200];
	const size_t size = qnx_init(data, sizeof(data));
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, size);
	mu_assert_true(is_loaded_as(bf, "qnx"), "plugin");
	mu_assert_streq(sdb_const_get(bf->o->kv, "qnx.version"), "0x190H", "version");
	mu_assert_streq(sdb_const_get(bf->o->kv, "qnx.image_base"), "0xa000", "base address");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, 0x10, "entry in the file");
	mu_assert_eq(entry->vaddr, 0xa010, "entry in memory");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	mu_assert_section(section_at(bf, 0), 68, 0x3000, 0x20, 0x20, 0);
	mu_assert_section(section_at(bf, 1), 112, 0, 0x10, 0x10, 0);
	mu_assert_streq(section_at(bf, 2)->name, "LMF_RESOURCE", "name of the resource");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 3, "maps");
	mu_assert_eq(bf->o->relocs->relocs_count, 2, "relocs");
	mu_assert_eq(bf->o->relocs->relocs[0]->vaddr, 0x48, "first fixup");
	mu_assert_eq(bf->o->relocs->relocs[1]->vaddr, 0x50, "second fixup");
	char *signature = bf->o->plugin->signature(bf, false);
	mu_assert_streq_free(signature, "123456", "signature");
	signature = bf->o->plugin->signature(bf, true);
	mu_assert_streq_free(signature, "123456", "signature as JSON");
	mu_assert_structure_has(bf, "\"image_base\":40960");
	rz_bin_free(bin);

	// the last record is missing
	bin = rz_bin_new();
	mu_assert_null(open_bytes(bin, data, size - 1), "truncated");
	rz_bin_free(bin);
	mu_end;
}

/** The records end with the file, also if reads after its end succeed. */
static bool test_qnx_without_end(void) {
	ut8 data[0x200];
	const size_t size = qnx_init(data, sizeof(data)) - QNX_RECORD_SIZE;
	// Reads of an overlay do not fail after its end
	RzBuffer *base = rz_buf_new_with_bytes(data, size);
	RzBuffer *buf = rz_buf_new_sparse_overlay(base, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	rz_buf_free(base);
	RzBin *bin = rz_bin_new();
	const RzBinPlugin *plugin = rz_bin_plugin_get(bin, "qnx");
	RzBinObject object = { 0 };
	RzBinFile bf = { .buf = buf, .o = &object };
	Sdb *sdb = sdb_new0();
	mu_assert_true(plugin->check_buffer(buf), "magic");
	mu_assert_false(plugin->load_buffer(&bf, &object, buf, sdb), "no end record");
	mu_assert_null(object.bin_obj, "object");
	sdb_free(sdb);
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

/** The plugin releases its database when the file is closed. */
static bool test_qnx_database_is_released(void) {
	ut8 data[0x200];
	const size_t size = qnx_init(data, sizeof(data));
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, size);
	mu_assert_true(is_loaded_as(bf, "qnx"), "plugin");
	Sdb *kv = FIELD(bf->o, QnxObj, kv);
	kv->refs++;
	rz_bin_free(bin);
	mu_assert_eq(kv->refs, 1, "references after the file is closed");
	sdb_free(kv);
	mu_end;
}

// zImage

static bool test_zimage_arm(void) {
	const char *kernels[] = { "Linux zImage Kernel (2.6-3.16)", "Linux zImage Kernel (3.16-4.14)", "Linux zImage Kernel (4.14+)" };
	for (size_t i = 0; i < 2 * RZ_ARRAY_SIZE(kernels); i++) {
		const bool big_endian = i % 2;
		const size_t age = i / 2;
		ut8 data[0x80] = { 0 };
		rz_write_ble32(data, 0xe1a00000, big_endian);
		rz_write_ble32(data + 4, 0xe1a00000, big_endian);
		rz_write_ble32(data + 0x24, 0x016f2818, big_endian);
		rz_write_ble32(data + 0x2c, 0x1234, big_endian);
		if (age > 0) {
			rz_write_ble32(data + 0x30, 0x04030201, big_endian);
		}
		if (age > 1) {
			rz_write_ble32(data + 0x34, 0x45454545, big_endian);
			rz_write_ble32(data + 0x38, 0x60, big_endian);
		}
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, sizeof(data));
		mu_assert_true(is_loaded_as(bf, "zimg"), "plugin");
		mu_assert_streq(bf->o->info->bclass, kernels[age], "kernel");
		mu_assert_streq(bf->o->info->machine, big_endian ? "ARM32 BE" : "ARM32 LE", "machine");
		mu_assert_eq(bf->o->info->big_endian, big_endian, "endianness");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "sections");
		mu_assert_structure_has(bf, "\"kernel_end\":4660");
		if (age > 1) {
			mu_assert_structure_has(bf, "\"magic_table\":96");
		}
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_zimage_riscv(void) {
	const struct {
		ut8 start[8];
		size_t length;
		bool has_magic;
		const char *kernel;
		ut64 base;
		const char *cpu;
		int bits;
	} cases[] = {
		{ { 0x4d, 0x5a, 0x81, 0xa0 }, 4, true, "Linux zImage Kernel (5.9+)", 0x200000, "rv64", 64 },
		{ { 0x81, 0xa0 }, 6, true, "Linux zImage Kernel (5.2+)", 0x400000, "rv32", 32 },
		{ { 0x6f, 0, 0, 4 }, 8, true, "Linux zImage Kernel (5.2+)", 0, "rv32+c", 32 },
		{ { 0x81, 0xa0 }, 6, false, "Linux zImage Kernel (4.14-5.2)", 0x1000, "rv32", 32 },
		{ { 0x6f, 0, 0, 4 }, 8, false, "Linux zImage Kernel (4.14-5.2)", 0x200000, "rv64", 64 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 data[0x80] = { 0 };
		memcpy(data, cases[i].start, sizeof(cases[i].start));
		rz_write_le64(data + 8, cases[i].base);
		rz_write_le32(data + 32, 0x00020003);
		if (cases[i].has_magic) {
			memcpy(data + 0x30, "RISCV\0\0\0RSC\x05", 12);
		}
		rz_write_le32(data + 0x3c, 0x40);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_bytes(bin, data, sizeof(data));
		mu_assert_true(is_loaded_as(bf, "zimg"), "plugin");
		mu_assert_streq(bf->o->info->bclass, cases[i].kernel, "kernel");
		mu_assert_streq(bf->o->info->cpu, cases[i].cpu, "cpu");
		mu_assert_eq(bf->o->info->bits, cases[i].bits, "bits");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
		mu_assert_section(section_named(bf, "riscv.header"), 8, 8, 0x38, 0x38, RZ_PERM_R);
		mu_assert_section(section_named(bf, "kernel"), 0x40, 0x40, 0x40, 0x40, RZ_PERM_RX);
		mu_assert_structure_has(bf, "\"version\":{\"major\":2,\"minor\":3}");
		mu_assert_structure_has(bf, "\"pe_header_offset\":64");
		rz_bin_free(bin);
	}
	mu_end;
}

/** The zeros in a signature have to be in the file. */
static bool test_zimage_short_signature(void) {
	const ut8 data[] = { 0x81, 0xa0 };
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_bytes(bin, data, sizeof(data));
	mu_assert_true(is_loaded_as(bf, "any"), "plugin");
	rz_bin_free(bin);
	mu_end;
}

// CaRT

static const ut8 cart_key[CART_ARC4_KEY_LENGTH] = { 3, 1, 4, 1, 5, 9, 2, 6, 3, 1, 4, 1, 5, 9, 2, 6 };

/** \brief Pack the payload. Both optional parts consist of zeros. */
static ut8 *cart_new(const ut8 *payload, int size, bool has_key, ut64 header_len, ut64 footer_len, size_t *result_size) {
	int packed_size = 0;
	ut8 *packed = rz_deflate(payload, size, NULL, &packed_size);
	if (!packed) {
		return NULL;
	}
	*result_size = CART_HEADER_LENGTH + header_len + packed_size + footer_len + CART_FOOTER_LENGTH;
	ut8 *data = calloc(1, *result_size);
	if (!data) {
		free(packed);
		return NULL;
	}
	ut8 key[CART_ARC4_KEY_LENGTH];
	memcpy(key, cart_key, sizeof(key));
	memcpy(data, CART_HEADER_MAGIC, CART_HEADER_MAGIC_SIZE);
	rz_write_le16(data + 4, CART_VERSION);
	if (has_key) {
		memset(key, 'k', sizeof(key));
		memcpy(data + 14, key, sizeof(key));
	}
	rz_write_le64(data + 30, header_len);
	rz_rc4_crypt(key, sizeof(key), packed, data + CART_HEADER_LENGTH + header_len, packed_size);
	free(packed);
	ut8 *footer = data + *result_size - CART_FOOTER_LENGTH;
	memcpy(footer, CART_FOOTER_MAGIC, CART_FOOTER_MAGIC_SIZE);
	rz_write_le64(footer + 12, footer - data - footer_len);
	rz_write_le64(footer + 20, footer_len);
	return data;
}

static bool test_cart_extract(void) {
	const char *payload = "the payload of a container";
	const int payload_size = strlen(payload);
	for (int i = 0; i < 4; i++) {
		size_t size;
		ut8 *data = cart_new((const ut8 *)payload, payload_size, i & 1, i & 2 ? 9 : 0, i & 2 ? 5 : 0, &size);
		mu_assert_notnull(data, "packed");
		RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
		mu_assert_true(rz_bin_cart_check_buffer(buf), "magic");
		CartObj *obj = rz_bin_cart_new_from_buffer(buf);
		mu_assert_notnull(obj, "parsed");
		mu_assert_eq(obj->file_size, size, "size");
		mu_assert_eq(obj->data_start, CART_HEADER_LENGTH + (i & 2 ? 9 : 0), "start of the data");
		int extracted_size = -1;
		ut8 *extracted = rz_bin_cart_extract(buf, obj, &extracted_size);
		mu_assert_notnull(extracted, "extracted");
		mu_assert_eq(extracted_size, payload_size, "size of the payload");
		mu_assert_memeq(extracted, (const ut8 *)payload, payload_size, "payload");
		free(extracted);
		RzBuffer *result = rz_bin_cart_extract_buf(buf, obj);
		mu_assert_notnull(result, "extracted to a buffer");
		mu_assert_eq(rz_buf_size(result), payload_size, "size of the buffer");
		rz_buf_free(result);
		rz_bin_cart_free(obj);
		rz_buf_free(buf);
	}
	rz_bin_cart_free(NULL);
	mu_end;
}

/** Neither the sum of position and length nor the start of the data wraps around. */
static bool test_cart_invalid_positions(void) {
	const char *payload = "payload";
	const struct {
		ut64 header_len, footer_pos, footer_len;
	} cases[] = {
		{ UT64_MAX - CART_HEADER_LENGTH + 11, 0, 0 }, // the data would start at 10
		{ 1000, 0, 0 },
		{ 0, UT64_MAX - 1, 0 },
		{ 0, 10, 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		size_t size;
		ut8 *data = cart_new((const ut8 *)payload, strlen(payload), false, 0, 0, &size);
		mu_assert_notnull(data, "packed");
		rz_write_le64(data + 30, cases[i].header_len);
		if (cases[i].footer_pos) {
			ut8 *footer = data + size - CART_FOOTER_LENGTH;
			rz_write_le64(footer + 12, cases[i].footer_pos);
			rz_write_le64(footer + 20, footer - data - cases[i].footer_pos);
		}
		RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
		mu_assert_null(rz_bin_cart_new_from_buffer(buf), "invalid position");
		rz_buf_free(buf);
	}
	mu_end;
}

static RzBinXtrData *cart_open(RzBin *bin, const char *filename, const char *payload, size_t header_len) {
	size_t size;
	ut8 *data = cart_new((const ut8 *)payload, strlen(payload), header_len, header_len, 0, &size);
	RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
	RzBinFile *bf = open_buffer(bin, buf, filename, false);
	rz_buf_free(buf);
	return bf && bf->xtr_data ? rz_list_get_n(bf->xtr_data, 0) : NULL;
}

/** Each file is unpacked with its own header, no matter which file was opened before. */
static bool test_cart_plugin(void) {
	const struct {
		const char *filename, *payload;
		size_t header_len;
	} files[] = {
		{ "first", "content of the first container", 0 },
		{ "second", "another content", 7 },
		{ "second", "the name is the same as before", 0 },
	};
	RzBin *bin = rz_bin_new();
	bin->use_xtr = true;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		RzBinXtrData *xtr = cart_open(bin, files[i].filename, files[i].payload, files[i].header_len);
		mu_assert_notnull(xtr, files[i].payload);
		mu_assert_streq(xtr->metadata->xtr_type, "cart", "type");
		mu_assert_streq(xtr->metadata->libname, "cart_payload", "name");
		mu_assert_eq(xtr->file_count, 1, "count");
		char content[64] = { 0 };
		mu_assert_eq(rz_buf_read_at(xtr->buf, 0, (ut8 *)content, sizeof(content) - 1), strlen(files[i].payload), "size");
		mu_assert_streq(content, files[i].payload, "payload");
	}
	rz_bin_free(bin);
	mu_end;
}

/** Closing the current file does not affect another container, which is opened again. */
static bool test_cart_without_current_file(void) {
	RzBin *bin = rz_bin_new();
	bin->use_xtr = true;
	mu_assert_notnull(cart_open(bin, "first", "one", 0), "first container");
	mu_assert_notnull(cart_open(bin, "second", "two", 0), "second container");
	mu_assert_true(rz_bin_file_delete(bin, rz_bin_cur(bin)), "closed");
	mu_assert_null(rz_bin_cur(bin), "current file");
	RzBinXtrData *xtr = cart_open(bin, "first", "three", 0);
	mu_assert_notnull(xtr, "opened again");
	mu_assert_eq(rz_buf_size(xtr->buf), 5, "size of the new payload");
	rz_bin_free(bin);
	mu_end;
}

/** Checks the layouts which the Odin version mirrors. */
static bool test_layout(void) {
#if __linux__ && UINTPTR_MAX == UINT64_MAX
#define check_offset(type, member, offset) mu_assert_eq(rz_offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)
	check_offset(RzBfltHdr, build_date, 40);
	check_size(RzBfltHdr, 64);
	check_offset(CartObj, header.reserved, 8);
	check_offset(CartObj, header.opt_header_len, 32);
	check_offset(CartObj, footer, 40);
	check_offset(CartObj, footer.opt_footer_len, 64);
	check_offset(CartObj, data_start, 72);
	check_size(CartObj, 96);
	check_offset(PefHeader, section_count, 32);
	check_size(PefHeader, 40);
	check_offset(PefSectionHeader, sectionKind, 24);
	check_size(PefSectionHeader, 28);
	check_size(PEFLoaderSectionHeader, 56);
	check_size(PEFLoaderImportLibrary, 24);
	check_size(PEFLoaderImportSymbol, 4);
	check_size(PEFLoaderRelocationHeader, 12);
	check_size(PEFLoaderExportHashEntry, 4);
	check_size(PEFLoaderExportHashKey, 4);
	check_size(PEFLoaderExportSymbol, 12);
	check_offset(PefContainer, sections, 40);
	check_offset(PefContainer, loader_section.header, 96);
	check_offset(PefContainer, loader_section.loader_library, 152);
	check_offset(PefContainer, loader_section.loader_export_symbol, 432);
	check_offset(PefContainer, loader_section.string_table, 488);
	check_offset(PefContainer, loader_section.reloc_data, 504);
	check_size(PefContainer, 520);
	check_offset(lmf_header, code_offset, 24);
	check_size(lmf_header, 48);
	check_offset(QnxObj, kv, 0);
#undef check_offset
#undef check_size
#endif
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_any);
	mu_run_test(test_bflt);
	mu_run_test(test_bflt_got);
	mu_run_test(test_bflt_inverted_header);
	mu_run_test(test_bflt_reloc_out_of_range);
	mu_run_test(test_bios);
	mu_run_test(test_bios_large);
	mu_run_test(test_bootimg_with_addresses);
	mu_run_test(test_bootimg_without_addresses);
	mu_run_test(test_bootimg_without_page_size);
	mu_run_test(test_menuet);
	mu_run_test(test_menuet_create);
	mu_run_test(test_p9);
	mu_run_test(test_p9_large_sizes);
	mu_run_test(test_p9_create);
	mu_run_test(test_pebble);
	mu_run_test(test_pebble_truncated);
	mu_run_test(test_pef);
	mu_run_test(test_qnx);
	mu_run_test(test_qnx_without_end);
	mu_run_test(test_qnx_database_is_released);
	mu_run_test(test_zimage_arm);
	mu_run_test(test_zimage_riscv);
	mu_run_test(test_zimage_short_signature);
	mu_run_test(test_cart_extract);
	mu_run_test(test_cart_invalid_positions);
	mu_run_test(test_cart_plugin);
	mu_run_test(test_cart_without_current_file);
	mu_run_test(test_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
