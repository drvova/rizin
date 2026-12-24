// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/coff/coff.h"
#include "../../librz/bin/format/ecoff/ecoff.h"

/**
 * \file
 * Small generated COFF and ECOFF files.
 */

#define DATA      0x400
#define DATA_SIZE 0x200
#define FILE_SIZE 0x2000

#define SECTION_CODE (COFF_SCN_CNT_CODE | COFF_SCN_MEM_READ | COFF_SCN_MEM_EXECUTE)
#define SECTION_DATA (COFF_SCN_CNT_INIT_DATA | COFF_SCN_MEM_READ | COFF_SCN_MEM_WRITE)

/** A file which is written from its start to its end, the position is the end of what was written. */
typedef struct image_t {
	ut8 *data;
	size_t size;
	size_t at;
	bool big_endian;
} Image;

static Image new_image(size_t size, bool big_endian) {
	return (Image){ .data = calloc(1, size), .size = size, .big_endian = big_endian };
}

static void put8(Image *image, ut8 value) {
	image->data[image->at++] = value;
}

static void put16(Image *image, ut16 value) {
	rz_write_ble16(image->data + image->at, value, image->big_endian);
	image->at += sizeof(value);
}

static void put32(Image *image, ut32 value) {
	rz_write_ble32(image->data + image->at, value, image->big_endian);
	image->at += sizeof(value);
}

static void put64(Image *image, ut64 value) {
	rz_write_ble64(image->data + image->at, value, image->big_endian);
	image->at += sizeof(value);
}

static void put_text(Image *image, const char *text) {
	memcpy(image->data + image->at, text, strlen(text));
	image->at += strlen(text) + 1;
}

/** \brief Write the name of a section or a symbol, or its offset in the table of strings if there is no name. */
static void put_name(Image *image, const char *name, ut32 offset) {
	if (name) {
		strncpy((char *)image->data + image->at, name, 8);
	} else {
		rz_write_ble32(image->data + image->at + 4, offset, image->big_endian);
	}
	image->at += 8;
}

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf, const char *plugin) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "image.o";
	return rz_bin_open_buf(bin, buf, &opt);
}

static RzBinFile *open_image(RzBin *bin, Image *image, const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_pointers(image->data, image->size, true);
	RzBinFile *bf = open_buffer(bin, buf, plugin);
	rz_buf_free(buf);
	return bf;
}

// COFF

typedef struct section_t {
	const char *name;
	ut32 vaddr;
	ut32 size;
	ut32 paddr;
	ut32 flags;
	ut32 relocs; ///< Offset of the relocations
	ut32 relocs_count;
} Section;

typedef struct symbol_t {
	const char *name; ///< NULL for a name in the table of strings
	ut32 value;
	ut16 section;
	ut16 type;
	ut8 storage;
	ut8 auxiliaries;
	ut32 offset;
} Symbol;

typedef struct coff_t {
	ut16 machine;
	ut16 target; ///< Only for the machines of TI
	bool big_endian;
	ut16 optional_header_size;
	ut16 flags;
	const Section *sections;
	size_t sections_count;
	const Symbol *symbols;
	size_t symbols_count;
	ut32 symbols_offset; ///< 0x1000 if it is 0
} Coff;

static Image coff_image(const Coff *coff) {
	Image image = new_image(FILE_SIZE, coff->big_endian);
	const ut32 symbols = coff->symbols_offset ? coff->symbols_offset : 0x1000;
	put16(&image, coff->machine);
	put16(&image, coff->sections_count);
	put32(&image, 0);
	put32(&image, symbols);
	put32(&image, coff->symbols_count);
	put16(&image, coff->optional_header_size);
	put16(&image, coff->flags);
	if (coff->target) {
		put16(&image, coff->target);
	}
	if (coff->optional_header_size) {
		const size_t start = image.at;
		image.at += 16;
		put32(&image, 0x1234);
		image.at = start + coff->optional_header_size;
	}
	const bool wide = coff->machine == COFF_FILE_MACHINE_TI_2;
	for (size_t i = 0; i < coff->sections_count; i++) {
		const Section *section = &coff->sections[i];
		put_name(&image, section->name, 0);
		put32(&image, section->vaddr);
		put32(&image, section->vaddr);
		put32(&image, section->size);
		put32(&image, section->paddr);
		put32(&image, section->relocs);
		put32(&image, 0);
		if (wide) {
			put32(&image, section->relocs_count);
			put32(&image, 0);
		} else {
			put16(&image, section->relocs_count);
			put16(&image, 0);
		}
		put32(&image, section->flags);
		if (wide) {
			put32(&image, 0);
		}
	}
	image.at = symbols;
	for (size_t i = 0; i < coff->symbols_count; i++) {
		const Symbol *symbol = &coff->symbols[i];
		put_name(&image, symbol->name, symbol->offset);
		put32(&image, symbol->value);
		put16(&image, symbol->section);
		put16(&image, symbol->type);
		put8(&image, symbol->storage);
		put8(&image, symbol->auxiliaries);
	}
	return image;
}

#define COFF(machine_, sections_, symbols_, ...) \
	{ .machine = machine_, .sections = sections_, .sections_count = RZ_ARRAY_SIZE(sections_), .symbols = symbols_, .symbols_count = RZ_ARRAY_SIZE(symbols_), ##__VA_ARGS__ }

/** \brief Write a relocation with the given number of bytes between the index of the symbol and the type. */
static void put_reloc(Image *image, ut32 vaddr, ut32 symbol, size_t gap, ut16 type) {
	put32(image, vaddr);
	put32(image, symbol);
	image->at += gap;
	put16(image, type);
}

static ut32 patched32(RzBinFile *bf, ut64 paddr, bool big_endian) {
	ut32 value = 0;
	RzBuffer *patched = rz_coff_get_patched_buf(bf->o->bin_obj);
	rz_buf_read_ble32_at(patched, paddr, &value, big_endian);
	return value;
}

static ut64 relocs_count(RzBinFile *bf) {
	return bf->o->relocs->relocs_count;
}

static bool test_coff_layout(void) {
	mu_assert_eq(sizeof(CoffHdr), 20, "file header");
	mu_assert_eq(sizeof(CoffOptHdr), 28, "optional header");
	mu_assert_eq(sizeof(CoffScnHdr), 40, "section header");
	mu_assert_eq(sizeof(CoffSym), 20, "symbol");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, opt_hdr), 20, "opt_hdr");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, scn_hdrs), 48, "scn_hdrs");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, symbols), 56, "symbols");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, target_id), 64, "target_id");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, b), 72, "b");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, size), 80, "size");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, big_endian), 88, "big_endian");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, kv), 96, "kv");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, sym_ht), 104, "sym_ht");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, imp_ht), 112, "imp_ht");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, imp_index), 120, "imp_index");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, scn_va), 128, "scn_va");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, reloc_targets_map_base), 136, "reloc_targets_map_base");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, reloc_targets_map_base_calculated), 144, "reloc_targets_map_base_calculated");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, buf_patched), 152, "buf_patched");
	mu_assert_eq(rz_offsetof(struct rz_bin_coff_obj, relocs_patched), 160, "relocs_patched");
	mu_assert_eq(sizeof(struct rz_bin_coff_obj), 168, "object");
	mu_end;
}

static bool test_coff_object(void) {
	const Section sections[] = {
		{ ".text", 0, 0x20, DATA, SECTION_CODE, 0x800, 1 },
		{ ".data", 0, 0x11, DATA + 0x20, SECTION_DATA },
		{ ".empty", 0, 0, 0, 0 },
	};
	const Symbol symbols[] = {
		{ ".text", 0, 1, 0, COFF_SYM_CLASS_STATIC, 1 },
		{ "", 0, 0, 0, 0, 0 },
		{ "_main", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL },
		{ "variable", 8, 2, 0, COFF_SYM_CLASS_EXTERNAL },
		{ NULL, 0, 0, 0x20, COFF_SYM_CLASS_EXTERNAL, 0, 4 },
		{ "abs", 0x99, COFF_SYM_SCNUM_ABS, 0, COFF_SYM_CLASS_STATIC },
		{ "label", 1, 1, 0, COFF_SYM_CLASS_LABEL },
		{ "other", 1, 1, 0, 42 },
	};
	const Coff coff = COFF(COFF_FILE_MACHINE_AMD64, sections, symbols);
	Image image = coff_image(&coff);
	put32(&image, 0x20);
	put_text(&image, "imported_function");
	image.at = 0x800;
	put_reloc(&image, 0x10, 4, 0, COFF_REL_AMD64_REL32);

	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->plugin->name, "coff", "plugin");
	mu_assert_streq(bf->o->info->arch, "x86", "arch");
	mu_assert_eq(bf->o->info->bits, 64, "bits");
	mu_assert_false(bf->o->info->big_endian, "byte order");

	RzPVector *entries = bf->o->entries;
	mu_assert_eq(rz_pvector_len(entries), 1, "entries");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(entries, 0))->paddr, DATA + 4, "entry");

	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_eq(section->vaddr, 0x20, "second section");
	mu_assert_true(section->is_data, "data");
	section = rz_pvector_at(bf->o->sections, 2);
	mu_assert_eq(section->vaddr, 0x40, "third section");
	mu_assert_eq(section->perm, RZ_PERM_R, "default permissions");

	mu_assert_eq(rz_pvector_len(bf->o->symbols), 7, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_SECTION_STR, "symbol of the section");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_FUNC_STR, "function");
	mu_assert_eq(symbol->vaddr, 4, "address of the function");
	symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "variable", "name without terminator");
	mu_assert_eq(symbol->paddr, DATA + 0x28, "offset of the variable");
	symbol = rz_pvector_at(bf->o->symbols, 3);
	mu_assert_true(symbol->is_imported, "imported");
	mu_assert_eq(symbol->vaddr, 0x48, "address of the import");
	symbol = rz_pvector_at(bf->o->symbols, 4);
	mu_assert_streq(symbol->name, "abs-0x00000099", "absolute symbol");
	symbol = rz_pvector_at(bf->o->symbols, 5);
	mu_assert_streq(symbol->type, "LABEL", "label");
	symbol = rz_pvector_at(bf->o->symbols, 6);
	mu_assert_streq(symbol->type, "42", "other type");

	mu_assert_eq(rz_pvector_len(bf->o->imports), 1, "imports");
	RzBinImport *import = rz_pvector_at(bf->o->imports, 0);
	mu_assert_streq(import->name, "imported_function", "import");
	mu_assert_streq(import->type, RZ_BIN_TYPE_FUNC_STR, "type of the import");

	mu_assert_eq(relocs_count(bf), 1, "relocs");
	RzBinReloc *reloc = bf->o->relocs->relocs[0];
	mu_assert_ptreq(reloc->import, import, "import of the relocation");
	mu_assert_eq(reloc->vaddr, 0x10, "address of the relocation");
	mu_assert_eq(reloc->paddr, DATA + 0x10, "offset of the relocation");
	mu_assert_eq(reloc->target_vaddr, 0x48, "target");
	mu_assert_eq(patched32(bf, DATA + 0x10, false), 0x48 - 0x10 - 4, "patched value");

	mu_assert_eq(rz_pvector_len(bf->o->maps), 4, "maps");
	RzBinMap *map = rz_pvector_at(bf->o->maps, 0);
	mu_assert_streq(map->vfile_name, "reloc-targets", "file of the targets");
	mu_assert_eq(map->vaddr, 0x48, "address of the targets");
	map = rz_pvector_at(bf->o->maps, 1);
	mu_assert_streq(map->vfile_name, "patched", "patched file");
	rz_bin_free(bin);
	mu_end;
}

static bool test_coff_releases_buffer(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, SECTION_CODE } };
	const Symbol symbols[] = { { "_main", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_I386, sections, symbols);
	Image image = coff_image(&coff);
	RzBuffer *buf = rz_buf_new_with_pointers(image.data, image.size, true);
	const int references = buf->refctr;
	struct rz_bin_coff_obj *obj = rz_bin_coff_new_buf(buf);
	mu_assert_notnull(obj, "object");
	mu_assert_notnull(rz_coff_get_patched_buf(obj), "patched file");
	rz_bin_coff_free(obj);
	mu_assert_eq(buf->refctr, references, "references after the object was released");

	// More symbols than the file has
	rz_write_le32(image.data + 12, 0x1000);
	mu_assert_null(rz_bin_coff_new_buf(buf), "no object");
	mu_assert_eq(buf->refctr, references, "references after the detection failed");
	rz_buf_free(buf);
	mu_end;
}

/** The size in the file header decides where the sections start. */
static bool test_coff_optional_header(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, SECTION_CODE }, { ".data", 0, 0x10, DATA + 0x20, SECTION_DATA } };
	const Symbol symbols[] = { { "_main", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const ut16 sizes[] = { 28, 36, 72, 8 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		const Coff coff = COFF(COFF_FILE_MACHINE_I386, sections, symbols, .optional_header_size = sizes[i]);
		Image image = coff_image(&coff);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, NULL);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
		RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
		mu_assert_streq(section->name, ".data", "name of the second section");
		mu_assert_eq(section->paddr, DATA + 0x20, "offset of the second section");
		if (sizes[i] >= 28) {
			RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
			mu_assert_eq(entry->paddr, 0x1234, "entry");
		}
		rz_bin_free(bin);
	}
	mu_end;
}

/** Only the second version of the format of TI has headers of 48 bytes and larger counters. */
static bool test_coff_ti_versions(void) {
	const Section sections[] = {
		{ ".text", 0, 0x20, DATA, COFF_SCN_CNT_CODE, 0x800, 2 },
		{ ".data", 0, 0x10, DATA + 0x40, COFF_SCN_CNT_INIT_DATA },
	};
	const Symbol symbols[] = {
		{ "one", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL },
		{ "two", 4, 2, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	const ut16 machines[] = { COFF_FILE_MACHINE_TI_1, COFF_FILE_MACHINE_TI_2 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(machines); i++) {
		const Coff coff = COFF(machines[i], sections, symbols, .target = COFF_FILE_TARGET_TI_TMS320C5400);
		Image image = coff_image(&coff);
		image.at = 0x800;
		put_reloc(&image, 0x10, 0, 2, 0x28);
		put_reloc(&image, 0x12, 1, 2, 0x28);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, NULL);
		mu_assert_notnull(bf, "opened");
		mu_assert_streq(bf->o->info->cpu, "c54x", "CPU");
		RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
		mu_assert_eq(section->flags, COFF_SCN_CNT_CODE, "flags");
		section = rz_pvector_at(bf->o->sections, 1);
		mu_assert_streq(section->name, ".data", "name of the second section");
		// Addresses count words of 16 bits
		mu_assert_eq(section->size, 0x20, "size of the second section");
		mu_assert_eq(section->vaddr, 0x40, "address of the second section");
		mu_assert_eq(relocs_count(bf), 2, "relocs");
		RzBinReloc *reloc = bf->o->relocs->relocs[1];
		mu_assert_streq(reloc->symbol->name, "two", "symbol of the second relocation");
		mu_assert_eq(reloc->vaddr, 0x24, "address of the second relocation");
		mu_assert_eq(reloc->paddr, DATA + 0x24, "offset of the second relocation");
		rz_bin_free(bin);
	}
	mu_end;
}

/** The size of an entry depends on the machine, the byte order on the file. */
static bool test_coff_reloc_entries(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, SECTION_CODE, 0x800, 2 } };
	const Symbol symbols[] = {
		{ "one", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL },
		{ "two", 8, 1, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	const struct {
		ut16 machine;
		bool big_endian;
		size_t gap;
		size_t padding;
	} cases[] = {
		{ COFF_FILE_MACHINE_M68K, true, 0, 0 },
		{ COFF_FILE_MACHINE_MIL1750, true, 0, 0 },
		{ COFF_FILE_MACHINE_H8300, true, 4, 2 },
		{ COFF_FILE_MACHINE_H8500, true, 4, 2 },
		{ COFF_FILE_MACHINE_SH4, false, 0, 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		const Coff coff = COFF(cases[i].machine, sections, symbols, .big_endian = cases[i].big_endian);
		Image image = coff_image(&coff);
		image.at = 0x800;
		put_reloc(&image, 0x10, 0, cases[i].gap, 0x28);
		image.at += cases[i].padding;
		put_reloc(&image, 0x14, 1, cases[i].gap, 0x29);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, "coff");
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(bf->o->info->big_endian, cases[i].big_endian, "byte order");
		mu_assert_eq(relocs_count(bf), 2, "relocs");
		RzBinReloc *reloc = bf->o->relocs->relocs[1];
		mu_assert_streq(reloc->symbol->name, "two", "symbol of the second relocation");
		mu_assert_eq(reloc->vaddr, 0x14, "address of the second relocation");
		mu_assert_eq(reloc->type, 0x29, "type of the second relocation");
		rz_bin_free(bin);
	}
	mu_end;
}

/** Relocations have 10 bytes in the file, which is less than their structure in memory. */
static bool test_coff_relocs_at_end(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, SECTION_CODE, FILE_SIZE - 20, 2 } };
	const Symbol symbols[] = { { "one", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_I386, sections, symbols);
	Image image = coff_image(&coff);
	image.at = FILE_SIZE - 20;
	put_reloc(&image, 0, 0, 0, COFF_REL_I386_REL32);
	put_reloc(&image, 8, 0, 0, COFF_REL_I386_REL32);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(relocs_count(bf), 2, "relocs");
	rz_bin_free(bin);
	mu_end;
}

/** The address of a relocation includes the address of its section. */
static bool test_coff_reloc_in_section_with_address(void) {
	const Section sections[] = {
		{ ".text", 0, 0x30, DATA, SECTION_CODE },
		{ ".data", 0x30, 0x10, DATA + 0x30, SECTION_DATA, 0x800, 1 },
	};
	const Symbol symbols[] = { { "one", 4, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_I386, sections, symbols);
	Image image = coff_image(&coff);
	image.at = 0x800;
	put_reloc(&image, 0x38, 0, 0, COFF_REL_I386_DIR32);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(relocs_count(bf), 1, "relocs");
	RzBinReloc *reloc = bf->o->relocs->relocs[0];
	mu_assert_eq(reloc->paddr, DATA + 0x38, "offset");
	mu_assert_eq(reloc->vaddr, 0x38, "address");
	mu_assert_eq(patched32(bf, DATA + 0x38, false), 4, "patched value");
	rz_bin_free(bin);
	mu_end;
}

/** Open a file with one relocation at 0x10 of the first section against the first symbol. */
static RzBinFile *open_reloc(RzBin *bin, ut16 machine, const Symbol *symbol, ut16 type, ut32 content) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, SECTION_CODE, 0x800, 1 } };
	const Coff coff = { .machine = machine, .sections = sections, .sections_count = 1, .symbols = symbol, .symbols_count = 1 };
	Image image = coff_image(&coff);
	image.at = 0x800;
	put_reloc(&image, 0x10, 0, 0, type);
	image.at = DATA + 0x10;
	put32(&image, content);
	return open_image(bin, &image, NULL);
}

/** The values of symbols include the address of their section, like the relocations. */
static bool test_coff_symbol_in_section_with_address(void) {
	const Section sections[] = {
		{ ".text", 0, 0x12, DATA, SECTION_CODE, 0x800, 1 },
		{ ".data", 0x12, 4, DATA + 0x12, SECTION_DATA },
		{ ".init", 0x16, 8, DATA + 0x16, SECTION_CODE },
	};
	const Symbol symbols[] = {
		{ "variable", 0x13, 2, 0, COFF_SYM_CLASS_STATIC },
		{ "_start", 0x18, 3, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	const Coff coff = COFF(COFF_FILE_MACHINE_I386, sections, symbols);
	Image image = coff_image(&coff);
	image.at = 0x800;
	put_reloc(&image, 4, 0, 0, COFF_REL_I386_DIR32);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "coff");
	mu_assert_notnull(bf, "opened");
	const RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
	const RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_eq(symbol->vaddr, section->vaddr + 1, "address of the variable");
	mu_assert_eq(symbol->paddr, DATA + 0x13, "offset of the variable");
	const RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, DATA + 0x18, "entry");
	mu_assert_eq(relocs_count(bf), 1, "relocs");
	mu_assert_eq(bf->o->relocs->relocs[0]->target_vaddr, section->vaddr + 1, "target");
	mu_assert_eq(patched32(bf, DATA + 4, false), section->vaddr + 1, "patched value");
	rz_bin_free(bin);
	mu_end;
}

static bool test_coff_reloc_x86(void) {
	const Symbol symbol = { "one", 0x1000, 1, 0, COFF_SYM_CLASS_EXTERNAL };
	const struct {
		ut16 machine;
		ut16 type;
		ut32 content;
		ut32 patched;
		st64 addend;
	} cases[] = {
		{ COFF_FILE_MACHINE_I386, COFF_REL_I386_DIR32, 0, 0x1000, 0 },
		{ COFF_FILE_MACHINE_I386, COFF_REL_I386_DIR32, 0x24, 0x1024, 0x24 },
		{ COFF_FILE_MACHINE_I386, COFF_REL_I386_DIR32, (ut32)-0x10, 0xff0, -0x10 },
		{ COFF_FILE_MACHINE_I386, COFF_REL_I386_REL32, 0, 0x1000 - 0x14, 0 },
		{ COFF_FILE_MACHINE_I386, COFF_REL_I386_REL32, (ut32)-8, 0x1000 - 0x14 - 8, -8 },
		{ COFF_FILE_MACHINE_AMD64, COFF_REL_AMD64_REL32, 0x20, 0x1000 - 0x14 + 0x20, 0x20 },
		{ COFF_FILE_MACHINE_AMD64, COFF_REL_AMD64_REL32, (ut32)-0x20, 0x1000 - 0x14 - 0x20, -0x20 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_reloc(bin, cases[i].machine, &symbol, cases[i].type, cases[i].content);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(relocs_count(bf), 1, "relocs");
		RzBinReloc *reloc = bf->o->relocs->relocs[0];
		mu_assert_eq(reloc->type, RZ_BIN_RELOC_32, "type");
		mu_assert_true(reloc->additive, "additive");
		mu_assert_eq(reloc->addend, cases[i].addend, "addend");
		mu_assert_eq(patched32(bf, DATA + 0x10, false), cases[i].patched, "patched value");
		rz_bin_free(bin);
	}
	mu_end;
}

/** The start of the first section has the address 0 and can be the target of a relocation. */
static bool test_coff_reloc_to_first_address(void) {
	const Symbol symbol = { "first", 0, 1, 0, COFF_SYM_CLASS_EXTERNAL };
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_reloc(bin, COFF_FILE_MACHINE_AMD64, &symbol, COFF_REL_AMD64_REL32, 0);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(patched32(bf, DATA + 0x10, false), (ut32)-0x14, "patched value");
	rz_bin_free(bin);
	mu_end;
}

/** Nothing is patched for a symbol without an address. */
static bool test_coff_reloc_without_target(void) {
	const Symbol symbols[] = {
		{ "weak", 0, COFF_SYM_SCNUM_UNDEF, 0, COFF_SYM_CLASS_WEAK_EXTERNAL },
		{ "abs", 0x1000, COFF_SYM_SCNUM_ABS, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(symbols); i++) {
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_reloc(bin, COFF_FILE_MACHINE_AMD64, &symbols[i], COFF_REL_AMD64_REL32, 0x11223344);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(relocs_count(bf), 1, "relocs");
		mu_assert_eq(patched32(bf, DATA + 0x10, false), 0x11223344, "content of the file");
		rz_bin_free(bin);
	}
	mu_end;
}

/** \brief Encode the instruction BL or B.W with a target relative to the following instruction (encodings T1 and T4). */
static ut32 thumb_branch(bool link, st32 offset) {
	const ut32 value = offset;
	const ut32 s = value >> 24 & 1;
	const ut32 j1 = !((value >> 23 & 1) ^ s);
	const ut32 j2 = !((value >> 22 & 1) ^ s);
	const ut32 high = 0xf000 | s << 10 | (value >> 12 & 0x3ff);
	const ut32 low = (link ? 0xd000 : 0x9000) | j1 << 13 | j2 << 11 | (value >> 1 & 0x7ff);
	return low << 16 | high;
}

static bool test_coff_reloc_arm(void) {
	mu_assert_eq(thumb_branch(true, 0), 0xf800f000, "BL to the following instruction");
	mu_assert_eq(thumb_branch(true, -4), 0xfffef7ff, "BL to itself");
	const struct {
		ut16 type;
		bool link;
		ut32 content;
	} instructions[] = {
		{ COFF_REL_ARM_BRANCH24T, false, 0xb800f000 },
		{ COFF_REL_ARM_BRANCH24T, false, 0x9000f000 },
		{ COFF_REL_ARM_BLX23T, true, 0xf800f000 },
		{ COFF_REL_ARM_BLX23T, true, 0xd000f000 },
	};
	const ut32 targets[] = { 0x14, 0x16, 4, 0x1234, 0x400000, 0x812340, 0xfffffe };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(instructions); i++) {
		for (size_t j = 0; j < RZ_ARRAY_SIZE(targets); j++) {
			const Symbol symbol = { "one", targets[j], 1, 0, COFF_SYM_CLASS_EXTERNAL };
			RzBin *bin = rz_bin_new();
			RzBinFile *bf = open_reloc(bin, COFF_FILE_MACHINE_ARMNT, &symbol, instructions[i].type, instructions[i].content);
			mu_assert_notnull(bf, "opened");
			const ut32 expected = thumb_branch(instructions[i].link, (st32)targets[j] - 0x14);
			mu_assert_eq(patched32(bf, DATA + 0x10, false), expected, "patched instruction");
			rz_bin_free(bin);
		}
	}

	// The target has to be in the range of 16 MiB and to be aligned.
	const ut32 unreachable[] = { 0x1000014, 0x15 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unreachable); i++) {
		const Symbol symbol = { "far", unreachable[i], 1, 0, COFF_SYM_CLASS_EXTERNAL };
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_reloc(bin, COFF_FILE_MACHINE_ARMNT, &symbol, COFF_REL_ARM_BLX23T, 0xf800f000);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(patched32(bf, DATA + 0x10, false), 0xf800f000, "content of the file");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_coff_reloc_arm64(void) {
	const struct {
		ut32 target;
		ut32 patched;
	} cases[] = {
		{ 0x1010, 0x94000400 },
		{ 0x10, 0x94000000 },
		{ 0xc, 0x97ffffff },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		const Symbol symbol = { "one", cases[i].target, 1, 0, COFF_SYM_CLASS_EXTERNAL };
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_reloc(bin, COFF_FILE_MACHINE_ARM64, &symbol, COFF_REL_ARM64_BRANCH26, 0x94000000);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(patched32(bf, DATA + 0x10, false), cases[i].patched, "patched instruction");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_coff_reloc_c6000(void) {
	const Section sections[] = {
		{ ".text", 0x100, 0x20, DATA, COFF_SCN_CNT_CODE, 0x800, 9 },
	};
	const Symbol symbols[] = { { "one", 0x100 + 0x12345678, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	for (size_t i = 0; i < 2; i++) {
		const bool big_endian = i == 1;
		const Coff coff = COFF(COFF_FILE_MACHINE_TI_2, sections, symbols, .target = COFF_FILE_TARGET_TI_TMS320C6000, .big_endian = big_endian);
		Image image = coff_image(&coff);
		image.at = 0x800;
		// The highest 16 bits of the symbol plus 1 into the bits 7 to 22 of an instruction
		put_reloc(&image, 0x108, 0, 2, COFF_REL_C6000_PUSH);
		put_reloc(&image, 0x108, 1, 2, COFF_REL_C6000_PUSHUK);
		put_reloc(&image, 0x108, 0, 2, COFF_REL_C6000_ADD);
		put_reloc(&image, 0x108, 16, 2, COFF_REL_C6000_PUSHUK);
		put_reloc(&image, 0x108, 0, 2, COFF_REL_C6000_SR);
		put_reloc(&image, 0x108, 32 << 16 | 16 << 8 | 7, 2, COFF_REL_C6000_USTFLD);
		put_reloc(&image, 0x110, 0, 2, COFF_REL_C6000_RELLONG);
		put_reloc(&image, 0x114, 0, 2, COFF_REL_C6000_RELWORD);
		put_reloc(&image, 0x116, 0, 2, COFF_REL_C6000_RELBYTE);
		image.at = DATA + 8;
		put32(&image, 0xffffffff);
		image.at = DATA + 0x10;
		put32(&image, 4);
		put16(&image, 0x10);
		put8(&image, 1);

		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, NULL);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(relocs_count(bf), 4, "relocs");
		RzBinReloc *reloc = bf->o->relocs->relocs[0];
		mu_assert_eq(reloc->paddr, DATA + 8, "offset");
		mu_assert_eq(reloc->vaddr, 8, "address");
		mu_assert_eq(patched32(bf, DATA + 8, big_endian), 0xff80007f | 0x1234 << 7, "patched instruction");
		mu_assert_eq(patched32(bf, DATA + 0x10, big_endian), 0x1234567c, "patched long");
		ut16 value = 0;
		RzBuffer *patched = rz_coff_get_patched_buf(bf->o->bin_obj);
		mu_assert_true(rz_buf_read_ble16_at(patched, DATA + 0x14, &value, big_endian), "read");
		mu_assert_eq(value, 0x5688, "patched word");
		ut8 byte = 0;
		mu_assert_eq(rz_buf_read_at(patched, DATA + 0x16, &byte, 1), 1, "read");
		mu_assert_eq(byte, 0x79, "patched byte");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_coff_reloc_c6000_without_target(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, COFF_SCN_CNT_CODE, 0x800, 4 } };
	const Symbol symbols[] = {
		{ "abs", 0x1000, COFF_SYM_SCNUM_ABS, 0, COFF_SYM_CLASS_EXTERNAL },
		{ "one", 0x100, 1, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	const Coff coff = COFF(COFF_FILE_MACHINE_TI_2, sections, symbols, .target = COFF_FILE_TARGET_TI_TMS320C6000);
	Image image = coff_image(&coff);
	image.at = 0x800;
	const ut32 word = 32 << 16 | 32 << 8;
	put_reloc(&image, 0, 0, 2, COFF_REL_C6000_PUSH);
	put_reloc(&image, 0, word, 2, COFF_REL_C6000_USTFLD);
	put_reloc(&image, 4, 0, 2, COFF_REL_C6000_RELLONG);
	put_reloc(&image, 8, 1, 2, COFF_REL_C6000_RELLONG);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(relocs_count(bf), 3, "relocs");
	mu_assert_eq(patched32(bf, DATA, false), 0, "expression without an address");
	mu_assert_eq(patched32(bf, DATA + 4, false), 0, "symbol without an address");
	mu_assert_eq(patched32(bf, DATA + 8, false), 0x100, "symbol with an address");
	rz_bin_free(bin);
	mu_end;
}

/** The artificial targets of the imports start after the last section, also if its size counts words. */
static bool test_coff_targets_after_sections(void) {
	const Section sections[] = { { ".text", 0, 0x100, DATA, COFF_SCN_CNT_CODE } };
	const Symbol symbols[] = { { "import", 0, 0, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_TI_2, sections, symbols, .target = COFF_FILE_TARGET_TI_TMS320C2800);
	Image image = coff_image(&coff);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	RzBinMap *targets = rz_pvector_at(bf->o->maps, 0);
	RzBinMap *text = rz_pvector_at(bf->o->maps, 1);
	mu_assert_eq(text->vaddr + text->vsize, 0x200, "end of the section");
	mu_assert_eq(targets->vaddr, 0x208, "start of the targets");
	rz_bin_free(bin);
	mu_end;
}

/** A section without data in the file is not mapped to the start of the file. */
static bool test_coff_uninitialized_section(void) {
	const Section sections[] = {
		{ ".bss", 0, 0x100, 0, COFF_SCN_CNT_UNIN_DATA | COFF_SCN_MEM_READ | COFF_SCN_MEM_WRITE },
		{ ".text", 0, 0x100, DATA, SECTION_CODE },
	};
	const Symbol symbols[] = { { "one", 0, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_AMD64, sections, symbols);
	Image image = coff_image(&coff);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, NULL);
	mu_assert_notnull(bf, "opened");
	RzBinMap *map = rz_pvector_at(bf->o->maps, 0);
	mu_assert_eq(map->psize, 0, "size in the file");
	mu_assert_eq(map->vsize, 0x100, "size in memory");
	map = rz_pvector_at(bf->o->maps, 1);
	mu_assert_eq(map->psize, 0x100, "size of the other section in the file");
	rz_bin_free(bin);
	mu_end;
}

/** Offsets which are larger than 32 bits together do not wrap to the start of the file. */
static bool test_coff_large_offsets(void) {
	const Section sections[] = { { ".note", 0, 0x20, DATA, 0 } };
	const Symbol symbols[] = {
		{ NULL, 0xfffffff0, 1, 0, COFF_SYM_CLASS_EXTERNAL, 0, (ut32)-0x20 },
		{ "_main", 0xfffffff0, 1, 0, COFF_SYM_CLASS_EXTERNAL },
	};
	const ut16 flags[] = { 0, COFF_FLAGS_TI_F_EXEC };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(flags); i++) {
		const Coff coff = COFF(COFF_FILE_MACHINE_AMD64, sections, symbols, .flags = flags[i]);
		Image image = coff_image(&coff);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, NULL);
		mu_assert_notnull(bf, "opened");
		RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
		mu_assert_streq(symbol->name, "", "name after the end of the file");
		mu_assert_eq(symbol->paddr, DATA + 0xfffffff0ULL, "offset of the symbol");
		RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->paddr, DATA + 0xfffffff0ULL, "offset of the entry");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_coff_machines(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, 0 } };
	const Symbol symbols[] = { { "one", 0, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const struct {
		ut16 machine;
		ut16 target;
		const char *name;
		const char *arch;
		const char *cpu;
		int bits;
	} cases[] = {
		{ COFF_FILE_MACHINE_ALPHA, 0, "alpha", NULL, "alpha", 32 },
		{ COFF_FILE_MACHINE_THUMB, 0, "arm", "arm", NULL, 16 },
		{ COFF_FILE_MACHINE_ARM64, 0, "arm", "arm", NULL, 64 },
		{ COFF_FILE_MACHINE_MIPSFPU, 0, "mips", "mips", "mips32", 32 },
		{ COFF_FILE_MACHINE_AMD29KBE, 0, "amd29k", "amd29k", "29000", 32 },
		{ COFF_FILE_MACHINE_RISCV64, 0, "unknown 0x00005064", NULL, NULL, 0 },
		{ COFF_FILE_TARGET_TI_TMS320C1x2x5x, 0, "TMS320C1x/C2x/C5x", "tms320", "c2x", 16 },
		{ COFF_FILE_MACHINE_TI_2, COFF_FILE_TARGET_TI_TMS470, "TMS470", "arm", "arm", 32 },
		{ COFF_FILE_MACHINE_TI_2, COFF_FILE_TARGET_TI_TMS320C5500_PLUS, "TMS320C5500+", "tms320", "c55x+", 32 },
		{ COFF_FILE_MACHINE_TI_2, 0x1234, "unknown TI 0x00001234", NULL, NULL, 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		const Coff coff = COFF(cases[i].machine, sections, symbols, .target = cases[i].target);
		Image image = coff_image(&coff);
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_image(bin, &image, "coff");
		mu_assert_notnull(bf, "opened");
		mu_assert_streq(bf->o->info->machine, cases[i].name, "machine");
		mu_assert_nullable_streq(bf->o->info->arch, cases[i].arch, "arch");
		mu_assert_nullable_streq(bf->o->info->cpu, cases[i].cpu, "CPU");
		mu_assert_eq(bf->o->info->bits, cases[i].bits, "bits");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_coff_section_flags(void) {
	const Section sections[] = { { ".text", 0, 0x20, DATA, 0 } };
	const Symbol symbols[] = { { "one", 0, 1, 0, COFF_SYM_CLASS_EXTERNAL } };
	const Coff coff = COFF(COFF_FILE_MACHINE_AMD64, sections, symbols);
	Image image = coff_image(&coff);
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(open_image(bin, &image, NULL), "opened");
	RzList *flags = rz_bin_section_flag_to_list(bin, COFF_SCN_CNT_CODE | COFF_SCN_ALIGN_16BYTES | COFF_SCN_LNK_COMDAT);
	char *text = rz_list_to_str(flags, ',', false);
	mu_assert_streq(text, "CNT_CODE,LNK_COMDAT,ALIGN_16BYTES,MEM_NO_READ", "flags");
	free(text);
	rz_list_free(flags);
	rz_bin_free(bin);
	mu_end;
}

// ECOFF

#define ECOFF_SECTION   0x1000
#define ECOFF_SYMHDR    0x800
#define ECOFF_LOCALS    0x900
#define ECOFF_EXTERNALS 0xa00
#define ECOFF_FILES     0xb00
#define ECOFF_PROCS     0xd00
#define ECOFF_STRINGS   0xe00
#define ALPHA_TEXT      0x120001000ULL

typedef struct ecoff_counts_t {
	ut32 locals;
	ut32 externals;
	ut32 files;
	ut32 procs;
	ut32 strings; ///< Size of the table
} ECoffCounts;

/** \brief Write the headers for Alpha and the symbolic header, with a section for code and one for data right after it. */
static Image alpha_image(ECoffCounts counts, ut16 optional_header_size) {
	Image image = new_image(FILE_SIZE, false);
	put16(&image, ECOFF_MACHINE_ALPHA_BSD);
	put16(&image, 2);
	put32(&image, 0);
	put64(&image, ECOFF_SYMHDR);
	put32(&image, COFF_SYMBOLIC_HDR_SIZE_64);
	put16(&image, optional_header_size);
	put16(&image, 0);

	const size_t start = image.at;
	put16(&image, ECOFF_AOUTHDR_ZMAGIC);
	image.at = start + 32;
	put64(&image, ALPHA_TEXT + 0x10);
	image.at = start + 72;
	put64(&image, ALPHA_TEXT + 0x120);
	image.at = start + optional_header_size;

	const ut32 types[] = { ECOFF_SECTION_TYPE_TEXT, ECOFF_SECTION_TYPE_DATA };
	for (size_t i = 0; i < 2; i++) {
		put_name(&image, i ? ".data" : ".text", 0);
		put64(&image, ALPHA_TEXT + i * 0x100);
		put64(&image, ALPHA_TEXT + i * 0x100);
		put64(&image, 0x100);
		put64(&image, i ? 0x1800 : ECOFF_SECTION);
		image.at += 8 + 8 + 2 + 2;
		put32(&image, types[i]);
	}

	image.at = ECOFF_SYMHDR;
	put16(&image, ECOFF_SYMBOLIC_HEADER_MAGIC_1992);
	put16(&image, 0x30d);
	const ut32 numbers[] = { 0, 0, counts.procs, counts.locals, 0, 0, counts.strings, 0, counts.files, 0, counts.externals };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(numbers); i++) {
		put32(&image, numbers[i]);
	}
	const ut64 offsets[] = { 0, 0, 0, ECOFF_PROCS, ECOFF_LOCALS, 0, 0, ECOFF_STRINGS, 0, ECOFF_FILES, 0, ECOFF_EXTERNALS };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(offsets); i++) {
		put64(&image, offsets[i]);
	}
	return image;
}

static void put_alpha_symbol(Image *image, size_t index, ut64 value, st32 name, ut32 type, ut32 storage, ut32 reserved) {
	image->at = ECOFF_LOCALS + index * 16;
	put64(image, value);
	put32(image, name);
	put32(image, type | storage << 6 | reserved << 11 | 0x12345 << 12);
}

static void put_alpha_file(Image *image, size_t index, st32 strings, st32 first_symbol, st32 symbols, st32 first_proc, st32 procs) {
	image->at = ECOFF_FILES + index * 96 + 32 + 4;
	put32(image, strings);
	put32(image, first_symbol);
	put32(image, symbols);
	image->at += 16;
	put32(image, first_proc);
	put32(image, procs);
	image->at += 16;
	put16(image, 0x1ff);
	put16(image, 0x102);
}

static void put_alpha_proc(Image *image, size_t index, ut64 vaddr, st32 symbol) {
	image->at = ECOFF_PROCS + index * 64;
	put64(image, vaddr);
	put64(image, 0);
	put32(image, symbol);
}

static RzBinSymbol *find_symbol(RzBinFile *bf, const char *name) {
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		RzBinSymbol *symbol = *it;
		if (symbol->name && !strcmp(symbol->name, name)) {
			return symbol;
		}
	}
	return NULL;
}

static bool test_ecoff_alpha(void) {
	Image image = alpha_image((ECoffCounts){ .locals = 6, .files = 2, .procs = 4, .strings = 0x40 }, 80);
	image.at = ECOFF_STRINGS;
	put_text(&image, "");
	put_text(&image, "main"); // 1
	put_text(&image, "variable"); // 6
	put_text(&image, "local"); // 15
	image.at = ECOFF_STRINGS + 0x20;
	put_text(&image, "");
	put_text(&image, "helper"); // 1
	put_text(&image, "file.c"); // 8
	put_alpha_symbol(&image, 0, ALPHA_TEXT + 0x20, 1, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 1, ALPHA_TEXT + 0x100, 6, ECOFF_LOCAL_SYM_ST_STATIC, ECOFF_LOCAL_SYM_SC_DATA, 0);
	put_alpha_symbol(&image, 2, 4, 15, ECOFF_LOCAL_SYM_ST_LOCAL, ECOFF_LOCAL_SYM_SC_ABS, 0);
	put_alpha_symbol(&image, 3, 0, 8, ECOFF_LOCAL_SYM_ST_FILE, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 4, 0, 1, ECOFF_LOCAL_SYM_ST_STATICPROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 5, ALPHA_TEXT + 0x40, 0, ECOFF_LOCAL_SYM_ST_LABEL, ECOFF_LOCAL_SYM_SC_TEXT, 1);
	put_alpha_file(&image, 0, 0, 0, 3, 0, 1);
	put_alpha_file(&image, 1, 0x20, 3, 3, 1, 3);
	// The symbol of a procedure is relative to the first one of its file.
	put_alpha_proc(&image, 0, ALPHA_TEXT + 0x20, 0);
	put_alpha_proc(&image, 1, ALPHA_TEXT + 0x30, 1);
	put_alpha_proc(&image, 2, UT64_MAX, 1);
	put_alpha_proc(&image, 3, ALPHA_TEXT + 0x50, 3);

	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->machine, "Alpha BSD", "machine");
	mu_assert_eq(bf->o->info->bits, 64, "bits");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, ".text", "name of the code");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_eq(section->perm, RZ_PERM_RW, "permissions of the data");
	mu_assert_true(section->is_data, "data");

	// _gp, the local symbols and the procedure without a symbol
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 8, "symbols");
	RzBinSymbol *symbol = find_symbol(bf, "_gp");
	mu_assert_notnull(symbol, "global pointer");
	mu_assert_eq(symbol->vaddr, ALPHA_TEXT + 0x120, "value of the global pointer");
	symbol = find_symbol(bf, "main");
	mu_assert_notnull(symbol, "first procedure");
	mu_assert_eq(symbol->paddr, ECOFF_SECTION + 0x20, "offset of the first procedure");
	symbol = find_symbol(bf, "variable");
	mu_assert_notnull(symbol, "variable");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_STATIC_STR, "type of the variable");
	mu_assert_eq(symbol->paddr, 0x1800, "offset at the start of the second section");
	symbol = find_symbol(bf, "local");
	mu_assert_notnull(symbol, "local variable");
	mu_assert_eq(symbol->vaddr, UT64_MAX, "address of the local variable");
	symbol = find_symbol(bf, "helper");
	mu_assert_notnull(symbol, "second procedure");
	mu_assert_eq(symbol->vaddr, ALPHA_TEXT + 0x30, "address of the second procedure");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_FUNC_STR, "type of the second procedure");
	symbol = find_symbol(bf, "file.c");
	mu_assert_notnull(symbol, "file");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_FILE_STR, "type of the file");
	symbol = find_symbol(bf, "no_name_5");
	mu_assert_notnull(symbol, "symbol without a name");
	mu_assert_eq(symbol->vaddr, ALPHA_TEXT + 0x40, "address of the symbol with a reserved bit");
	symbol = find_symbol(bf, "fcn.120001050");
	mu_assert_notnull(symbol, "procedure without a symbol");

	mu_assert_eq(rz_pvector_len(bf->o->entries), 2, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, ECOFF_SECTION + 0x10, "entry");
	entry = rz_pvector_at(bf->o->entries, 1);
	mu_assert_eq(entry->type, RZ_BIN_ENTRY_TYPE_MAIN, "type of the second entry");
	mu_assert_eq(entry->vaddr, ALPHA_TEXT + 0x20, "address of main");

	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(structure, "structure");
	char *text = rz_structured_data_to_yaml(structure);
	mu_assert_notnull(strstr(text, "vstamp: \"v3.13\""), "version of the symbols");
	mu_assert_notnull(strstr(text, "st: \"Static Procedure\""), "type of a symbol");
	mu_assert_notnull(strstr(text, "vstamp: \"v1.2\""), "version of a file");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	mu_end;
}

/** The size in the file header decides where the sections start. */
static bool test_ecoff_optional_header(void) {
	Image image = alpha_image((ECoffCounts){ 0 }, 96);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, ".text", "name");
	mu_assert_eq(section->vaddr, ALPHA_TEXT, "address");
	rz_bin_free(bin);
	mu_end;
}

/** Files that claim the same symbols do not replace names, and their counters do not decide how long it takes. */
static bool test_ecoff_shared_symbols(void) {
	Image image = alpha_image((ECoffCounts){ .locals = 2, .files = 100, .strings = 0x20 }, 80);
	image.at = ECOFF_STRINGS;
	put_text(&image, "");
	put_text(&image, "first");
	put_text(&image, "second");
	put_alpha_symbol(&image, 0, 0, 1, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 1, 0, 7, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	// Overlaps the strings, but not the entries which are read back
	image.data = realloc(image.data, 0x10000);
	memset(image.data + image.size, 0, 0x10000 - image.size);
	image.size = 0x10000;
	rz_write_le64(image.data + ECOFF_SYMHDR + 48 + 9 * 8, 0x8000);
	for (size_t i = 0; i < 100; i++) {
		image.at = 0x8000 + i * 96 + 32 + 4;
		put32(&image, 0);
		put32(&image, 0);
		put32(&image, ST32_MAX);
	}
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	mu_assert_notnull(find_symbol(bf, "first"), "first symbol");
	mu_assert_notnull(find_symbol(bf, "second"), "second symbol");
	rz_bin_free(bin);
	mu_end;
}

/** Names come only from the table of strings, and indices close to the limit do not overflow. */
static bool test_ecoff_name_outside_of_table(void) {
	Image image = alpha_image((ECoffCounts){ .locals = 3, .files = 1, .strings = 0x10 }, 80);
	image.at = ECOFF_STRINGS + 0x11;
	put_text(&image, "outside");
	put_alpha_symbol(&image, 0, 0, 0x11, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 1, 0, ST32_MAX, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_symbol(&image, 2, 0, -1, ECOFF_LOCAL_SYM_ST_PROC, ECOFF_LOCAL_SYM_SC_TEXT, 0);
	put_alpha_file(&image, 0, 0, 0, 3, 0, 0);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	mu_assert_null(find_symbol(bf, "outside"), "text after the table");
	mu_assert_notnull(find_symbol(bf, "no_name_0"), "first symbol");
	mu_assert_notnull(find_symbol(bf, "no_name_1"), "second symbol");
	mu_assert_notnull(find_symbol(bf, "no_name_2"), "third symbol");
	rz_bin_free(bin);
	mu_end;
}

/** \brief Open the file through an overlay, which can also be read after the end of the file. */
static bool overlay_is_rejected(Image *image) {
	RzBuffer *file = rz_buf_new_with_pointers(image->data, image->size, true);
	RzBuffer *overlay = rz_buf_new_sparse_overlay(file, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	rz_buf_free(file);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_buffer(bin, overlay, "ecoff");
	const bool rejected = !bf || !bf->o || !bf->o->bin_obj;
	rz_bin_free(bin);
	rz_buf_free(overlay);
	return rejected;
}

/** The size of the tables is limited by the size of the file. */
static bool test_ecoff_large_tables(void) {
	Image small = alpha_image((ECoffCounts){ .locals = 2, .externals = 2, .files = 2, .procs = 2 }, 80);
	mu_assert_false(overlay_is_rejected(&small), "tables in the file");
	const ut32 large = 1000;
	const ECoffCounts counts[] = { { .locals = large }, { .externals = large }, { .files = large }, { .procs = large } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
		Image image = alpha_image(counts[i], 80);
		mu_assert_true(overlay_is_rejected(&image), "large table");
	}
	mu_end;
}

#define MIPS_TEXT 0x80001000

/** \brief Write the headers for MIPS with one section for code. */
static Image mips_image(ut32 symbols, ut32 symbols_count) {
	Image image = new_image(FILE_SIZE, true);
	put16(&image, ECOFF_MACHINE_MIPS2_BE);
	put16(&image, 1);
	put32(&image, 0);
	put32(&image, symbols);
	put32(&image, symbols_count);
	put16(&image, 56);
	put16(&image, ECOFF_F_FLAGS_EXEC);
	const size_t start = image.at;
	put16(&image, ECOFF_AOUTHDR_OMAGIC);
	image.at = start + 16;
	put32(&image, MIPS_TEXT + 0x10);
	image.at = start + 56;
	put_name(&image, ".text", 0);
	put32(&image, MIPS_TEXT);
	put32(&image, MIPS_TEXT);
	put32(&image, 0x100);
	put32(&image, ECOFF_SECTION);
	image.at += 4 + 4 + 2 + 2;
	put32(&image, ECOFF_SECTION_TYPE_TEXT);
	return image;
}

/** Addresses of the kernel use the highest bit and are not negative. */
static bool test_ecoff_mips_high_address(void) {
	Image image = mips_image(ECOFF_SYMHDR, 96);
	image.at = ECOFF_SYMHDR;
	put16(&image, ECOFF_SYMBOLIC_HEADER_MAGIC_7009);
	image.at = ECOFF_SYMHDR + 4 + 7 * 4;
	put32(&image, 1); // isym_max
	put32(&image, ECOFF_LOCALS);
	image.at = ECOFF_LOCALS;
	put32(&image, MIPS_TEXT + 0x20);
	put32(&image, 0);
	put32(&image, ECOFF_LOCAL_SYM_ST_PROC | ECOFF_LOCAL_SYM_SC_TEXT << 6);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	mu_assert_true(bf->o->info->big_endian, "byte order");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 1, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_eq(symbol->vaddr, MIPS_TEXT + 0x20, "address");
	mu_assert_eq(symbol->paddr, ECOFF_SECTION + 0x20, "offset");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_yaml(structure);
	mu_assert_notnull(strstr(text, "value: 0x80001020"), "value in the structure");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	mu_end;
}

/** Without a symbolic header, the symbols have the format of COFF. */
static bool test_ecoff_old_symbols(void) {
	Image image = mips_image(ECOFF_SYMHDR, 4);
	image.at = ECOFF_SYMHDR;
	const Symbol symbols[] = {
		{ "main", MIPS_TEXT + 0x20, 1, ECOFF_SYMBOL_OLD_DERIVED_TYPE_FCN << 4 | ECOFF_SYMBOL_OLD_BASE_TYPE_INT, ECOFF_SYMBOL_OLD_SC_EXT, 1 },
		{ "auxiliar", 0x1234, 0, 0, 0 },
		{ NULL, 0, ECOFF_SYMBOL_SECT_NUM_UNDEF, 0, ECOFF_SYMBOL_OLD_SC_EXT, 0, 4 },
		{ "strange", 0, 7, 0, 77 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(symbols); i++) {
		put_name(&image, symbols[i].name, symbols[i].offset);
		put32(&image, symbols[i].value);
		put16(&image, symbols[i].section);
		put16(&image, symbols[i].type);
		put8(&image, symbols[i].storage);
		put8(&image, symbols[i].auxiliaries);
	}
	put32(&image, 0x20);
	put_text(&image, "imported_function");

	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "main", "name of the function");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_FUNC_STR, "type of the function");
	mu_assert_eq(symbol->paddr, ECOFF_SECTION + 0x20, "offset of the function");
	mu_assert_eq(symbol->size, 4, "size of the function");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "imported_function", "name of the import");
	mu_assert_true(symbol->is_imported, "import");
	symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_NOTYPE_STR, "symbol without a type");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 2, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 1);
	mu_assert_eq(entry->paddr, ECOFF_SECTION + 0x20, "main");

	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_yaml(structure);
	mu_assert_notnull(strstr(text, "e_scnum: \".text\""), "section of the function");
	mu_assert_notnull(strstr(text, "e_sclass: \"C_EXT\""), "storage class of the function");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	mu_end;
}

/** The same for the symbols in the format of COFF. */
static bool test_ecoff_many_old_symbols(void) {
	Image small = mips_image(0x800, 2);
	mu_assert_false(overlay_is_rejected(&small), "table in the file");
	Image image = mips_image(0x800, 1000);
	mu_assert_true(overlay_is_rejected(&image), "large table");
	mu_end;
}

static bool test_ecoff_section_flags(void) {
	Image image = mips_image(0, 0);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_image(bin, &image, "ecoff");
	mu_assert_notnull(bf, "opened");
	RzList *flags = rz_bin_section_flag_to_list(bin, ECOFF_SECTION_TYPE_INIT | ECOFF_SECTION_EXT_TYPE_COMMENT2);
	char *text = rz_list_to_str(flags, ',', false);
	mu_assert_streq(text, "STYP_INIT,STYP_COMMENT2", "flags");
	free(text);
	rz_list_free(flags);
	rz_bin_free(bin);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_coff_layout);
	mu_run_test(test_coff_object);
	mu_run_test(test_coff_releases_buffer);
	mu_run_test(test_coff_optional_header);
	mu_run_test(test_coff_ti_versions);
	mu_run_test(test_coff_reloc_entries);
	mu_run_test(test_coff_relocs_at_end);
	mu_run_test(test_coff_reloc_in_section_with_address);
	mu_run_test(test_coff_symbol_in_section_with_address);
	mu_run_test(test_coff_reloc_x86);
	mu_run_test(test_coff_reloc_to_first_address);
	mu_run_test(test_coff_reloc_without_target);
	mu_run_test(test_coff_reloc_c6000_without_target);
	mu_run_test(test_coff_reloc_arm);
	mu_run_test(test_coff_reloc_arm64);
	mu_run_test(test_coff_reloc_c6000);
	mu_run_test(test_coff_targets_after_sections);
	mu_run_test(test_coff_uninitialized_section);
	mu_run_test(test_coff_large_offsets);
	mu_run_test(test_coff_machines);
	mu_run_test(test_coff_section_flags);
	mu_run_test(test_ecoff_alpha);
	mu_run_test(test_ecoff_optional_header);
	mu_run_test(test_ecoff_name_outside_of_table);
	mu_run_test(test_ecoff_mips_high_address);
	mu_run_test(test_ecoff_old_symbols);
	mu_run_test(test_ecoff_large_tables);
	mu_run_test(test_ecoff_many_old_symbols);
	mu_run_test(test_ecoff_section_flags);
	mu_run_test(test_ecoff_shared_symbols);
	return tests_passed != tests_run;
}

mu_main(all_tests)
