// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Tests of the ELF plugins with small generated files, for both classes and
 * both byte orders.
 */

#include <rz_bin.h>
#include <rz_lib.h>
#include "minunit.h"
#include "librz/bin/format/elf/glibc_elf.h"

#define BASE      0x10000
#define FILE_SIZE 0x4000

/// An ELF file with the class and the byte order which are written into it.
typedef struct {
	ut8 *data;
	size_t size;
	bool is_64;
	bool big_endian;
	size_t n_segments;
	size_t n_sections;
	size_t n_dynamic;
} Image;

enum {
	PHDRS = 0x40,
	INTERP = 0x400,
	DYNAMIC = 0x500,
	DYNSTR = 0x800,
	DYNSYM = 0x900,
	HASH = 0xa00,
	VERSYM = 0xb00,
	VERNEED = 0xc00,
	TEXT = 0x1000,
	SHSTRTAB = 0x2000,
	STRTAB = 0x2200,
	SYMTAB = 0x2300,
	SHDRS = 0x3000,
};

static int messages; ///< messages which hint to a bug in the code

static void count_messages(const char *output, const char *function, const char *file, ut32 line, RzLogLevel level, const char *tag, const char *format, ...) {
	if (strstr(output, "assertion") || strstr(output, "should not be reached")) {
		messages++;
	}
}

static size_t word_size(const Image *image) {
	return image->is_64 ? 8 : 4;
}

static size_t put(Image *image, size_t offset, size_t size, ut64 value) {
	rz_write_ble(image->data + offset, value, image->big_endian, size * 8);
	return offset + size;
}

static size_t put_word(Image *image, size_t offset, ut64 value) {
	return put(image, offset, word_size(image), value);
}

static void put_string(Image *image, size_t offset, const char *string) {
	strcpy((char *)image->data + offset, string);
}

static Image new_image(size_t size, bool is_64, bool big_endian, ut16 type, ut16 machine, ut64 entry) {
	Image image = { .data = calloc(1, size), .size = size, .is_64 = is_64, .big_endian = big_endian };
	memcpy(image.data, ELFMAG, SELFMAG);
	image.data[EI_CLASS] = is_64 ? ELFCLASS64 : ELFCLASS32;
	image.data[EI_DATA] = big_endian ? ELFDATA2MSB : ELFDATA2LSB;
	image.data[EI_VERSION] = EV_CURRENT;
	size_t at = put(&image, EI_NIDENT, 2, type);
	at = put(&image, at, 2, machine);
	at = put(&image, at, 4, EV_CURRENT);
	at = put_word(&image, at, entry);
	at = put_word(&image, at, PHDRS);
	put_word(&image, at, SHDRS);
	put(&image, is_64 ? 52 : 40, 2, is_64 ? sizeof(Elf64_Ehdr) : sizeof(Elf32_Ehdr));
	put(&image, is_64 ? 54 : 42, 2, is_64 ? sizeof(Elf64_Phdr) : sizeof(Elf32_Phdr));
	put(&image, is_64 ? 58 : 46, 2, is_64 ? sizeof(Elf64_Shdr) : sizeof(Elf32_Shdr));
	return image;
}

static void add_segment_at(Image *image, ut32 type, ut32 flags, ut64 offset, ut64 vaddr, ut64 filesz, ut64 memsz, ut64 align) {
	size_t at = PHDRS + image->n_segments++ * (image->is_64 ? sizeof(Elf64_Phdr) : sizeof(Elf32_Phdr));
	at = put(image, at, 4, type);
	if (image->is_64) {
		at = put(image, at, 4, flags);
	}
	at = put_word(image, at, offset);
	at = put_word(image, at, vaddr);
	at = put_word(image, at, vaddr);
	at = put_word(image, at, filesz);
	at = put_word(image, at, memsz);
	if (!image->is_64) {
		at = put(image, at, 4, flags);
	}
	put_word(image, at, align);
	put(image, image->is_64 ? 56 : 44, 2, image->n_segments);
}

static void add_segment(Image *image, ut32 type, ut32 flags, ut64 offset, ut64 size) {
	add_segment_at(image, type, flags, offset, BASE + offset, size, size, 0);
}

static void add_section(Image *image, ut32 name, ut32 type, ut64 flags, ut64 offset, ut64 size, ut32 link) {
	size_t at = SHDRS + image->n_sections++ * (image->is_64 ? sizeof(Elf64_Shdr) : sizeof(Elf32_Shdr));
	at = put(image, at, 4, name);
	at = put(image, at, 4, type);
	at = put_word(image, at, flags);
	at = put_word(image, at, flags & SHF_ALLOC ? BASE + offset : 0);
	at = put_word(image, at, offset);
	at = put_word(image, at, size);
	at = put(image, at, 4, link);
	at = put(image, at, 4, 0);
	put_word(image, at, 1);
	put(image, image->is_64 ? 60 : 48, 2, image->n_sections);
}

static void add_dynamic(Image *image, ut64 tag, ut64 value) {
	size_t at = DYNAMIC + image->n_dynamic++ * 2 * word_size(image);
	put_word(image, put_word(image, at, tag), value);
}

static size_t symbol_size(const Image *image) {
	return image->is_64 ? sizeof(Elf64_Sym) : sizeof(Elf32_Sym);
}

static void put_symbol(Image *image, size_t table, size_t index, ut32 name, ut8 info, ut16 section, ut64 value, ut64 size) {
	size_t at = put(image, table + index * symbol_size(image), 4, name);
	if (!image->is_64) {
		at = put_word(image, put_word(image, at, value), size);
	}
	at = put(image, at, 1, info);
	at = put(image, at, 1, 0);
	at = put(image, at, 2, section);
	if (image->is_64) {
		put_word(image, put_word(image, at, value), size);
	}
}

static RzBinFile *open_data(RzBin *bin, const ut8 *data, size_t size, bool checks) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "test";
	opt.obj_opts.elf_load_sections = true;
	opt.obj_opts.elf_checks_sections = checks;
	opt.obj_opts.elf_checks_segments = checks;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

/// Opens the file and frees the data.
static RzBinFile *open_image(RzBin *bin, Image *image) {
	RzBinFile *bf = open_data(bin, image->data, image->size, true);
	RZ_FREE(image->data);
	return bf;
}

static Sdb *version_info(RzBinFile *bf, const char *path) {
	return sdb_ns_path(bf->o->plugin->get_sdb(bf), path, false);
}

static RzBinSymbol *find_symbol(RzBinFile *bf, const char *name) {
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		RzBinSymbol *symbol = *it;
		if (!strcmp(symbol->name, name)) {
			return symbol;
		}
	}
	return NULL;
}

enum { NAME_LIBC = 1,
	NAME_PUTS = 11,
	NAME_EXPORTED = 16,
	NAME_VERSION = 25,
	NAME_VERSION_FILE = 35 };
static const char dynstr[] = "\0libc.so.6\0puts\0exported\0GLIBC_2.5\0lib2.so";

/**
 * A shared object with two dynamic symbols, one of them imported from version 2,
 * and a symbol table with a local function.
 */
static Image new_shared_object(bool is_64, bool big_endian) {
	Image image = new_image(FILE_SIZE, is_64, big_endian, ET_DYN, is_64 ? EM_AARCH64 : EM_PPC, BASE + TEXT);
	add_segment_at(&image, PT_LOAD, PF_R | PF_X, 0, BASE, SHSTRTAB, SHSTRTAB, 0x1000);
	add_segment(&image, PT_INTERP, PF_R, INTERP, 9);
	add_segment(&image, PT_DYNAMIC, PF_R, DYNAMIC, SHSTRTAB - DYNAMIC);
	add_segment(&image, PT_GNU_STACK, PF_R | PF_W, 0, 0);
	add_segment(&image, PT_GNU_RELRO, PF_R, DYNAMIC, 0x100);
	put_string(&image, INTERP, "/lib/ld.");

	memcpy(image.data + DYNSTR, dynstr, sizeof(dynstr));
	put_symbol(&image, DYNSYM, 1, NAME_PUTS, ELF32_ST_INFO(STB_GLOBAL, STT_FUNC), 0, 0, 0);
	put_symbol(&image, DYNSYM, 2, NAME_EXPORTED, ELF32_ST_INFO(STB_WEAK, STT_OBJECT), 1, BASE + TEXT + 8, 4);

	put(&image, put(&image, HASH, 4, 1), 4, 3);

	put(&image, VERSYM + 2, 2, 2);
	put(&image, VERSYM + 4, 2, 1);
	size_t at = put(&image, VERNEED, 2, 1);
	at = put(&image, at, 2, 1);
	at = put(&image, at, 4, NAME_LIBC);
	at = put(&image, at, 4, 16);
	at = put(&image, at, 4, 0);
	at = put(&image, at, 4, 0x1234);
	at = put(&image, at, 2, VER_FLG_WEAK);
	at = put(&image, at, 2, 2);
	at = put(&image, at, 4, NAME_VERSION);
	put(&image, at, 4, 0);

	add_dynamic(&image, DT_NEEDED, NAME_LIBC);
	add_dynamic(&image, DT_NEEDED, NAME_VERSION_FILE);
	add_dynamic(&image, DT_RUNPATH, NAME_PUTS);
	add_dynamic(&image, DT_STRTAB, BASE + DYNSTR);
	add_dynamic(&image, DT_STRSZ, sizeof(dynstr));
	add_dynamic(&image, DT_SYMTAB, BASE + DYNSYM);
	add_dynamic(&image, DT_SYMENT, symbol_size(&image));
	add_dynamic(&image, DT_HASH, BASE + HASH);
	add_dynamic(&image, DT_VERSYM, BASE + VERSYM);
	add_dynamic(&image, DT_VERNEED, BASE + VERNEED);
	add_dynamic(&image, DT_VERNEEDNUM, 1);
	add_dynamic(&image, DT_BIND_NOW, 0);

	memcpy(image.data + SHSTRTAB, "\0.text\0.symtab\0.strtab\0.shstrtab\0.data", 39);
	memcpy(image.data + STRTAB, "\0local\0main", 12);
	put_symbol(&image, SYMTAB, 1, 1, ELF32_ST_INFO(STB_LOCAL, STT_FUNC), 1, BASE + TEXT + 0x10, 0x20);
	put_symbol(&image, SYMTAB, 2, 7, ELF32_ST_INFO(STB_GLOBAL, STT_FUNC), 1, BASE + TEXT + 0x40, 0x20);
	put_symbol(&image, SYMTAB, 3, 0, ELF32_ST_INFO(STB_LOCAL, STT_SECTION), 1, BASE + TEXT, 0);
	add_section(&image, 0, SHT_NULL, 0, 0, 0, 0);
	add_section(&image, 1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, TEXT, 0x100, 0);
	add_section(&image, 7, SHT_SYMTAB, 0, SYMTAB, 4 * symbol_size(&image), 3);
	add_section(&image, 15, SHT_STRTAB, 0, STRTAB, 12, 0);
	add_section(&image, 23, SHT_STRTAB, 0, SHSTRTAB, 39, 0);
	add_section(&image, 33, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, TEXT + 0x800, 0x10000, 0);
	put(&image, is_64 ? 62 : 50, 2, 4);
	return image;
}

static bool check_shared_object(RzBin *bin, bool is_64, bool big_endian) {
	Image image = new_shared_object(is_64, big_endian);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	RzBinObject *o = bf->o;
	mu_assert_streq(o->plugin->name, is_64 ? "elf64" : "elf", "plugin");

	const RzBinInfo *info = o->info;
	mu_assert_streq(info->arch, is_64 ? "arm" : "ppc", "arch");
	mu_assert_eq(info->bits, is_64 ? 64 : 32, "bits");
	mu_assert_eq(info->big_endian, big_endian, "byte order");
	mu_assert_streq(info->type, "DYN (Shared object file)", "type");
	mu_assert_streq(info->bclass, is_64 ? "ELF64" : "ELF32", "class");
	mu_assert_streq(info->intrp, "/lib/ld.", "interpreter");
	mu_assert_streq(info->rpath, "puts", "rpath");
	mu_assert_true(info->has_pie, "pie");
	mu_assert_true(info->has_nx, "nx");
	mu_assert_eq(info->dbg_info & RZ_BIN_DBG_STRIPPED, 0, "not stripped");
	mu_assert_streq(sdb_const_get(o->plugin->get_sdb(bf), "elf.relro"), "full", "relro");

	mu_assert_eq(rz_pvector_len(o->libs), 2, "libraries");
	mu_assert_streq(rz_pvector_at(o->libs, 0), "libc.so.6", "first library");
	mu_assert_streq(rz_pvector_at(o->libs, 1), "lib2.so", "second library");

	mu_assert_eq(rz_pvector_len(o->imports), 1, "imports");
	const RzBinImport *import = rz_pvector_at(o->imports, 0);
	mu_assert_streq(import->name, "puts", "import");
	mu_assert_streq(import->bind, RZ_BIN_BIND_GLOBAL_STR, "binding of import");
	mu_assert_eq(import->ordinal, 1, "ordinal of import");

	mu_assert_eq(rz_pvector_len(o->symbols), 5, "symbols");
	const RzBinSymbol *symbol = find_symbol(bf, "exported");
	mu_assert_notnull(symbol, "dynamic symbol");
	mu_assert_eq(symbol->vaddr, BASE + TEXT + 8, "vaddr");
	mu_assert_eq(symbol->paddr, TEXT + 8, "paddr");
	mu_assert_eq(symbol->size, 4, "size");
	mu_assert_streq(symbol->bind, RZ_BIN_BIND_WEAK_STR, "binding");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_OBJECT_STR, "type");
	symbol = find_symbol(bf, "local");
	mu_assert_notnull(symbol, "symbol of symbol table");
	mu_assert_eq(symbol->paddr, TEXT + 0x10, "paddr of symbol");
	symbol = find_symbol(bf, ".text");
	mu_assert_notnull(symbol, "section symbol has the name of the section");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_SECTION_STR, "section symbol");

	const RzBinAddr *main_address = o->binsym[RZ_BIN_SPECIAL_SYMBOL_MAIN];
	mu_assert_notnull(main_address, "main");
	mu_assert_eq(main_address->vaddr, BASE + TEXT + 0x40, "address of main");

	mu_assert_eq(rz_pvector_len(o->entries), 1, "entries");
	const RzBinAddr *entry = rz_pvector_at(o->entries, 0);
	mu_assert_eq(entry->vaddr, BASE + TEXT, "entry");
	mu_assert_eq(entry->hpaddr, 0x18, "entry in the header");

	mu_assert_eq(rz_pvector_len(o->maps), 1, "maps");
	const RzBinMap *map = rz_pvector_at(o->maps, 0);
	mu_assert_streq(map->name, "LOAD0", "map");
	mu_assert_eq(map->vaddr, BASE, "address of map");
	mu_assert_eq(map->psize, SHSTRTAB, "size of map");

	// six sections, five segments and the header
	mu_assert_eq(rz_pvector_len(o->sections), 12, "sections");
	const RzBinSection *section = rz_pvector_at(o->sections, 1);
	mu_assert_streq(section->name, ".text", "name of section");
	mu_assert_eq(section->vaddr, BASE + TEXT, "address of section");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions");
	section = rz_pvector_at(o->sections, 5);
	mu_assert_streq(section->name, ".data", "bss");
	mu_assert_eq(section->size, 0, "size of NOBITS in the file");
	mu_assert_eq(section->vsize, 0x10000, "size of NOBITS in memory");
	section = rz_pvector_at(o->sections, 7);
	mu_assert_streq(section->name, "INTERP", "segment");
	mu_assert_true(section->is_segment, "is a segment");

	mu_assert_eq(rz_pvector_len(o->fields), 14, "fields");
	const RzBinField *field = rz_pvector_at(o->fields, 4);
	mu_assert_streq(field->name, "Entrypoint", "name of field");
	mu_assert_streq(field->comment, "0x00011000", "value of field");
	mu_assert_eq(field->size, is_64 ? 8 : 4, "size of field");

	Sdb *versym = version_info(bf, "versioninfo/versym");
	mu_assert_notnull(versym, "versym");
	mu_assert_streq(sdb_const_get(versym, "entry0"), "0 (*local*)", "local");
	mu_assert_streq(sdb_const_get(versym, "entry1"), "2 (GLIBC_2.5)", "version of import");
	mu_assert_streq(sdb_const_get(versym, "entry2"), "1 (*global*)", "global");
	Sdb *verneed = version_info(bf, "versioninfo/verneed/version0");
	mu_assert_notnull(verneed, "verneed");
	mu_assert_streq(sdb_const_get(verneed, "file_name"), "libc.so.6", "file");
	Sdb *vernaux = version_info(bf, "versioninfo/verneed/version0/vernaux0");
	mu_assert_notnull(vernaux, "vernaux");
	mu_assert_streq(sdb_const_get(vernaux, "name"), "GLIBC_2.5", "name of version");
	mu_assert_streq(sdb_const_get(vernaux, "flags"), "| WEAK ", "flags of version");
	rz_bin_file_delete(bin, bf);
	return true;
}

static bool test_elf_shared_object(void) {
	RzBin *bin = rz_bin_new();
	for (int i = 0; i < 4; i++) {
		if (!check_shared_object(bin, i & 1, i & 2)) {
			return false;
		}
	}
	rz_bin_free(bin);
	mu_end;
}

/// The address of an import is computed from its slot in the GOT, whose address is DT_PLTGOT.
static bool test_elf_import_without_got(void) {
	RzBin *bin = rz_bin_new();
	for (int is_64 = 0; is_64 < 2; is_64++) {
		for (int has_got = 0; has_got < 2; has_got++) {
			Image image = new_shared_object(is_64, false);
			put(&image, 18, 2, EM_RISCV);
			const size_t slot = TEXT + 0x400;
			put_word(&image, slot + 2 * word_size(&image), BASE + TEXT);
			size_t at = put_word(&image, TEXT + 0x600, BASE + slot + 2 * word_size(&image));
			at = put_word(&image, at, is_64 ? ELF64_R_INFO(1ull, R_RISCV_JUMP_SLOT) : ELF32_R_INFO(1, R_RISCV_JUMP_SLOT));
			add_dynamic(&image, DT_RELA, BASE + TEXT + 0x600);
			add_dynamic(&image, DT_RELASZ, 3 * word_size(&image));
			add_dynamic(&image, DT_RELAENT, 3 * word_size(&image));
			if (has_got) {
				add_dynamic(&image, DT_PLTGOT, BASE + slot);
			}
			RzBinFile *bf = open_image(bin, &image);
			mu_assert_notnull(bf, "opened");
			const RzBinSymbol *import = find_symbol(bf, "puts");
			mu_assert_notnull(import, "import");
			mu_assert_eq(import->vaddr, has_got ? BASE + TEXT + 0x20 : UT64_MAX, "address of stub");
			rz_bin_file_delete(bin, bf);
		}
	}
	rz_bin_free(bin);
	mu_end;
}

/// Every shortened file has to load or to fail, without other effects.
static bool test_elf_truncated(void) {
	RzBin *bin = rz_bin_new();
	for (int i = 0; i < 4; i++) {
		Image image = new_shared_object(i & 1, i & 2);
		for (size_t size = 0; size < image.size; size += size < 0x100 ? 1 : 0x55) {
			RzBinFile *bf = open_data(bin, image.data, size, size & 1);
			if (bf) {
				rz_bin_file_delete(bin, bf);
			}
		}
		free(image.data);
	}
	rz_bin_free(bin);
	mu_end;
}

/// The number of segments is in the first section, but there are no sections.
static bool test_elf_segment_count_without_sections(void) {
	RzBin *bin = rz_bin_new();
	for (int i = 0; i < 4; i++) {
		Image image = new_shared_object(i & 1, i & 2);
		put(&image, image.is_64 ? 56 : 44, 2, PN_XNUM);
		put(&image, image.is_64 ? 60 : 48, 2, 0);
		messages = 0;
		rz_log_add_callback(count_messages);
		RzBinFile *bf = open_image(bin, &image);
		rz_log_del_callback(count_messages);
		mu_assert_notnull(bf, "open");
		mu_assert_eq(messages, 0, "no failed assertion");
		rz_bin_file_delete(bin, bf);
	}
	rz_bin_free(bin);
	mu_end;
}

/// The names of the versions are in a string table which cannot be read.
static bool test_elf_versions_without_strings(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_shared_object(true, false);
	image.data[DYNSTR + sizeof(dynstr) - 1] = 'x';
	messages = 0;
	rz_log_add_callback(count_messages);
	RzBinFile *bf = open_image(bin, &image);
	rz_log_del_callback(count_messages);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(messages, 0, "no failed assertion");
	mu_assert_null(version_info(bf, "versioninfo/versym"), "no versions of symbols");
	mu_assert_null(version_info(bf, "versioninfo/verneed"), "no needed versions");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 0, "no libraries");
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	mu_end;
}

/**
 * Every 16 bytes are a needed file and a version at once, so the entries of all
 * files overlap. Reading all of them takes quadratic time and memory.
 */
static bool test_elf_overlapping_versions(void) {
	const size_t n = 0x200;
	RzBin *bin = rz_bin_new();
	Image image = new_image(FILE_SIZE + n * 16, true, false, ET_DYN, EM_X86_64, 0);
	add_segment(&image, PT_LOAD, PF_R, 0, image.size);
	add_segment(&image, PT_DYNAMIC, PF_R, DYNAMIC, 0x200);
	for (size_t i = 0; i < n; i++) {
		size_t at = FILE_SIZE + i * 16;
		at = put(&image, at, 2, 1);
		at = put(&image, at, 2, i + 1 < n ? 0xffff : 0);
		at = put(&image, at, 4, 1);
		at = put(&image, at, 4, 16);
		put(&image, at, 4, i + 1 < n ? 16 : 0);
	}
	memcpy(image.data + DYNSTR, dynstr, sizeof(dynstr));
	add_dynamic(&image, DT_STRTAB, BASE + DYNSTR);
	add_dynamic(&image, DT_STRSZ, sizeof(dynstr));
	add_dynamic(&image, DT_VERNEED, BASE + FILE_SIZE);
	add_dynamic(&image, DT_VERNEEDNUM, n);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_null(version_info(bf, "versioninfo/verneed"), "more versions than fit into the file");
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	mu_end;
}

/// The first of several entries with the same tag is used, the others are ignored.
static bool test_elf_duplicate_dynamic_entry(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_shared_object(false, true);
	add_dynamic(&image, DT_STRSZ, 1);
	add_dynamic(&image, DT_NEEDED, NAME_PUTS);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 3, "entries after the duplicate are used");
	mu_assert_eq(rz_pvector_len(bf->o->imports), 1, "imports");
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	mu_end;
}

/// The end of a segment can be the end of the address space.
static bool test_elf_last_page(void) {
	RzBin *bin = rz_bin_new();
	for (int i = 0; i < 2; i++) {
		bool is_64 = i;
		ut64 page = is_64 ? UT64_MAX - 0xfff : 0xfffff000;
		Image image = new_image(0x2000, is_64, false, ET_EXEC, EM_X86_64, page + 0x100);
		add_segment_at(&image, PT_LOAD, PF_R | PF_X, 0x1000, page, 0x1000, 0x1000, 0x1000);
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		const RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->vaddr, page + 0x100, "vaddr of entry");
		mu_assert_eq(entry->paddr, 0x1100, "paddr of entry");
		rz_bin_file_delete(bin, bf);
	}
	rz_bin_free(bin);
	mu_end;
}

/// PT_LOAD and PF_X are both 1.
static bool test_elf_executable_segment_without_memory(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x1000, true, false, ET_EXEC, EM_X86_64, 0);
	add_segment_at(&image, PT_INTERP, PF_X, 0x400, 0, 9, 0, 0);
	put_string(&image, 0x400, "/lib/ld.");
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->intrp, "/lib/ld.", "segment is valid");
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	mu_end;
}

static size_t put_note(Image *image, size_t offset, ut32 type, ut32 size) {
	size_t at = put(image, offset, 4, 5);
	at = put(image, at, 4, size);
	at = put(image, at, 4, type);
	put_string(image, at, "CORE");
	return at + 8;
}

static Image new_core(ut64 notes_size, ut64 stack) {
	const size_t notes = 0x400;
	Image image = new_image(0x2000, true, false, ET_CORE, EM_X86_64, 0);
	add_segment_at(&image, PT_NOTE, PF_R, notes, 0, notes_size, 0, 0);
	add_segment_at(&image, PT_LOAD, PF_R | PF_W, 0x1000, 0x400000, 0x800, 0x1000, 0);
	add_segment_at(&image, PT_LOAD, PF_R | PF_W, 0x1800, stack, 0x800, 0x800, 0);
	add_segment_at(&image, PT_LOAD, PF_R, 0x1800, 0x8000000, 0, 0x800, 0);
	size_t at = put_note(&image, notes, NT_PRSTATUS, 336);
	for (size_t i = 0; i < 27; i++) {
		put(&image, at + 0x70 + i * 8, 8, i + 1);
	}
	put(&image, at + 0x70 + 0x98, 8, stack + 0x10); // rsp
	at = put_note(&image, at + 336, NT_FILE, 2 * 8 + 2 * 24 + 16);
	at = put(&image, at, 8, 2);
	at = put(&image, at, 8, 1);
	at = put(&image, at, 8, 0x400000);
	at = put(&image, at, 8, 0x401000);
	at = put(&image, at, 8, 0);
	at = put(&image, at, 8, 0x8000000);
	at = put(&image, at, 8, 0x8000800);
	at = put(&image, at, 8, 1);
	put_string(&image, at, "/bin/x");
	put_string(&image, at + 7, "/lib/y");
	return image;
}

static bool check_core(RzBin *bin, ut64 stack) {
	Image image = new_core(20 + 336 + 20 + 80, stack);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(bf->o->plugin->file_type(bf), RZ_BIN_TYPE_CORE, "file type");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 3, "maps");
	const char *names[] = { "/bin/x", "[stack]", "/lib/y" };
	for (size_t i = 0; i < 3; i++) {
		const RzBinMap *map = rz_pvector_at(bf->o->maps, i);
		mu_assert_streq(map->name, names[i], "name of map");
	}
	char *registers = bf->o->plugin->regstate(bf);
	mu_assert_notnull(registers, "registers");
	mu_assert_eq(strlen(registers), 216 * 2, "size of registers");
	mu_assert_true(rz_str_startswith(registers, "01000000000000000200000000000000"), "first registers");
	free(registers);
	rz_bin_file_delete(bin, bf);
	return true;
}

static bool test_elf_core(void) {
	RzBin *bin = rz_bin_new();
	// the end of the second stack is the end of the address space
	if (!check_core(bin, 0x7000000) || !check_core(bin, UT64_MAX - 0x7ff)) {
		return false;
	}
	rz_bin_free(bin);
	mu_end;
}

/// Some types of notes are only known for one architecture.
static bool test_elf_core_foreign_notes(void) {
	const ut16 machines[] = { EM_386, EM_X86_64, EM_68K, EM_MIPS, EM_SPARC, EM_SPARC32PLUS, EM_SPARCV9, EM_ARM };
	const ut32 types[] = { NT_OPENBSD_REGS, NT_OPENBSD_FPREGS, NT_OPENBSD_XFPREGS, NT_FPREGSET, NT_PRSTATUS };
	RzBin *bin = rz_bin_new();
	messages = 0;
	rz_log_add_callback(count_messages);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(machines); i++) {
		for (size_t j = 0; j < RZ_ARRAY_SIZE(types); j++) {
			// the registers do not fit into the file
			Image image = new_image(0x420, false, true, ET_CORE, machines[i], 0);
			add_segment_at(&image, PT_NOTE, PF_R, 0x400, 0, 0x20, 0, 0);
			put_note(&image, 0x400, types[j], 0x10);
			RzBinFile *bf = open_image(bin, &image);
			mu_assert_notnull(bf, "opened");
			free(bf->o->plugin->regstate(bf));
			rz_bin_file_delete(bin, bf);
		}
	}
	rz_log_del_callback(count_messages);
	mu_assert_eq(messages, 0, "no unreachable code");
	rz_bin_free(bin);
	mu_end;
}

static int unreadable_files;

static void count_unreadable_files(const char *output, const char *function, const char *file, ut32 line, RzLogLevel level, const char *tag, const char *format, ...) {
	if (strstr(output, "Failed to read NT_FILE")) {
		unreadable_files++;
	}
}

/// The note claims to have many files, but the file ends before them.
static bool test_elf_core_too_many_files(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(0x420, false, false, ET_CORE, EM_386, 0);
	add_segment_at(&image, PT_NOTE, PF_R, 0x400, 0, 0x20, 0, 0);
	add_segment_at(&image, PT_LOAD, PF_R, 0x400, 0x1000, 0x20, 0x20, 0);
	size_t at = put_note(&image, 0x400, NT_FILE, 0xffffffff);
	put(&image, at, 4, 0x1000);
	unreadable_files = 0;
	rz_log_add_callback(count_unreadable_files);
	RzBinFile *bf = open_image(bin, &image);
	rz_log_del_callback(count_unreadable_files);
	mu_assert_notnull(bf, "opened");
	// other plugins can parse the file to check it
	mu_assert_true(unreadable_files > 0 && unreadable_files < 8, "stop at the end of the file");
	const RzBinMap *map = rz_pvector_at(bf->o->maps, 0);
	mu_assert_streq(map->name, "LOAD0", "name of map");
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	mu_end;
}

static Image new_object(ut16 machine, bool big_endian, const char *names, size_t names_size, ut32 type, const ut8 *content, size_t size) {
	Image image = new_image(FILE_SIZE, false, big_endian, ET_REL, machine, 0);
	memcpy(image.data + SHSTRTAB, names, names_size);
	memcpy(image.data + TEXT, content, size);
	add_section(&image, 0, SHT_NULL, 0, 0, 0, 0);
	add_section(&image, 1, type, 0, TEXT, size, 0);
	add_section(&image, 0, SHT_STRTAB, 0, SHSTRTAB, names_size, 0);
	put(&image, 50, 2, 2);
	return image;
}

/// A buffer which remembers the longest read.
typedef struct {
	const Image *image;
	ut64 cursor;
	ut64 longest_read;
} Reads;

static bool reads_init(RzBuffer *buf, const void *user) {
	buf->priv = (void *)user;
	return true;
}

static bool reads_fini(RzBuffer *buf) {
	return true;
}

static ut64 reads_size(RzBuffer *buf) {
	return ((Reads *)buf->priv)->image->size;
}

static st64 reads_seek(RzBuffer *buf, st64 addr, int whence) {
	Reads *reads = buf->priv;
	reads->cursor = rz_seek_offset(reads->cursor, reads->image->size, addr, whence);
	return reads->cursor;
}

static st64 reads_read(RzBuffer *buf, ut8 *out, ut64 size) {
	Reads *reads = buf->priv;
	reads->longest_read = RZ_MAX(reads->longest_read, size);
	size = RZ_MIN(size, reads->image->size - RZ_MIN(reads->cursor, reads->image->size));
	memcpy(out, reads->image->data + reads->cursor, size);
	reads->cursor += size;
	return size;
}

static char *cpu_with_attributes(ut16 machine, bool big_endian, const char *section, const ut8 *content, size_t size) {
	char names[32] = { 0 };
	strcpy(names + 1, section);
	RzBin *bin = rz_bin_new();
	Image image = new_object(machine, big_endian, names, strlen(section) + 2, SHT_ARM_ATTRIBUTES, content, size);
	RzBinFile *bf = open_image(bin, &image);
	char *cpu = bf ? rz_str_dup(bf->o->info->cpu) : NULL;
	rz_bin_free(bin);
	return cpu;
}

static char *riscv_cpu(const char *arch, ut8 stack_align) {
	ut8 content[0x400] = "A\0\0\0\0riscv\0\1";
	const size_t file = 11, arch_size = strlen(arch) + 1;
	ut32 file_size = 5 + 2 + 1 + arch_size + 2;
	rz_write_le32(content + 1, 10 + file_size);
	rz_write_le32(content + file + 1, file_size);
	content[file + 5] = 4; // Tag_RISCV_stack_align
	content[file + 6] = stack_align;
	content[file + 7] = 5; // Tag_RISCV_arch
	strcpy((char *)content + file + 8, arch);
	content[file + 8 + arch_size] = 6; // Tag_RISCV_unaligned_access
	content[file + 9 + arch_size] = 1;
	return cpu_with_attributes(EM_RISCV, false, ".riscv.attributes", content, file + file_size);
}

static bool test_elf_riscv_attributes(void) {
	const char *fallback = "rv64i2p0_c2p0_m2p0_a2p0_f2p0_d2p0_v2p0";
	mu_assert_streq_free(riscv_cpu("rv32i2p1_m2p0", 16), "rv32i2p1_m2p0", "arch");
	mu_assert_streq_free(riscv_cpu("rv32i2p1_m2p0", 5), "rv32i2p1_m2p0", "value which is the tag of the arch");
	// 5 is also the lowest byte of the size of the attributes, 0x105
	char arch[256];
	memset(arch, 'x', sizeof(arch));
	arch[0x105 - 5 - 2 - 1 - 1 - 2] = '\0';
	mu_assert_streq_free(riscv_cpu(arch, 16), arch, "long arch");
	char too_long[400];
	memset(too_long, 'x', sizeof(too_long));
	too_long[sizeof(too_long) - 1] = '\0';
	mu_assert_streq_free(riscv_cpu(too_long, 16), fallback, "arch does not fit");

	const ut8 without_end[] = "A\x16\0\0\0riscv\0\1\x0c\0\0\0\4\x90";
	mu_assert_streq_free(cpu_with_attributes(EM_RISCV, false, ".riscv.attributes", without_end, sizeof(without_end) - 1), fallback, "value without end");
	for (size_t size = 1; size < 16; size++) {
		mu_assert_streq_free(cpu_with_attributes(EM_RISCV, false, ".riscv.attributes", without_end, size), fallback, "shortened");
	}
	mu_end;
}

static bool test_elf_arm_attributes(void) {
	// Tag_CPU_name, Tag_CPU_arch = v8-M.mainline, Tag_CPU_arch_profile = M
	const ut8 little[] = "A\x1a\0\0\0aeabi\0\1\x10\0\0\0\5m33\0\6\x11\7M\x0e\0";
	const ut8 big[] = "A\0\0\0\x1a"
			  "aeabi\0\1\0\0\0\x10\5m33\0\6\x11\7M\x0e\0";
	mu_assert_streq_free(cpu_with_attributes(EM_ARM, false, ".ARM.attributes", little, sizeof(little) - 1), "cortexm v8", "little endian");
	mu_assert_streq_free(cpu_with_attributes(EM_ARM, true, ".ARM.attributes", big, sizeof(big) - 1), "cortexm v8", "big endian");
	mu_assert_streq_free(cpu_with_attributes(EM_ARM, true, ".ARM.attributes", little, sizeof(little) - 1), "", "other byte order");
	for (size_t size = 1; size + 1 < sizeof(little); size++) {
		mu_assert_streq_free(cpu_with_attributes(EM_ARM, false, ".ARM.attributes", little, size), size < 0x1b ? "" : "cortexm v8", "shortened");
	}
	mu_end;
}

/// The attributes claim to be much longer than the file.
static bool test_elf_arm_attributes_too_long(void) {
	const ut8 attributes[] = "A\x1a\0\0\0aeabi\0\1\x10\0\0\0\5m33\0\6\x11\7M\x0e\0";
	const char names[] = "\0.ARM.attributes";
	RzBin *bin = rz_bin_new();
	Image image = new_object(EM_ARM, false, names, sizeof(names), SHT_ARM_ATTRIBUTES, attributes, sizeof(attributes));
	put(&image, SHDRS + sizeof(Elf32_Shdr) + 20, 4, 0x4000000);
	Reads reads = { .image = &image };
	const RzBufferMethods methods = { .init = reads_init, .fini = reads_fini, .read = reads_read, .get_size = reads_size, .seek = reads_seek };
	RzBuffer *buf = rz_buf_new_with_methods(&methods, &reads, RZ_BUFFER_CUSTOM);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "test";
	opt.obj_opts.elf_load_sections = true;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->cpu, "", "no attributes");
	mu_assert_true(reads.longest_read < 0x100000, "size of the largest read");
	rz_bin_free(bin);
	free(image.data);
	mu_end;
}

static bool test_elf_relocatable(void) {
	const char names[] = "\0.data";
	const ut8 content[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	RzBin *bin = rz_bin_new();
	Image image = new_object(EM_386, false, names, sizeof(names), SHT_PROGBITS, content, sizeof(content));
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(bf->o->plugin->file_type(bf), RZ_BIN_TYPE_REL, "file type");
	mu_assert_eq(bf->o->plugin->baddr(bf), 0x8000000, "base address");
	const RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_streq(section->name, ".data", "section");
	mu_assert_eq(section->vaddr, 0x8000000 + TEXT, "address of section");
	mu_assert_true(section->is_data, "data");
	const RzBinMap *map = rz_pvector_tail(bf->o->maps);
	mu_assert_streq(map->name, "ehdr", "map of header");
	mu_assert_eq(map->vsize, sizeof(Elf32_Ehdr), "size of header");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 0, "no entries");
	rz_bin_free(bin);
	mu_end;
}

/// Bucket and chain of the GNU hash table are the only source of the number of symbols.
static bool test_elf_gnu_hash(void) {
	RzBin *bin = rz_bin_new();
	for (int terminated = 0; terminated < 2; terminated++) {
		Image image = new_shared_object(true, true);
		image.n_dynamic -= 5;
		add_dynamic(&image, DT_GNU_HASH, BASE + HASH);
		size_t at = put(&image, HASH, 4, 1);
		at = put(&image, at, 4, 1);
		at = put(&image, at, 4, 1);
		at = put(&image, at, 4, 0);
		at = put(&image, at, 8, 0);
		at = put(&image, at, 4, 1);
		at = put(&image, at, 4, 2);
		put(&image, at, 4, 3);
		if (!terminated) {
			memset(image.data + at, 0, image.size - at);
			put(&image, 60, 2, 0);
		}
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(rz_pvector_len(bf->o->imports), terminated, "number of imports");
		if (terminated) {
			mu_assert_notnull(find_symbol(bf, "exported"), "last symbol");
		}
		rz_bin_file_delete(bin, bf);
	}
	rz_bin_free(bin);
	mu_end;
}

static bool check_created(RzBin *bin, const char *plugin_name, const char *arch, ut64 vaddr, const char *machine) {
	const RzBinPlugin *plugin = rz_bin_plugin_get(bin, plugin_name);
	mu_assert_notnull(plugin, "plugin");
	const ut8 code[] = { 0x90, 0x90, 0xc3 };
	const ut8 data[] = "data";
	RzBinArchOptions arch_options = { .arch = arch, .bits = 32 };
	RzBuffer *buf = plugin->create(bin, code, sizeof(code), data, sizeof(data), &arch_options);
	mu_assert_notnull(buf, "created");
	ut64 size;
	const ut8 *bytes = rz_buf_data(buf, &size);
	RzBinFile *bf = open_data(bin, bytes, size, true);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->plugin->name, plugin_name, "plugin of created file");
	mu_assert_streq(bf->o->info->machine, machine, "machine");
	const RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, vaddr, "entry");
	mu_assert_eq(entry->paddr, size - sizeof(code) - sizeof(data), "offset of code");
	rz_bin_file_delete(bin, bf);
	return true;
}

static bool test_elf_create(void) {
	RzBin *bin = rz_bin_new();
	if (!check_created(bin, "elf", "x86", 0x8048054, "Intel 80386") ||
		!check_created(bin, "elf", "arm", 0x40054, "ARM") ||
		!check_created(bin, "elf64", "x86", 0x400078, "AMD x86-64 architecture") ||
		!check_created(bin, "cgc", "x86", 0x8048054, "Intel 80386")) {
		return false;
	}
	rz_bin_free(bin);
	mu_end;
}

/// A relocation of a firmware part can have a symbol which does not exist.
static bool test_mdt_relocation_without_symbol(void) {
	char *directory = rz_file_tmpdir();
	char *mdt = rz_str_newf("%s/test_bin_elf_%d.mdt", directory, rz_sys_getpid());
	char *part = rz_str_newf("%s/test_bin_elf_%d.b00", directory, rz_sys_getpid());
	free(directory);

	Image image = new_shared_object(false, false);
	put(&image, 18, 2, EM_QDSP6);
	add_section(&image, 1, SHT_REL, 0, TEXT + 0x800, 16, 2);
	put(&image, TEXT + 0x800, 4, BASE + TEXT);
	put(&image, TEXT + 0x804, 4, ELF32_R_INFO(0x4242, 6)); // R_HEX_32
	put(&image, TEXT + 0x808, 4, BASE + TEXT + 4);
	put(&image, TEXT + 0x80c, 4, ELF32_R_INFO(2, 6));
	mu_assert_true(rz_file_dump(part, image.data, image.size, false), "write part");
	RZ_FREE(image.data);
	image = new_image(0x1000, false, false, ET_EXEC, EM_QDSP6, 0);
	add_segment_at(&image, PT_LOAD, PF_R | PF_X | (7 << 24), 0, 0x80000000, FILE_SIZE, FILE_SIZE, 0);
	mu_assert_true(rz_file_dump(mdt, image.data, image.size, false), "write layout");
	free(image.data);

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.pluginname = "mdt";
	RzBinFile *bf = rz_bin_open(bin, mdt, &opt);
	rz_file_rm(mdt);
	rz_file_rm(part);
	mu_assert_notnull(bf, "opened");
	mu_assert_notnull(bf->o->relocs, "relocations");
	rz_bin_free(bin);
	rz_io_free(io);
	free(mdt);
	free(part);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_elf_shared_object);
	mu_run_test(test_elf_import_without_got);
	mu_run_test(test_elf_truncated);
	mu_run_test(test_elf_segment_count_without_sections);
	mu_run_test(test_elf_versions_without_strings);
	mu_run_test(test_elf_overlapping_versions);
	mu_run_test(test_elf_duplicate_dynamic_entry);
	mu_run_test(test_elf_last_page);
	mu_run_test(test_elf_executable_segment_without_memory);
	mu_run_test(test_elf_core);
	mu_run_test(test_elf_core_foreign_notes);
	mu_run_test(test_elf_core_too_many_files);
	mu_run_test(test_elf_riscv_attributes);
	mu_run_test(test_elf_arm_attributes);
	mu_run_test(test_elf_arm_attributes_too_long);
	mu_run_test(test_elf_relocatable);
	mu_run_test(test_elf_gnu_hash);
	mu_run_test(test_elf_create);
	mu_run_test(test_mdt_relocation_without_symbol);
	return tests_passed != tests_run;
}

mu_main(all_tests)
