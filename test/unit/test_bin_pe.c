// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#if __UNIX__
#include <sys/resource.h>
#endif
#include "minunit.h"
#include "../../librz/bin/format/pe/pe.h"
#include "../../librz/bin/format/pe/pe64.h"

/**
 * \file
 * Small generated images. All of them have one section, which starts at DATA
 * in the file and at DATA_RVA in memory and contains the rest of the file.
 */

#define NT_HEADERS 0x80
#define DATA       0x400
#define DATA_RVA   0x1000
#define IMAGE_BASE 0x400000
#define FILE_SIZE  0x1000
#define KIB(x)     ((x) * 1024)

#define OPTIONAL_HEADER (NT_HEADERS + 4 + sizeof(Pe32_image_file_header))

typedef struct image_t {
	ut8 *data;
	size_t size;
	bool is64;
	size_t directories; ///< Offset of the data directories
	size_t sections; ///< Offset of the section headers
} Image;

static void put16(Image *image, size_t offset, ut16 value) {
	rz_write_le16(image->data + offset, value);
}

static void put32(Image *image, size_t offset, ut32 value) {
	rz_write_le32(image->data + offset, value);
}

static void put64(Image *image, size_t offset, ut64 value) {
	rz_write_le64(image->data + offset, value);
}

/** \brief Write a value with the size of a pointer. */
static size_t put_pointer(Image *image, size_t offset, ut64 value) {
	if (image->is64) {
		put64(image, offset, value);
		return offset + sizeof(ut64);
	}
	put32(image, offset, value);
	return offset + sizeof(ut32);
}

static void put_text(Image *image, size_t offset, const char *text) {
	strcpy((char *)image->data + offset, text);
}

static ut32 rva_of(size_t offset) {
	return offset - DATA + DATA_RVA;
}

static void put_directory(Image *image, size_t index, ut32 rva, ut32 size) {
	put32(image, image->directories + index * 8, rva);
	put32(image, image->directories + index * 8 + 4, size);
}

static void put_section(Image *image, size_t index, const char *name, ut32 rva, ut32 vsize, ut32 paddr, ut32 size) {
	Pe32_image_section_header header = { 0 };
	const size_t offset = image->sections + index * sizeof(header);
	strncpy((char *)image->data + offset, name, PE_IMAGE_SIZEOF_SHORT_NAME);
	put32(image, offset + rz_offsetof(Pe32_image_section_header, Misc), vsize);
	put32(image, offset + rz_offsetof(Pe32_image_section_header, VirtualAddress), rva);
	put32(image, offset + rz_offsetof(Pe32_image_section_header, SizeOfRawData), size);
	put32(image, offset + rz_offsetof(Pe32_image_section_header, PointerToRawData), paddr);
	put32(image, offset + rz_offsetof(Pe32_image_section_header, Characteristics),
		PE_IMAGE_SCN_MEM_EXECUTE | PE_IMAGE_SCN_MEM_READ);
	put16(image, NT_HEADERS + 4 + rz_offsetof(Pe32_image_file_header, NumberOfSections), index + 1);
}

#define PUT_OPTIONAL(image, put, field, value) \
	put(image, OPTIONAL_HEADER + ((image)->is64 ? rz_offsetof(Pe64_image_optional_header, field) : rz_offsetof(Pe32_image_optional_header, field)), value)

static Image new_image(bool is64, size_t size) {
	Image image = {
		.data = calloc(1, size),
		.size = size,
		.is64 = is64,
		.directories = OPTIONAL_HEADER + (is64 ? rz_offsetof(Pe64_image_optional_header, DataDirectory) : rz_offsetof(Pe32_image_optional_header, DataDirectory)),
	};
	const size_t header_size = is64 ? sizeof(Pe64_image_optional_header) : sizeof(Pe32_image_optional_header);
	image.sections = OPTIONAL_HEADER + header_size;
	put_text(&image, 0, "MZ");
	put32(&image, rz_offsetof(Pe32_image_dos_header, e_lfanew), NT_HEADERS);
	put_text(&image, NT_HEADERS, "PE");
	const size_t file_header = NT_HEADERS + 4;
	put16(&image, file_header + rz_offsetof(Pe32_image_file_header, Machine), is64 ? PE_IMAGE_FILE_MACHINE_AMD64 : PE_IMAGE_FILE_MACHINE_I386);
	put16(&image, file_header + rz_offsetof(Pe32_image_file_header, SizeOfOptionalHeader), header_size);
	put16(&image, OPTIONAL_HEADER, is64 ? PE_IMAGE_FILE_TYPE_PE32PLUS : PE_IMAGE_FILE_TYPE_PE32);
	PUT_OPTIONAL(&image, put_pointer, ImageBase, IMAGE_BASE);
	PUT_OPTIONAL(&image, put32, SectionAlignment, 0x1000);
	PUT_OPTIONAL(&image, put32, FileAlignment, 0x200);
	PUT_OPTIONAL(&image, put32, SizeOfHeaders, DATA);
	PUT_OPTIONAL(&image, put32, AddressOfEntryPoint, DATA_RVA);
	PUT_OPTIONAL(&image, put32, NumberOfRvaAndSizes, PE_IMAGE_DIRECTORY_ENTRIES);
	put_section(&image, 0, ".text", DATA_RVA, size - DATA, DATA, size - DATA);
	return image;
}

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf, bool is64) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = is64 ? "pe64" : "pe";
	opt.filename = "image.exe";
	return rz_bin_open_buf(bin, buf, &opt);
}

/** \brief Open the image and release its data. */
static RzBinFile *open_image(RzBin *bin, Image *image) {
	RzBuffer *buf = rz_buf_new_with_pointers(image->data, image->size, true);
	RzBinFile *bf = open_buffer(bin, buf, image->is64);
	rz_buf_free(buf);
	return bf;
}

#define OBJECT(bf, is64, field) \
	((is64) ? ((struct Pe64_rz_bin_pe_obj_t *)(bf)->o->bin_obj)->field : ((struct Pe32_rz_bin_pe_obj_t *)(bf)->o->bin_obj)->field)

static bool test_headers(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->plugin->name, is64 ? "pe64" : "pe", "plugin");
	mu_assert_streq(bf->o->info->bclass, is64 ? "PE32+" : "PE32", "class");
	mu_assert_streq(bf->o->info->arch, "x86", "arch");
	mu_assert_eq(bf->o->info->bits, is64 ? 64 : 32, "bits");
	mu_assert_streq(bf->o->info->default_cc, is64 ? "ms" : "cdecl", "calling convention");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, DATA, "entry in the file");
	mu_assert_eq(entry->vaddr, IMAGE_BASE + DATA_RVA, "entry in memory");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, ".text", "name of the section");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions of the section");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	mu_assert_false(bf->o->info->has_canary, "no canary without a load configuration");
	rz_bin_free(bin);
	mu_end;
}

/** A number of the headers is missing in a sparse buffer, there are bytes before and behind it. */
static bool test_gap_in_headers(bool is64) {
	const size_t gaps[] = {
		0,
		rz_offsetof(Pe32_image_dos_header, e_lfarlc),
		NT_HEADERS + 4 + rz_offsetof(Pe32_image_file_header, TimeDateStamp),
	};
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(gaps); i++) {
		const size_t next = gaps[i] ? gaps[i] + sizeof(ut32) : 0;
		RzBuffer *buf = rz_buf_new_sparse(0);
		mu_assert_eq(rz_buf_write_at(buf, 0, image.data, gaps[i]), gaps[i], "bytes before the gap");
		mu_assert_eq(rz_buf_write_at(buf, next, image.data + next, FILE_SIZE - next), FILE_SIZE - next, "bytes behind the gap");
		RzBinFile *bf = open_buffer(bin, buf, is64);
		mu_assert_eq(bf != NULL, !gaps[i], "opened");
		rz_buf_free(buf);
	}
	free(image.data);
	rz_bin_free(bin);
	mu_end;
}

static bool test_canary(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t config = DATA + 0x100;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, rva_of(config), 0x100);
	put_pointer(&image, config + (is64 ? rz_offsetof(Pe64_image_load_config_directory, SecurityCookie) : rz_offsetof(Pe32_image_load_config_directory, SecurityCookie)), IMAGE_BASE + DATA_RVA);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(bf->o->info->has_canary, "canary");
	rz_bin_free(bin);
	mu_end;
}

/** The end of a section can be the end of the address space of 32 bits, and the size can use the highest bit. */
static bool test_section_at_end_of_address_space(bool is64) {
	const struct {
		ut32 rva, vsize, entry;
	} cases[] = {
		{ 0xfffff000, 0x1000, 0xfffff010 },
		{ 0x1000, 0x80000000, 0x1010 },
		{ 0x1000, 0xfffff000, 0x1010 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzBin *bin = rz_bin_new();
		Image image = new_image(is64, FILE_SIZE);
		put_section(&image, 0, ".text", cases[i].rva, cases[i].vsize, DATA, FILE_SIZE - DATA);
		PUT_OPTIONAL(&image, put32, AddressOfEntryPoint, cases[i].entry);
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
		mu_assert_eq(entry->paddr, DATA + 0x10, "entry in the file");
		rz_bin_free(bin);
	}
	mu_end;
}

/** A name in a symbol table that cannot be there does not remove the section. */
static bool test_section_with_unreadable_name(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	put_section(&image, 0, "/4", DATA_RVA, 0x200, DATA, 0x200);
	put_section(&image, 1, ".text", 0x2000, 0x200, DATA + 0x200, 0x200);
	put32(&image, NT_HEADERS + 4 + rz_offsetof(Pe32_image_file_header, NumberOfSymbols), 0x7fffffff);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_streq(section->name, ".text", "second section");
	rz_bin_free(bin);
	mu_end;
}

static bool test_imports(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t directory = DATA + 0x100;
	const size_t thunks = DATA + 0x200;
	const size_t names = DATA + 0x300;
	put32(&image, directory, rva_of(thunks));
	put32(&image, directory + 12, rva_of(names));
	put32(&image, directory + 16, rva_of(thunks));
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_IMPORT, rva_of(directory), 40);
	const size_t second = put_pointer(&image, thunks, rva_of(names + 0x20));
	put_pointer(&image, second, (is64 ? 0x8000000000000000ULL : 0x80000000ULL) | 7);
	put_text(&image, names, "Some.dll");
	put_text(&image, names + 0x22, "Function");

	const size_t delayed = DATA + 0x400;
	put32(&image, delayed, 1);
	put32(&image, delayed + 4, rva_of(names + 0x40));
	put32(&image, delayed + 12, rva_of(thunks + 0x40));
	put32(&image, delayed + 16, rva_of(thunks + 0x40));
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, rva_of(delayed), 64);
	put_text(&image, names + 0x40, "Late.dll");
	put_pointer(&image, thunks + 0x40, rva_of(names + 0x60));
	put_text(&image, names + 0x62, "Later");

	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->imports), 3, "imports");
	RzBinImport *import = rz_pvector_at(bf->o->imports, 0);
	mu_assert_streq(import->name, "Function", "name of the first import");
	mu_assert_streq(import->libname, "Some.dll", "library of the first import");
	import = rz_pvector_at(bf->o->imports, 1);
	mu_assert_streq(import->name, "Ordinal_7", "name of the second import");
	mu_assert_eq(import->ordinal, 7, "ordinal of the second import");
	import = rz_pvector_at(bf->o->imports, 2);
	mu_assert_streq(import->name, "Later", "name of the delayed import");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 2, "libraries");
	mu_assert_notnull(OBJECT(bf, is64, import_directory), "import directory");
	mu_assert_eq(OBJECT(bf, is64, import_directory)->Name, rva_of(names), "name in the import directory");
	mu_assert_notnull(OBJECT(bf, is64, delay_import_directory), "delay import directory");
	mu_assert_eq(OBJECT(bf, is64, delay_import_directory)->Name, rva_of(names + 0x40), "name in the delay import directory");
	rz_bin_free(bin);
	mu_end;
}

/** Many directories which use the same long table do not multiply the imports without limit. */
static bool test_imports_with_shared_table(bool is64) {
	const size_t size = KIB(128);
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, size);
	const size_t pointer_size = is64 ? sizeof(ut64) : sizeof(ut32);
	const size_t directories = 1000;
	const size_t directory = DATA + 0x100;
	const size_t name = directory + (directories + 1) * sizeof(Pe32_image_import_directory);
	const size_t thunks = name + 0x20;
	for (size_t i = 0; i < directories; i++) {
		const size_t offset = directory + i * sizeof(Pe32_image_import_directory);
		put32(&image, offset, rva_of(thunks));
		put32(&image, offset + 12, rva_of(name));
		put32(&image, offset + 16, rva_of(thunks));
	}
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_IMPORT, rva_of(directory), (directories + 1) * sizeof(Pe32_image_import_directory));
	put_text(&image, name, "a.dll");
	put_text(&image, name + 0x12, "f");
	for (size_t offset = thunks; offset < size - pointer_size; offset += pointer_size) {
		put_pointer(&image, offset, rva_of(name + 0x10));
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(rz_pvector_len(bf->o->imports) >= (size - thunks) / pointer_size - 1, "all imports of the first table");
	mu_assert_true(rz_pvector_len(bf->o->imports) <= size / pointer_size, "not more imports than fit into the file");
	rz_bin_free(bin);
	mu_end;
}

typedef struct exports_t {
	size_t functions, names, ordinals;
} Exports;

static Exports put_exports(Image *image, ut32 functions, ut32 names, ut32 size) {
	const size_t directory = DATA + 0x100;
	const Exports exports = {
		.functions = DATA + 0x200,
		.names = DATA + 0x200 + functions * 4,
		.ordinals = DATA + 0x200 + functions * 4 + names * 4,
	};
	put_text(image, directory + 0x40, "own.dll");
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, Name), rva_of(directory + 0x40));
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, Base), 5);
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, NumberOfFunctions), functions);
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, NumberOfNames), names);
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, AddressOfFunctions), rva_of(exports.functions));
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, AddressOfNames), rva_of(exports.names));
	put32(image, directory + rz_offsetof(Pe32_image_export_directory, AddressOfOrdinals), rva_of(exports.ordinals));
	put_directory(image, PE_IMAGE_DIRECTORY_ENTRY_EXPORT, rva_of(directory), size);
	return exports;
}

static bool check_exports(bool is64, ut32 directory_size) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const Exports exports = put_exports(&image, 3, 2, directory_size);
	const size_t strings = DATA + 0x280;
	put32(&image, exports.functions, DATA_RVA + 0x10);
	put32(&image, exports.functions + 4, DATA_RVA + 0x20);
	put32(&image, exports.functions + 8, rva_of(strings + 0x40));
	put32(&image, exports.names, rva_of(strings));
	put32(&image, exports.names + 4, rva_of(strings + 0x20));
	put16(&image, exports.ordinals, 2);
	put16(&image, exports.ordinals + 2, 0);
	put_text(&image, strings, "forwarded");
	put_text(&image, strings + 0x20, "named");
	put_text(&image, strings + 0x40, "other.target");
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "named", "name of the first export");
	mu_assert_streq(symbol->libname, "own.dll", "library of the first export");
	mu_assert_eq(symbol->ordinal, 5, "ordinal of the first export");
	mu_assert_eq(symbol->paddr, DATA + 0x10, "address of the first export");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "Ordinal_6", "name of the second export");
	mu_assert_eq(symbol->ordinal, 6, "ordinal of the second export");
	mu_assert_streq(symbol->forwarder, "NONE", "forwarder of the second export");
	symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "forwarded", "name of the third export");
	mu_assert_streq(symbol->forwarder, "other.target", "forwarder of the third export");
	rz_bin_free(bin);
	return true;
}

static bool test_exports(bool is64) {
	mu_assert_true(check_exports(is64, 0x200), "exports");
	// the end of the directory wraps to a smaller address
	mu_assert_true(check_exports(is64, 0xffffff80), "exports with a huge directory");
	mu_end;
}

/** The time does not depend on the product of the numbers of functions and names. */
static bool test_exports_with_many_names(bool is64) {
	const ut32 functions = 0xfff0;
	const ut32 names = 1000000;
	const size_t size = DATA + 0x200 + functions * 4 + names * 6;
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, size);
	const Exports exports = put_exports(&image, functions, names, 0x40);
	memset(image.data + exports.ordinals, 0xff, names * 2);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), functions, "symbols");
	rz_bin_free(bin);
	mu_end;
}

/** Each export has its own ordinal if none of them has a name. */
static bool test_exports_without_names(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const Exports exports = put_exports(&image, 3, 0, 0x40);
	for (size_t i = 0; i < 3; i++) {
		put32(&image, exports.functions + i * 4, DATA_RVA + i);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "Ordinal_7", "name of the last export");
	mu_assert_eq(symbol->ordinal, 7, "ordinal of the last export");
	rz_bin_free(bin);
	mu_end;
}

static void put_coff_symbol(Image *image, size_t offset, ut32 value) {
	put32(image, offset + 8, value);
	put16(image, offset + 12, 1); // number of the section
	put16(image, offset + 14, 0x20); // function
}

/** Functions of the COFF symbol table. Only the addresses of PE32 wrap at 32 bits. */
static bool test_coff_symbols(bool is64) {
	const size_t table = DATA + 0x100;
	const size_t strings = table + 2 * COFF_SYMBOL_SIZE;
	const size_t file_header = NT_HEADERS + 4;
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	put32(&image, file_header + rz_offsetof(Pe32_image_file_header, PointerToSymbolTable), table);
	put32(&image, file_header + rz_offsetof(Pe32_image_file_header, NumberOfSymbols), 2);
	put_text(&image, table, "near");
	put_coff_symbol(&image, table, 0x10);
	put32(&image, table + COFF_SYMBOL_SIZE + 4, 4); // offset of the name
	put_coff_symbol(&image, table + COFF_SYMBOL_SIZE, 0xfffff800);
	put_text(&image, strings + 4, "function_with_long_name");
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 2, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "near", "name of the first symbol");
	mu_assert_eq(symbol->vaddr, IMAGE_BASE + DATA_RVA + 0x10, "address of the first symbol");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "function_with_long_name", "name of the second symbol");
	mu_assert_eq(symbol->vaddr, IMAGE_BASE + (is64 ? 0x100000800 : 0x800), "address of the second symbol");
	rz_bin_free(bin);
	mu_end;
}

#if __UNIX__
static ut64 peak_memory(void) {
	struct rusage usage;
	getrusage(RUSAGE_SELF, &usage);
	return usage.ru_maxrss;
}

/** Sizes that exceed the file are rejected before memory is reserved and filled. */
static bool test_huge_sizes(bool is64) {
	const ut64 before = peak_memory();
	{
		RzBin *bin = rz_bin_new();
		Image image = new_image(is64, FILE_SIZE);
		put_exports(&image, 1, 0, 0x40);
		put32(&image, DATA + 0x100 + rz_offsetof(Pe32_image_export_directory, NumberOfNames), 0x30000000);
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		mu_assert_eq(rz_pvector_len(bf->o->symbols), 0, "no exports");
		rz_bin_free(bin);
	}
	{
		RzBin *bin = rz_bin_new();
		// the end of the certificate wraps to a smaller address
		Image image = new_image(is64, FILE_SIZE);
		put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_SECURITY, DATA, 0x100);
		put32(&image, DATA, 0xfffffff8);
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		rz_bin_free(bin);
	}
	mu_assert_true(peak_memory() - before < KIB(512), "memory is not filled");
	mu_end;
}
#endif

static bool test_resources(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t root = DATA + 0x100;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_RESOURCE, rva_of(root), 0x200);
	put16(&image, root + 14, 1); // one entry with an ID
	put32(&image, root + 16, 10); // RCDATA
	put32(&image, root + 20, 0x80000020);
	put16(&image, root + 0x20 + 12, 1); // one entry with a name
	put32(&image, root + 0x20 + 16, 0x80000080);
	put32(&image, root + 0x20 + 20, 0x80000040);
	put16(&image, root + 0x40 + 14, 1);
	put32(&image, root + 0x40 + 16, 0x409);
	put32(&image, root + 0x40 + 20, 0x60);
	put32(&image, root + 0x60, DATA_RVA + 0x20);
	put32(&image, root + 0x64, 0x30);
	put16(&image, root + 0x80, 3);
	put16(&image, root + 0x82, 'a');
	put16(&image, root + 0x84, 'b');
	put16(&image, root + 0x86, 'c');
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 1, "resources");
	RzBinResource *resource = rz_pvector_at(bf->o->resources, 0);
	mu_assert_streq(resource->name, "abc", "name");
	mu_assert_streq(resource->type, "RCDATA", "type");
	mu_assert_streq(resource->language, "LANG_ENGLISH", "language");
	mu_assert_eq(resource->paddr, DATA + 0x20, "address in the file");
	mu_assert_eq(resource->vaddr, IMAGE_BASE + DATA_RVA + 0x20, "address in memory");
	mu_assert_eq(resource->size, 0x30, "size");
	rz_bin_free(bin);
	mu_end;
}

/** A directory after the end of the file has no entries. */
static bool test_resources_with_unreadable_directory(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t root = DATA + 0x100;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_RESOURCE, rva_of(root), 0x200);
	put16(&image, root + 14, 2);
	put32(&image, root + 16, 1);
	put32(&image, root + 20, 0x80000000 | (FILE_SIZE - root - 4));
	put32(&image, root + 24, 10);
	put32(&image, root + 28, 0x80000040);
	put16(&image, root + 0x40 + 14, 2);
	put32(&image, root + 0x40 + 20, 0x80000000 | (FILE_SIZE - root - 4));
	put32(&image, root + 0x40 + 24, 7);
	put32(&image, root + 0x40 + 28, 0x60);
	put32(&image, root + 0x60, DATA_RVA);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 1, "resources");
	const RzBinResource *resource = rz_pvector_at(bf->o->resources, 0);
	mu_assert_streq(resource->type, "RCDATA", "type");
	mu_assert_streq(resource->language, "LANG_GERMAN", "language");
	rz_bin_free(bin);
	mu_end;
}

/** Directories in directories do not exhaust the stack. */
static bool test_resources_with_deep_nesting(bool is64) {
	const size_t size = KIB(8 * 1024);
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, size);
	const size_t root = DATA + 0x100;
	const size_t step = 24;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_RESOURCE, rva_of(root), size - root);
	for (size_t offset = root; offset + step * 2 < size; offset += step) {
		put16(&image, offset + 14, 1);
		put32(&image, offset + 20, 0x80000000 | (offset + step - root));
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 0, "resources");
	rz_bin_free(bin);
	mu_end;
}

static size_t put_utf16(Image *image, size_t offset, const char *text) {
	do {
		put16(image, offset, *text);
		offset += 2;
	} while (*text++);
	return RZ_ROUND(offset, 4);
}

static size_t put_version_header(Image *image, size_t offset, ut16 length, ut16 value_length, const char *key) {
	put16(image, offset, length);
	put16(image, offset + 2, value_length);
	put16(image, offset + 4, 1);
	return put_utf16(image, offset + 6, key);
}

static bool test_version_info(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t root = DATA + 0x100;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_RESOURCE, rva_of(root), 0x200);
	put16(&image, root + 14, 1);
	put32(&image, root + 16, PE_RESOURCE_ENTRY_VERSION);
	put32(&image, root + 20, 0x80000020);
	put16(&image, root + 0x20 + 14, 1);
	put32(&image, root + 0x20 + 16, 1);
	put32(&image, root + 0x20 + 20, 0x40);

	const size_t version = DATA + 0x200;
	size_t offset = put_version_header(&image, version, 0, 52, "VS_VERSION_INFO");
	put32(&image, offset, 0xfeef04bd);
	put32(&image, offset + 8, 0x00010002);
	put32(&image, offset + 40, 7);
	offset += 52;
	const size_t strings = offset;
	offset = put_version_header(&image, strings, 0, 0, "StringFileInfo");
	const size_t table = offset;
	offset = put_version_header(&image, table, 0, 0, "040904b0");
	const size_t string = offset;
	offset = put_version_header(&image, string, 0, 4, "Key");
	offset = put_utf16(&image, offset, "abc");
	put16(&image, string, offset - string);
	// the padding after the key ends after the string, so there is no value
	const size_t empty = offset;
	put_version_header(&image, empty, 6 + 2 * 2, 0x40, "K");
	offset = empty + 12;
	put16(&image, table, offset - table);
	put16(&image, strings, offset - strings);
	const size_t vars = offset;
	offset = put_version_header(&image, vars, 0, 0, "VarFileInfo");
	const size_t var = offset;
	offset = put_version_header(&image, var, 0, 4, "Translation");
	put32(&image, offset, 0x04b00409);
	offset += 4;
	put16(&image, var, offset - var);
	put16(&image, vars, offset - vars);
	put16(&image, version, offset - version);
	put32(&image, root + 0x40, rva_of(version));
	put32(&image, root + 0x44, offset - version);

	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 1, "resources");
	Sdb *kv = OBJECT(bf, is64, kv);
	Sdb *info = sdb_ns_path(kv, "vs_version_info/VS_VERSIONINFO0", 0);
	mu_assert_notnull(info, "version info");
	mu_assert_eq(sdb_num_get(sdb_ns(info, "fixed_file_info", 0), "FileVersionMS"), 0x10002, "version");
	mu_assert_eq(sdb_num_get(sdb_ns(info, "fixed_file_info", 0), "FileSubType"), 7, "subtype");
	mu_assert_eq(sdb_num_get(sdb_ns_path(info, "var_file_info/var0", 0), "0"), 0x04b00409, "translation");
	Sdb *first = sdb_ns_path(info, "string_file_info/stringtable0/string0", 0);
	mu_assert_notnull(first, "first string");
	mu_assert_streq(sdb_const_get(first, "key"), "SwBlAHkAAAA=", "key");
	mu_assert_streq(sdb_const_get(first, "value"), "YQBiAGMAAAA=", "value");
	Sdb *second = sdb_ns_path(info, "string_file_info/stringtable0/string1", 0);
	mu_assert_notnull(second, "second string");
	mu_assert_streq(sdb_const_get(second, "key"), "SwAAAA==", "key of the second string");
	mu_assert_null(sdb_const_get(second, "value"), "no value");
	rz_bin_free(bin);
	mu_end;
}

/** The time does not depend on the product of the number of version resources and their size. */
static bool test_version_info_with_many_resources(bool is64) {
	const size_t count = 2000;
	const size_t version_size = 40;
	const size_t root = DATA + 0x100;
	const size_t version = root + KIB(32);
	const size_t versions = 20000;
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, version + versions * version_size);
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_RESOURCE, rva_of(root), KIB(32));
	put16(&image, root + 14, 1);
	put32(&image, root + 16, PE_RESOURCE_ENTRY_VERSION);
	put32(&image, root + 20, 0x80000040);
	put16(&image, root + 0x40 + 14, count);
	for (size_t i = 0; i < count; i++) {
		put32(&image, root + 0x40 + 16 + i * 8 + 4, 0x20);
	}
	put32(&image, root + 0x20, rva_of(version));
	put32(&image, root + 0x24, versions * version_size);
	for (size_t i = 0; i < versions; i++) {
		put_version_header(&image, version + i * version_size, version_size, 0, "VS_VERSION_INFO");
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->resources), count, "resources");
	mu_assert_notnull(sdb_ns_path(OBJECT(bf, is64, kv), "vs_version_info/VS_VERSIONINFO19999", 0), "last version info");
	rz_bin_free(bin);
	mu_end;
}

static bool test_relocs(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t blocks = DATA + 0x100;
	put32(&image, blocks, 0x1000);
	put32(&image, blocks + 4, 12);
	put16(&image, blocks + 8, 0x3010);
	put16(&image, blocks + 10, 0x3020);
	// a block without entries
	put32(&image, blocks + 12, 0x2000);
	put32(&image, blocks + 16, 8);
	put32(&image, blocks + 20, 0x3000);
	put32(&image, blocks + 24, 10);
	put16(&image, blocks + 28, 0x3030);
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_BASERELOC, rva_of(blocks), 30);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	const RzVector *relocs = OBJECT(bf, is64, relocs);
	mu_assert_notnull(relocs, "relocs");
	mu_assert_eq(rz_vector_len(relocs), 3, "number of relocs");
	const RzBinPeRelocEnt *entry = rz_vector_index_ptr(relocs, 1);
	mu_assert_eq(entry->raw_val, 0x3020, "second reloc");
	mu_assert_eq(entry->page_rva, 0x1000, "page of the second reloc");
	entry = rz_vector_index_ptr(relocs, 2);
	mu_assert_eq(entry->raw_val, 0x3030, "third reloc");
	mu_assert_eq(entry->page_rva, 0x3000, "page of the third reloc");
	rz_bin_free(bin);
	mu_end;
}

/** The headers are not parsed as relocs if the directory is missing. */
static bool test_no_relocs(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	const RzVector *relocs = OBJECT(bf, is64, relocs);
	mu_assert_true(!relocs || !rz_vector_len(relocs), "no relocs");
	rz_bin_free(bin);
	mu_end;
}

/** A CodeView record can be the last thing in a file. */
static bool test_debug_info_at_end_of_file(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t entry = DATA + 0x100;
	const size_t record_size = 24 + sizeof("a.pdb");
	const size_t record = FILE_SIZE - record_size;
	put32(&image, entry + rz_offsetof(Pe32_image_debug_directory_entry, Type), IMAGE_DEBUG_TYPE_CODEVIEW);
	put32(&image, entry + rz_offsetof(Pe32_image_debug_directory_entry, SizeOfData), record_size);
	put32(&image, entry + rz_offsetof(Pe32_image_debug_directory_entry, PointerToRawData), record);
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_DEBUG, rva_of(entry), sizeof(Pe32_image_debug_directory_entry));
	put_text(&image, record, "RSDS");
	put32(&image, record + 4, 0x11223344);
	put32(&image, record + 20, 1);
	put_text(&image, record + 24, "a.pdb");
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->guid, "112233440000000000000000000000001", "GUID");
	mu_assert_streq(bf->o->info->debug_file_name, "a.pdb", "file name");
	rz_bin_free(bin);
	mu_end;
}

/** The members of 64 bits are followed by the right addresses, and large values are complete. */
static bool test_fields(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	if (is64) {
		PUT_OPTIONAL(&image, put_pointer, ImageBase, 0x7fff123456780000ULL);
	}
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_DEBUG, DATA_RVA, 1);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	void **it;
	size_t found = 0;
	const ut64 start = OBJECT(bf, is64, rich_header_offset);
	mu_assert_eq(start, NT_HEADERS, "first field");
	rz_pvector_foreach (bf->o->fields, it) {
		const RzBinField *field = *it;
		if (!strcmp(field->name, "ImageBase")) {
			mu_assert_streq(field->comment, is64 ? "0x7fff123456780000" : "0x00400000", "value of ImageBase");
			mu_assert_eq(field->size, is64 ? 8 : 4, "size of ImageBase");
			found++;
		} else if (!strcmp(field->name, "SectionAlignment")) {
			mu_assert_eq(field->paddr, OPTIONAL_HEADER + rz_offsetof(Pe32_image_optional_header, SectionAlignment), "address of SectionAlignment");
			found++;
		} else if (!strcmp(field->name, "IMAGE_DIRECTORY_ENTRY_DEBUG")) {
			mu_assert_eq(field->paddr, image.directories + PE_IMAGE_DIRECTORY_ENTRY_DEBUG * 8, "address of the directory");
			found++;
		}
	}
	mu_assert_eq(found, 3, "fields");
	rz_bin_free(bin);
	mu_end;
}

/** A section of data can claim to be much larger than the file. */
static bool test_huge_data_sections(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	for (size_t i = 0; i < 4; i++) {
		put_section(&image, i, ".data", DATA_RVA, 0x1000, DATA, 0xfffffe00);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	rz_bin_free(bin);
	mu_end;
}

static bool test_go_pclntab(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	put_section(&image, 0, ".rdata", DATA_RVA, FILE_SIZE - DATA, DATA, FILE_SIZE - DATA);
	put32(&image, DATA + 0x108, 0xfffffff1);
	image.data[DATA + 0x108 + 6] = 1;
	image.data[DATA + 0x108 + 7] = is64 ? 8 : 4;
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 1, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "gopclntab", "name");
	mu_assert_eq(symbol->paddr, DATA + 0x108, "address in the file");
	mu_assert_eq(symbol->vaddr, IMAGE_BASE + DATA_RVA + 0x108, "address in memory");
	mu_assert_eq(symbol->size, FILE_SIZE - DATA - 0x108, "size");
	rz_bin_free(bin);
	mu_end;
}

static void put_runtime_function(Image *image, size_t offset, ut32 begin, ut32 end, ut32 unwind) {
	put32(image, offset, begin);
	put32(image, offset + 4, end);
	put32(image, offset + 8, unwind);
}

static bool test_trycatch(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(true, FILE_SIZE);
	const size_t functions = DATA + 0x200;
	const size_t unwind = DATA + 0x400;
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION, rva_of(functions), 12);
	put_runtime_function(&image, functions, DATA_RVA, DATA_RVA + 0x100, rva_of(unwind));
	image.data[unwind] = 1 | PE64_UNW_FLAG_EHANDLER << 3;
	put32(&image, unwind + 8, 1); // number of scopes
	put_runtime_function(&image, unwind + 12, DATA_RVA + 0x10, DATA_RVA + 0x20, 1);
	put32(&image, unwind + 24, DATA_RVA + 0x30);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	RzPVector *blocks = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(blocks, "vector");
	mu_assert_eq(rz_pvector_len(blocks), 1, "blocks");
	const RzBinTrycatch *block = rz_pvector_at(blocks, 0);
	const ut64 base = bf->o->opts.baseaddr;
	mu_assert_eq(block->source, base + DATA_RVA, "function");
	mu_assert_eq(block->from, base + DATA_RVA + 0x10, "start");
	mu_assert_eq(block->to, base + DATA_RVA + 0x20, "end");
	mu_assert_eq(block->handler, base + DATA_RVA + 0x30, "handler");
	mu_assert_eq(block->filter, 0, "filter");
	rz_bin_free(bin);
	mu_end;
}

/** Unwind data can refer to itself. */
static bool test_trycatch_with_cycles(void) {
	const size_t functions = DATA + 0x200;
	const size_t unwind = DATA + 0x400;
	for (int kind = 0; kind < 2; kind++) {
		RzBin *bin = rz_bin_new();
		Image image = new_image(true, FILE_SIZE);
		put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION, rva_of(functions), 12);
		if (kind == 0) {
			put_runtime_function(&image, functions, DATA_RVA, DATA_RVA + 0x100, rva_of(functions) | 1);
		} else {
			put_runtime_function(&image, functions, DATA_RVA, DATA_RVA + 0x100, rva_of(unwind));
			image.data[unwind] = 1 | PE64_UNW_FLAG_CHAININFO << 3;
			put_runtime_function(&image, unwind + 4, DATA_RVA, DATA_RVA + 0x100, rva_of(unwind));
		}
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		RzPVector *blocks = rz_bin_file_get_trycatch(bf);
		mu_assert_true(!blocks || rz_pvector_empty(blocks), "no blocks");
		rz_bin_free(bin);
	}
	mu_end;
}

/** A function whose unwind data belongs to an address in no section has no blocks. */
static bool test_trycatch_with_broken_chain(void) {
	const size_t functions = DATA + 0x200;
	const size_t unwind = DATA + 0x400;
	RzBin *bin = rz_bin_new();
	Image image = new_image(true, FILE_SIZE);
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION, rva_of(functions), 12);
	put_runtime_function(&image, functions, DATA_RVA, DATA_RVA + 0x100, rva_of(unwind));
	image.data[unwind] = 1 | (PE64_UNW_FLAG_CHAININFO | PE64_UNW_FLAG_EHANDLER) << 3;
	put_runtime_function(&image, unwind + 4, DATA_RVA, DATA_RVA + 0x100, 0x7ffffff0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	RzPVector *blocks = rz_bin_file_get_trycatch(bf);
	mu_assert_true(!blocks || rz_pvector_empty(blocks), "no blocks");
	rz_bin_free(bin);
	mu_end;
}

/** Many functions which use the same scopes do not multiply the blocks without limit. */
static bool test_trycatch_with_shared_scopes(void) {
	const size_t size = KIB(64);
	RzBin *bin = rz_bin_new();
	Image image = new_image(true, size);
	const size_t functions = DATA + 0x200;
	const size_t count = 2000;
	const size_t unwind = DATA + KIB(32);
	const size_t scopes = (size - unwind - 12) / sizeof(PE64_SCOPE_RECORD);
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION, rva_of(functions), count * 12);
	for (size_t i = 0; i < count; i++) {
		put_runtime_function(&image, functions + i * 12, DATA_RVA, DATA_RVA + 0x100, rva_of(unwind));
	}
	image.data[unwind] = 1 | PE64_UNW_FLAG_EHANDLER << 3;
	put32(&image, unwind + 8, scopes);
	for (size_t i = 0; i < scopes; i++) {
		const size_t offset = unwind + 12 + i * sizeof(PE64_SCOPE_RECORD);
		put_runtime_function(&image, offset, DATA_RVA + 0x10, DATA_RVA + 0x20, 1);
		put32(&image, offset + 12, DATA_RVA + 0x30);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	RzPVector *blocks = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(blocks, "vector");
	mu_assert_true(rz_pvector_len(blocks) >= scopes - 1, "all blocks of the first function");
	mu_assert_true(rz_pvector_len(blocks) <= size / sizeof(PE64_SCOPE_RECORD), "not more blocks than fit into the file");
	rz_bin_free(bin);
	mu_end;
}

static bool test_tls_callbacks(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const size_t directory = DATA + 0x100;
	const size_t callbacks = DATA + 0x200;
	const size_t pointer_size = is64 ? sizeof(ut64) : sizeof(ut32);
	put_pointer(&image, directory + 3 * pointer_size, IMAGE_BASE + rva_of(callbacks));
	put_directory(&image, PE_IMAGE_DIRECTORY_ENTRY_TLS, rva_of(directory), 0x18);
	const size_t second = put_pointer(&image, callbacks, IMAGE_BASE + DATA_RVA + 0x10);
	put_pointer(&image, second, IMAGE_BASE + DATA_RVA + 0x20);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 3, "entries");
	const RzBinAddr *entry = rz_pvector_at(bf->o->entries, 2);
	mu_assert_eq(entry->type, RZ_BIN_ENTRY_TYPE_TLS, "type");
	mu_assert_eq(entry->paddr, DATA + 0x20, "address in the file");
	mu_assert_eq(entry->vaddr, IMAGE_BASE + DATA_RVA + 0x20, "address in memory");
	mu_assert_eq(entry->hpaddr, second, "address of the pointer");
	rz_bin_free(bin);
	mu_end;
}

#define STRINGS_NAMES "\0Module\0A\0Empty\0B\0m1\0m2\0m3"

/** \brief Write .NET metadata with the types <Module>, A, Empty and B, and with 3 methods. */
static void put_dotnet(Image *image, bool with_method_pointers) {
	const size_t header = DATA + 0x100;
	const size_t metadata = DATA + 0x200;
	const size_t strings = metadata + 0x100;
	const size_t tables = metadata + 0x200;
	put_directory(image, PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, rva_of(header), sizeof(Pe_image_clr_header));
	put32(image, header, sizeof(Pe_image_clr_header));
	put32(image, header + 8, rva_of(metadata));
	put32(image, header + 12, 0x400);
	put_text(image, metadata, "BSJB");
	put32(image, metadata + 12, 4);
	put_text(image, metadata + 16, "v4");
	put16(image, metadata + 22, 3);
	size_t offset = metadata + 24;
	put32(image, offset, strings - metadata);
	put32(image, offset + 4, sizeof(STRINGS_NAMES));
	put_text(image, offset + 8, "#Strings");
	offset += 8 + 12;
	put32(image, offset, 0x180);
	put32(image, offset + 4, 0x10);
	put_text(image, offset + 8, "#Blob");
	offset += 8 + 8;
	put32(image, offset, tables - metadata);
	put32(image, offset + 4, 0x200);
	put_text(image, offset + 8, "#~");
	memcpy(image->data + strings, STRINGS_NAMES, sizeof(STRINGS_NAMES));

	ut64 valid = 1ull << BIT_TYPEDEF | 1ull << BIT_METHODDEF;
	if (with_method_pointers) {
		valid |= 1ull << BIT_METHODDEFPTR;
	}
	put64(image, tables + 8, valid);
	offset = tables + 24;
	put32(image, offset, 4);
	offset += 4;
	if (with_method_pointers) {
		put32(image, offset, 5);
		offset += 4;
	}
	put32(image, offset, 3);
	offset += 4;
	const ut16 types[][2] = { { 1, 1 }, { 8, 1 }, { 10, 3 }, { 16, 3 } }; // name, first method
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		put16(image, offset + 4, types[i][0]);
		put16(image, offset + 12, types[i][1]);
		offset += 14;
	}
	if (with_method_pointers) {
		offset += 5 * 2;
	}
	for (size_t i = 0; i < 3; i++) {
		put32(image, offset, DATA_RVA + 0x10 * (i + 1));
		put16(image, offset + 8, 18 + 3 * i);
		image->data[DATA + 0x10 * (i + 1)] = 4 << 2 | 2; // tiny header of a method with 4 bytes
		offset += 14;
	}
}

static bool check_dotnet_methods(RzBinFile *bf, ut64 paddr) {
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "methods");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "A::m1", "first method");
	mu_assert_eq(symbol->paddr, paddr + 0x11, "code of the first method");
	mu_assert_eq(symbol->size, 4, "size of the first method");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "A::m2", "second method");
	// the type before it has no methods
	symbol = rz_pvector_at(bf->o->symbols, 2);
	mu_assert_streq(symbol->name, "B::m3", "third method");
	return true;
}

static bool test_dotnet_methods(bool is64) {
	for (int with_method_pointers = 0; with_method_pointers < 2; with_method_pointers++) {
		RzBin *bin = rz_bin_new();
		Image image = new_image(is64, FILE_SIZE);
		put_dotnet(&image, with_method_pointers);
		RzBinFile *bf = open_image(bin, &image);
		mu_assert_notnull(bf, "opened");
		mu_assert_true(check_dotnet_methods(bf, DATA), "methods");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 2), IMAGE_BASE + DATA_RVA + 0x21, "address of a method");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 0), UT64_MAX, "no method");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 4), UT64_MAX, "no method");
		rz_bin_free(bin);
	}
	mu_end;
}

/** Many methods can refer to the same long name. */
static bool test_dotnet_with_long_name(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, KIB(128));
	put_dotnet(&image, false);
	const size_t strings = DATA + 0x1000;
	put32(&image, DATA + 0x200 + 24, strings - (DATA + 0x200));
	put32(&image, DATA + 0x200 + 28, KIB(100));
	memset(image.data + strings, 'x', KIB(100) - 1);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 3, "methods");
	const RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_true(strlen(symbol->name) < KIB(4), "length of the name");
	rz_bin_free(bin);
	mu_end;
}

/** Offsets do not have to fit into 31 bits. */
static bool test_data_after_2_gib(bool is64) {
	RzBin *bin = rz_bin_new();
	Image image = new_image(is64, FILE_SIZE);
	const ut32 data = 0x90000000;
	const ut32 data_size = FILE_SIZE - DATA;
	put_section(&image, 0, ".text", DATA_RVA, data_size, data, data_size);
	put_dotnet(&image, false);
	RzBuffer *buf = rz_buf_new_sparse(0);
	rz_buf_write_at(buf, 0, image.data, DATA);
	rz_buf_write_at(buf, data, image.data + DATA, data_size);
	rz_buf_write_at(buf, data + data_size + 0x0f, (const ut8 *)"x", 1);
	free(image.data);
	RzBinFile *bf = open_buffer(bin, buf, is64);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "opened");
	Sdb *kv = OBJECT(bf, is64, kv);
	mu_assert_eq(sdb_num_get(kv, "pe_overlay.offset"), data + data_size, "offset of the overlay");
	mu_assert_eq(sdb_num_get(kv, "pe_overlay.size"), 0x10, "size of the overlay");
	mu_assert_true(check_dotnet_methods(bf, data), "methods");
	rz_bin_free(bin);
	mu_end;
}

/** The image of rz_bin_create() can be opened. */
static bool test_create(void) {
	RzBin *bin = rz_bin_new();
	const ut8 code[] = { 0x90, 0x90, 0x90, 0xcc, 0xc3 };
	RzBinArchOptions opt;
	rz_bin_arch_options_init(&opt, "x86", 32);
	RzBuffer *buf = rz_bin_create(bin, "pe", code, sizeof(code), NULL, 0, &opt);
	mu_assert_notnull(buf, "created");
	mu_assert_eq(rz_buf_size(buf), 0x7c + sizeof(code), "size");
	ut8 read[sizeof(code)];
	mu_assert_eq(rz_buf_read_at(buf, 0x7c, read, sizeof(read)), sizeof(read), "code can be read");
	mu_assert_memeq(read, code, sizeof(code), "code");
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	for (int is64 = 0; is64 < 2; is64++) {
		mu_run_test(test_headers, is64);
		mu_run_test(test_gap_in_headers, is64);
		mu_run_test(test_canary, is64);
		mu_run_test(test_section_at_end_of_address_space, is64);
		mu_run_test(test_section_with_unreadable_name, is64);
		mu_run_test(test_imports, is64);
		mu_run_test(test_imports_with_shared_table, is64);
		mu_run_test(test_exports, is64);
		mu_run_test(test_exports_with_many_names, is64);
		mu_run_test(test_exports_without_names, is64);
		mu_run_test(test_coff_symbols, is64);
#if __UNIX__
		mu_run_test(test_huge_sizes, is64);
#endif
		mu_run_test(test_resources, is64);
		mu_run_test(test_resources_with_unreadable_directory, is64);
		mu_run_test(test_resources_with_deep_nesting, is64);
		mu_run_test(test_version_info, is64);
		mu_run_test(test_version_info_with_many_resources, is64);
		mu_run_test(test_relocs, is64);
		mu_run_test(test_no_relocs, is64);
		mu_run_test(test_debug_info_at_end_of_file, is64);
		mu_run_test(test_fields, is64);
		mu_run_test(test_huge_data_sections, is64);
		mu_run_test(test_go_pclntab, is64);
		mu_run_test(test_tls_callbacks, is64);
		mu_run_test(test_dotnet_methods, is64);
		mu_run_test(test_dotnet_with_long_name, is64);
		mu_run_test(test_data_after_2_gib, is64);
	}
	mu_run_test(test_trycatch);
	mu_run_test(test_trycatch_with_cycles);
	mu_run_test(test_trycatch_with_broken_chain);
	mu_run_test(test_trycatch_with_shared_scopes);
	mu_run_test(test_create);
	return tests_passed != tests_run;
}

mu_main(all_tests)
