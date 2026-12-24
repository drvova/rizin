// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#if __UNIX__
#include <sys/resource.h>
#endif
#include "minunit.h"
#include "../../librz/bin/format/mdmp/mdmp_specs.h"
#include "../../librz/bin/format/pe/pe.h"
#include "../../librz/bin/format/pe/pe64.h"

/**
 * \file
 * Small generated minidumps. The header is followed by the directory with
 * space for MAX_STREAMS entries, the streams and the contents of memory.
 */

#define DIRECTORY       sizeof(MiniDmpHeader)
#define DIRECTORY_ENTRY 12
#define MAX_STREAMS     16
#define STREAMS         (DIRECTORY + MAX_STREAMS * DIRECTORY_ENTRY)
#define FILE_SIZE       0x4000

#define SIZE_MODULE      108
#define SIZE_MEMORY      16
#define SIZE_MEMORY_INFO 48

/// Offset of a loaded module in the dump and its size
#define IMAGE      0x2000
#define IMAGE_SIZE 0x1000
#define IMAGE_BASE 0x400000
#define NT_HEADERS 0x80
#define TEXT_RVA   0x400

typedef struct dump_t {
	ut8 *data;
	size_t size;
	size_t end; ///< Offset of the next stream
	ut32 streams;
} Dump;

static void put8(Dump *dump, ut8 value) {
	dump->data[dump->end++] = value;
}

static void put16(Dump *dump, ut16 value) {
	rz_write_le16(dump->data + dump->end, value);
	dump->end += sizeof(value);
}

static void put32(Dump *dump, ut32 value) {
	rz_write_le32(dump->data + dump->end, value);
	dump->end += sizeof(value);
}

static void put64(Dump *dump, ut64 value) {
	rz_write_le64(dump->data + dump->end, value);
	dump->end += sizeof(value);
}

static Dump new_dump(size_t size) {
	Dump dump = { .data = calloc(1, size), .size = size };
	memcpy(dump.data, MDMP_MAGIC, 6);
	rz_write_le32(dump.data + rz_offsetof(MiniDmpHeader, stream_directory_rva), DIRECTORY);
	rz_write_le64(dump.data + rz_offsetof(MiniDmpHeader, flags), MINI_DUMP_WITH_FULL_MEMORY);
	dump.end = STREAMS;
	return dump;
}

/** \brief Add an entry for the stream which will be written at the end. */
static void add_stream(Dump *dump, ut32 type) {
	ut8 *entry = dump->data + DIRECTORY + dump->streams * DIRECTORY_ENTRY;
	rz_write_le32(entry, type);
	rz_write_le32(entry + 4, 4);
	rz_write_le32(entry + 8, dump->end);
	dump->streams++;
	rz_write_le32(dump->data + rz_offsetof(MiniDmpHeader, number_of_streams), dump->streams);
}

static void put_system_info(Dump *dump, ut16 architecture, ut8 product) {
	add_stream(dump, SYSTEM_INFO_STREAM);
	put16(dump, architecture);
	put16(dump, 6);
	put16(dump, 0);
	put8(dump, 4);
	put8(dump, product);
	put32(dump, 10);
	put32(dump, 1);
	put32(dump, 19041);
	put32(dump, 2);
	put32(dump, 0);
	put32(dump, 0);
	put64(dump, 0);
	put64(dump, 0);
}

static void put_module(Dump *dump, ut64 base, ut32 size, ut32 name) {
	put64(dump, base);
	put32(dump, size);
	put32(dump, 0);
	put32(dump, 0);
	put32(dump, name);
	dump->end += SIZE_MODULE - 24;
}

/** \brief Write a name in UTF-16 and return its offset. */
static ut32 put_name(Dump *dump, const char *name) {
	const ut32 offset = dump->end;
	put32(dump, strlen(name) * 2);
	for (; *name; name++) {
		put16(dump, *name);
	}
	return offset;
}

static void put_memory_info(Dump *dump, ut64 base, ut32 protect) {
	put64(dump, base);
	put64(dump, base);
	put32(dump, MINIDUMP_PAGE_READONLY);
	put32(dump, 0);
	put64(dump, 0x1000);
	put32(dump, MDMP_MEM_COMMIT);
	put32(dump, protect);
	put32(dump, MDMP_MEM_IMAGE);
	put32(dump, 0);
}

/** \brief Write a list with one range of memory for each address, all of them have IMAGE_SIZE bytes from IMAGE. */
static void put_memory64_list(Dump *dump, const ut64 *addresses, size_t count) {
	add_stream(dump, MEMORY_64_LIST_STREAM);
	put64(dump, count);
	put64(dump, IMAGE);
	for (size_t i = 0; i < count; i++) {
		put64(dump, addresses[i]);
		put64(dump, IMAGE_SIZE);
	}
}

/** \brief Write an image with one import and one export as it is in memory. */
static void put_image(Dump *dump, bool is64) {
	ut8 *image = dump->data + IMAGE;
	strcpy((char *)image, "MZ");
	rz_write_le32(image + 0x3c, NT_HEADERS);
	strcpy((char *)image + NT_HEADERS, "PE");
	ut8 *header = image + NT_HEADERS + 4;
	const size_t header_size = is64 ? sizeof(Pe64_image_optional_header) : sizeof(Pe32_image_optional_header);
	rz_write_le16(header, is64 ? PE_IMAGE_FILE_MACHINE_AMD64 : PE_IMAGE_FILE_MACHINE_I386);
	rz_write_le16(header + rz_offsetof(Pe32_image_file_header, NumberOfSections), 1);
	rz_write_le16(header + rz_offsetof(Pe32_image_file_header, SizeOfOptionalHeader), header_size);
	ut8 *optional = header + sizeof(Pe32_image_file_header);
	rz_write_le16(optional, is64 ? PE_IMAGE_FILE_TYPE_PE32PLUS : PE_IMAGE_FILE_TYPE_PE32);
	rz_write_le32(optional + rz_offsetof(Pe32_image_optional_header, AddressOfEntryPoint), TEXT_RVA + 0x10);
	ut8 *directories;
	if (is64) {
		rz_write_le64(optional + rz_offsetof(Pe64_image_optional_header, ImageBase), IMAGE_BASE);
		rz_write_le32(optional + rz_offsetof(Pe64_image_optional_header, NumberOfRvaAndSizes), PE_IMAGE_DIRECTORY_ENTRIES);
		directories = optional + rz_offsetof(Pe64_image_optional_header, DataDirectory);
	} else {
		rz_write_le32(optional + rz_offsetof(Pe32_image_optional_header, ImageBase), IMAGE_BASE);
		rz_write_le32(optional + rz_offsetof(Pe32_image_optional_header, NumberOfRvaAndSizes), PE_IMAGE_DIRECTORY_ENTRIES);
		directories = optional + rz_offsetof(Pe32_image_optional_header, DataDirectory);
	}
	ut8 *section = optional + header_size;
	strcpy((char *)section, ".text");
	rz_write_le32(section + rz_offsetof(Pe32_image_section_header, Misc), 0x800);
	rz_write_le32(section + rz_offsetof(Pe32_image_section_header, VirtualAddress), TEXT_RVA);
	rz_write_le32(section + rz_offsetof(Pe32_image_section_header, SizeOfRawData), 0x800);
	// The offset in the file of the module, which is not in the dump
	rz_write_le32(section + rz_offsetof(Pe32_image_section_header, PointerToRawData), 0x200);
	rz_write_le32(section + rz_offsetof(Pe32_image_section_header, Characteristics), PE_IMAGE_SCN_MEM_EXECUTE | PE_IMAGE_SCN_MEM_READ);

	const ut32 imports = 0x500, thunks = 0x540, names = 0x580, exports = 0x600;
	rz_write_le32(directories + PE_IMAGE_DIRECTORY_ENTRY_IMPORT * 8, imports);
	rz_write_le32(directories + PE_IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4, 40);
	rz_write_le32(image + imports, thunks);
	rz_write_le32(image + imports + 12, names);
	rz_write_le32(image + imports + 16, thunks);
	rz_write_le32(image + thunks, names + 0x20);
	strcpy((char *)image + names, "Some.dll");
	strcpy((char *)image + names + 0x22, "Function");

	rz_write_le32(directories + PE_IMAGE_DIRECTORY_ENTRY_EXPORT * 8, exports);
	rz_write_le32(directories + PE_IMAGE_DIRECTORY_ENTRY_EXPORT * 8 + 4, 0x100);
	rz_write_le32(image + exports + 12, exports + 0x80);
	rz_write_le32(image + exports + 16, 1);
	rz_write_le32(image + exports + 20, 1);
	rz_write_le32(image + exports + 24, 1);
	rz_write_le32(image + exports + 28, exports + 0x40);
	rz_write_le32(image + exports + 32, exports + 0x44);
	rz_write_le32(image + exports + 36, exports + 0x48);
	rz_write_le32(image + exports + 0x40, TEXT_RVA + 0x20);
	rz_write_le32(image + exports + 0x44, exports + 0x90);
	strcpy((char *)image + exports + 0x80, "self.dll");
	strcpy((char *)image + exports + 0x90, "Exported");
}

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "mdmp";
	opt.filename = "file.dmp";
	return rz_bin_open_buf(bin, buf, &opt);
}

/** \brief Open the dump and release its data. */
static RzBinFile *open_dump(RzBin *bin, Dump *dump) {
	RzBuffer *buf = rz_buf_new_with_pointers(dump->data, dump->size, true);
	RzBinFile *bf = open_buffer(bin, buf);
	rz_buf_free(buf);
	return bf;
}

static bool test_info(void) {
	const struct {
		ut16 architecture;
		ut8 product;
		const char *arch, *machine, *os;
		int bits;
	} cases[] = {
		{ MDMP_PROCESSOR_ARCHITECTURE_INTEL, MDMP_VER_NT_WORKSTATION, "x86", "i386", "Windows NT Workstation 10.1.19041", 32 },
		{ MDMP_PROCESSOR_ARCHITECTURE_AMD64, MDMP_VER_NT_SERVER, "x86", "AMD64", "Windows NT Server 10.1.19041", 64 },
		{ MDMP_PROCESSOR_ARCHITECTURE_IA64, MDMP_VER_NT_DOMAIN_CONTROLLER, "IA64", "IA64", "Windows NT Server Domain Controller 10.1.19041", 64 },
		{ MDMP_PROCESSOR_ARCHITECTURE_ARM, 0, NULL, "ARM", "Unknown", 0 },
		{ 0x1234, 9, NULL, "Unknown", "Unknown", 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzBin *bin = rz_bin_new();
		Dump dump = new_dump(FILE_SIZE);
		put_system_info(&dump, cases[i].architecture, cases[i].product);
		RzBinFile *bf = open_dump(bin, &dump);
		mu_assert_notnull(bf, "opened");
		RzBinInfo *info = bf->o->info;
		mu_assert_streq(info->rclass, "mdmp", "class");
		mu_assert_streq(info->machine, cases[i].machine, "machine");
		mu_assert_streq(info->os, cases[i].os, "system");
		if (cases[i].arch) {
			mu_assert_streq(info->arch, cases[i].arch, "architecture");
		}
		mu_assert_eq(info->bits, cases[i].bits, "bits");
		mu_assert_streq(sdb_const_get(bf->sdb, "mdmp.flags"), "0x00000002", "flags");
		mu_assert_eq(sdb_num_get(bf->sdb, "mdmp.streams"), 1, "streams");
		Sdb *kv = sdb_ns(bf->sdb, "mdmp_info", 0);
		mu_assert_notnull(kv, "namespace of the plugin");
		mu_assert_eq(sdb_num_get(kv, "mdmp_system_info.offset"), STREAMS, "offset of the stream");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_invalid_headers(void) {
	const struct {
		size_t offset;
		ut32 value;
	} cases[] = {
		{ rz_offsetof(MiniDmpHeader, number_of_streams), 0 },
		{ rz_offsetof(MiniDmpHeader, stream_directory_rva), 4 },
		{ rz_offsetof(MiniDmpHeader, check_sum), 1 },
		// The size of the first stream
		{ DIRECTORY + 4, UT32_MAX },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzBin *bin = rz_bin_new();
		Dump dump = new_dump(FILE_SIZE);
		put_system_info(&dump, 0, 1);
		rz_write_le32(dump.data + cases[i].offset, cases[i].value);
		mu_assert_null(open_dump(bin, &dump), "refused");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_memory(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	add_stream(&dump, MEMORY_LIST_STREAM);
	put32(&dump, 3);
	for (ut32 i = 0; i < 3; i++) {
		put64(&dump, 0x10000 * (i + 1));
		put32(&dump, 0x100 * (i + 1));
		put32(&dump, 0x1000 + 0x400 * i);
	}
	const ut64 addresses[] = { 0x7ff600000000, 0x7ff600002000 };
	put_memory64_list(&dump, addresses, RZ_ARRAY_SIZE(addresses));
	add_stream(&dump, MEMORY_INFO_LIST_STREAM);
	put32(&dump, 16);
	put32(&dump, SIZE_MEMORY_INFO);
	put64(&dump, 5);
	put_memory_info(&dump, 0x10000, MINIDUMP_PAGE_READWRITE);
	put_memory_info(&dump, 0x20000, MINIDUMP_PAGE_EXECUTE_READ);
	put_memory_info(&dump, 0x20000, MINIDUMP_PAGE_NOACCESS);
	put_memory_info(&dump, 0x7ff600000000, MINIDUMP_PAGE_EXECUTE_READWRITE);
	put_memory_info(&dump, 0x7ff600002000, MINIDUMP_PAGE_GUARD);
	const struct {
		ut64 vaddr, paddr, size;
		int perm;
	} expected[] = {
		{ 0x10000, 0x1000, 0x100, RZ_PERM_RW },
		{ 0x20000, 0x1400, 0x200, RZ_PERM_RX },
		{ 0x30000, 0x1800, 0x300, RZ_PERM_R },
		{ 0x7ff600000000, IMAGE, IMAGE_SIZE, RZ_PERM_RWX },
		{ 0x7ff600002000, IMAGE + IMAGE_SIZE, IMAGE_SIZE, 0 },
	};
	RzBinFile *bf = open_dump(bin, &dump);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), RZ_ARRAY_SIZE(expected), "maps");
	mu_assert_eq(rz_pvector_len(bf->o->mem), RZ_ARRAY_SIZE(expected), "ranges of memory");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		RzBinMap *map = rz_pvector_at(bf->o->maps, i);
		mu_assert_eq(map->vaddr, expected[i].vaddr, "address of the map");
		mu_assert_eq(map->paddr, expected[i].paddr, "offset of the map");
		mu_assert_eq(map->psize, expected[i].size, "size of the map");
		mu_assert_eq(map->vsize, expected[i].size, "size of the map in memory");
		mu_assert_eq(map->perm, expected[i].perm, "permissions of the map");
		RzBinMem *mem = rz_pvector_at(bf->o->mem, i);
		mu_assert_eq(mem->addr, expected[i].vaddr, "address of the range");
		mu_assert_eq(mem->size, expected[i].size, "size of the range");
		mu_assert_eq(mem->perms, expected[i].perm, "permissions of the range");
	}
	RzBinMem *mem = rz_pvector_at(bf->o->mem, 0);
	mu_assert_streq(mem->name, "paddr=0x00001000 state=0x00001000 type=0x01000000 allocation_protect=0x00000002 Memory_Section", "description");
	rz_bin_free(bin);
	mu_end;
}

static bool test_module(bool is64) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	const ut64 base = is64 ? 0x7ff600000000 : 0x10000000;
	const ut32 name = put_name(&dump, "C:\\module.dll");
	put_memory64_list(&dump, &base, 1);
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 2);
	put_module(&dump, base, IMAGE_SIZE, name);
	// Lists can have modules twice
	put_module(&dump, base, IMAGE_SIZE, name);
	put_image(&dump, is64);
	RzBinFile *bf = open_dump(bin, &dump);
	mu_assert_notnull(bf, "opened");

	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->hpaddr, IMAGE + NT_HEADERS + 0x28, "offset of the entry in the header");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 1, "libraries");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 0), is64 ? "[0x7ff600000000] - some.dll" : "[0x10000000] - some.dll", "library");
	mu_assert_eq(rz_pvector_len(bf->o->imports), 1, "imports");
	RzBinImport *import = rz_pvector_at(bf->o->imports, 0);
	mu_assert_streq(import->name, "Function", "name of the import");
	mu_assert_streq(import->libname, "Some.dll", "library of the import");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 2, "symbols");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "Exported", "exported symbol");
	mu_assert_eq(symbol->paddr, IMAGE + TEXT_RVA + 0x20, "offset of the exported symbol");
	symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "Function", "imported symbol");
	mu_assert_true(symbol->is_imported, "imported");

	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "both modules and the section");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, "C:\\module.dll", "module");
	mu_assert_eq(section->paddr, IMAGE, "offset of the module");
	mu_assert_eq(section->vaddr, base, "address of the module");
	mu_assert_eq(section->size, IMAGE_SIZE, "size of the module");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_streq(section->name, ".text", "section of the module");
	mu_assert_eq(section->paddr, IMAGE + TEXT_RVA, "offset of the section");
	mu_assert_eq(section->vaddr, base + TEXT_RVA, "address of the section");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions of the section");
	rz_bin_free(bin);
	mu_end;
}

/** The memory of the first module has no data, what is at its offset belongs to the second one. */
static bool test_module_without_data(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	const ut64 bases[] = { 0x10000000, 0x20000000 };
	const ut32 name = put_name(&dump, "a.dll");
	put_memory64_list(&dump, bases, RZ_ARRAY_SIZE(bases));
	rz_write_le64(dump.data + dump.end - 24, 0);
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 2);
	put_module(&dump, bases[0], IMAGE_SIZE, name);
	put_module(&dump, bases[1], IMAGE_SIZE, name);
	put_image(&dump, false);
	RzBinFile *bf = open_dump(bin, &dump);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 3, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 2);
	mu_assert_streq(section->name, ".text", "section of the second module");
	mu_assert_eq(section->vaddr, bases[1] + TEXT_RVA, "address of the section");
	rz_bin_free(bin);
	mu_end;
}

/** All streams, each of them twice. Only the first one of a type counts, as in MiniDumpReadDumpStream(). */
static bool test_repeated_streams(void) {
	RzBin *bin = rz_bin_new();
	const ut32 types[] = {
		THREAD_LIST_STREAM, EXCEPTION_STREAM, THREAD_EX_LIST_STREAM, COMMENT_STREAM_A,
		COMMENT_STREAM_W, HANDLE_DATA_STREAM, FUNCTION_TABLE_STREAM
	};
	const ut32 more_types[] = {
		SYSTEM_INFO_STREAM, UNLOADED_MODULE_LIST_STREAM, MISC_INFO_STREAM, THREAD_INFO_LIST_STREAM,
		HANDLE_OPERATION_LIST_STREAM, TOKEN_STREAM, MEMORY_LIST_STREAM
	};
	for (int more = 0; more < 2; more++) {
		Dump dump = new_dump(0x10000);
		const size_t first = dump.end;
		for (int round = 0; round < 2; round++) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
				add_stream(&dump, more ? more_types[i] : types[i]);
				for (size_t j = 0; j < 0x100; j++) {
					put32(&dump, 2);
				}
			}
		}
		RzBinFile *bf = open_dump(bin, &dump);
		mu_assert_notnull(bf, "opened");
		if (more) {
			mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
			Sdb *kv = sdb_ns(bf->sdb, "mdmp_info", 0);
			mu_assert_eq(sdb_num_get(kv, "mdmp_system_info.offset"), first, "offset of the stream");
		}
	}
	rz_bin_free(bin);
	mu_end;
}

/** Many directory entries which use the same list. */
static bool test_shared_list(void) {
	const size_t streams = 1000, ranges = 1000;
	RzBin *bin = rz_bin_new();
	const ut32 list = DIRECTORY + streams * DIRECTORY_ENTRY;
	Dump dump = new_dump(list + sizeof(ut32) + ranges * SIZE_MEMORY);
	for (size_t i = 0; i < streams; i++) {
		dump.end = list;
		add_stream(&dump, MEMORY_LIST_STREAM);
	}
	rz_write_le32(dump.data + list, ranges);
	RzBinFile *bf = open_dump(bin, &dump);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), ranges, "maps");
	rz_bin_free(bin);
	mu_end;
}

#if __UNIX__
/** \brief The highest amount of memory which this process has used, in KiB. */
static ut64 peak_memory(void) {
	struct rusage usage;
	getrusage(RUSAGE_SELF, &usage);
	return usage.ru_maxrss;
}

/** The headers of an image at the end of the dump, the size of the module and the number of its sections are too large. */
static bool test_truncated_module(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(IMAGE + 0x200);
	const ut64 base = 0x10000000;
	put_memory64_list(&dump, &base, 1);
	const ut32 name = put_name(&dump, "a.dll");
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 1);
	put_module(&dump, base, 0x20000000, name);
	ut8 *image = dump.data + IMAGE;
	strcpy((char *)image, "MZ");
	rz_write_le32(image + 0x3c, NT_HEADERS);
	strcpy((char *)image + NT_HEADERS, "PE");
	rz_write_le16(image + NT_HEADERS + 4 + rz_offsetof(Pe32_image_file_header, NumberOfSections), UT16_MAX);
	rz_write_le16(image + NT_HEADERS + 4 + rz_offsetof(Pe32_image_file_header, SizeOfOptionalHeader), sizeof(Pe32_image_optional_header));
	rz_write_le16(image + NT_HEADERS + 0x18, PE_IMAGE_FILE_TYPE_PE32);
	const ut64 before = peak_memory();
	RzBinFile *bf = open_dump(bin, &dump);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(peak_memory() - before < 256 * 1024, "memory is not filled");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_eq(section->vsize, 0x20000000, "size of the module");
	rz_bin_free(bin);
	mu_end;
}
#endif

static size_t failed_assertions;

static void count_assertions(const char *output, const char *funcname, const char *filename, ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	failed_assertions += strstr(output, "assertion") != NULL;
}

/** A name with less than one character is no reason for a failed assertion. */
static bool test_empty_name(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	const ut32 name = put_name(&dump, "");
	put16(&dump, 0);
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 1);
	put_module(&dump, 0x10000000, 0x1000, name);
	failed_assertions = 0;
	rz_log_add_callback(count_assertions);
	RzBinFile *bf = open_dump(bin, &dump);
	rz_log_del_callback(count_assertions);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(failed_assertions, 0, "no failed assertion");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "sections");
	rz_bin_free(bin);
	mu_end;
}

/** Reads behind the end of a sparse overlay succeed, so the counts are not limited by them. */
static bool test_counts_of_overlay(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	dump.end = FILE_SIZE - 0x40;
	add_stream(&dump, MEMORY_LIST_STREAM);
	put32(&dump, 100000);
	dump.end = FILE_SIZE - 0x20;
	add_stream(&dump, MEMORY_64_LIST_STREAM);
	put64(&dump, 100000);
	put64(&dump, 0);
	RzBuffer *bytes = rz_buf_new_with_pointers(dump.data, dump.size, true);
	RzBuffer *overlay = rz_buf_new_sparse_overlay(bytes, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	RzBinFile *bf = open_buffer(bin, overlay);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 5, "only the ranges before the end of the file");
	rz_buf_free(overlay);
	rz_buf_free(bytes);
	rz_bin_free(bin);
	mu_end;
}

static size_t export_errors;

static void count_export_errors(const char *output, const char *funcname, const char *filename, ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	export_errors += strstr(output, "read (export directory)") != NULL;
}

/** The export directory of the module is behind the end of its image, where nothing can be read. */
static bool test_exports_behind_image(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	const ut64 base = 0x10000000;
	put_memory64_list(&dump, &base, 1);
	const ut32 name = put_name(&dump, "a.dll");
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 1);
	put_module(&dump, base, IMAGE_SIZE, name);
	put_image(&dump, false);
	ut8 *directories = dump.data + IMAGE + NT_HEADERS + 0x18 + rz_offsetof(Pe32_image_optional_header, DataDirectory);
	rz_write_le32(directories + PE_IMAGE_DIRECTORY_ENTRY_EXPORT * 8, 0x40000000);
	const RzLogLevel level = rz_log_get_level();
	rz_log_set_level(RZ_LOGLVL_INFO);
	export_errors = 0;
	rz_log_add_callback(count_export_errors);
	RzBinFile *bf = open_dump(bin, &dump);
	rz_log_del_callback(count_export_errors);
	rz_log_set_level(level);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(export_errors, 1, "the directory is not used");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 1, "only the import");
	rz_bin_free(bin);
	mu_end;
}

/** \brief A buffer of the given size which only has the bytes of the dump, whose data is released. */
static RzBuffer *new_sparse(Dump *dump, ut64 size) {
	RzBuffer *buf = rz_buf_new_sparse(0);
	const ut8 last = 0;
	rz_buf_write_at(buf, 0, dump->data, dump->size);
	rz_buf_write_at(buf, size - 1, &last, 1);
	free(dump->data);
	return buf;
}

static bool test_huge_name(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	const ut32 name = dump.end;
	put32(&dump, 0x3fffffff);
	add_stream(&dump, MODULE_LIST_STREAM);
	put32(&dump, 1);
	put_module(&dump, 0x10000000, 0x1000, name);
	RzBuffer *buf = new_sparse(&dump, 0x48000000);
	RzBinFile *bf = open_buffer(bin, buf);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 0, "sections");
	rz_bin_free(bin);
	mu_end;
}

static bool test_dump_larger_than_4_gib(void) {
	RzBin *bin = rz_bin_new();
	Dump dump = new_dump(FILE_SIZE);
	put_system_info(&dump, MDMP_PROCESSOR_ARCHITECTURE_AMD64, MDMP_VER_NT_SERVER);
	RzBuffer *buf = new_sparse(&dump, 0x100000010);
	RzBinFile *bf = open_buffer(bin, buf);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->machine, "AMD64", "machine");
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_info);
	mu_run_test(test_invalid_headers);
	mu_run_test(test_memory);
	mu_run_test(test_module, false);
	mu_run_test(test_module, true);
	mu_run_test(test_module_without_data);
	mu_run_test(test_repeated_streams);
	mu_run_test(test_shared_list);
#if __UNIX__
	mu_run_test(test_truncated_module);
#endif
	mu_run_test(test_empty_name);
	mu_run_test(test_counts_of_overlay);
	mu_run_test(test_exports_behind_image);
	mu_run_test(test_huge_name);
	mu_run_test(test_dump_larger_than_4_gib);
	return tests_passed != tests_run;
}

mu_main(all_tests)
