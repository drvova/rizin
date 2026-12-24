// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "omf/omf166.h"
#include "omf/omf51.h"
#include "omf/omf96.h"
#include "minunit.h"

#define KEIL166 "\xff\x1e" \
		"C166 COMPILER V7.00, FILE.C"
#define KEIL51 "\xff\x1e" \
	       "CX51 COMPILER V7.00, FILE.C"

typedef struct {
	ut8 data[0x24000];
	size_t size;
	size_t record; ///< start of the current record
	RzBin *bin;
	RzBinFile *bf;
} File;

static File file;

static void put(const void *data, size_t size) {
	memcpy(file.data + file.size, data, size);
	file.size += size;
}

#define PUT(literal) put(literal, sizeof(literal) - 1)

static void put8(ut8 value) {
	put(&value, 1);
}

static void put16(ut16 value) {
	put8(value & 0xff);
	put8(value >> 8);
}

/** A name of \p size characters, which starts with \p first */
static void put_name(char first, ut8 size) {
	put8(size);
	memset(file.data + file.size, 'x', size);
	if (size) {
		file.data[file.size] = first;
	}
	file.size += size;
}

static void begin(ut8 type) {
	file.record = file.size;
	put8(type);
	put16(0);
}

/** Add the checksum and set the length */
static void end(void) {
	const size_t length = file.size - file.record - 2;
	file.data[file.record + 1] = length & 0xff;
	file.data[file.record + 2] = length >> 8;
	ut8 sum = 0;
	for (size_t i = file.record; i < file.size; i++) {
		sum += file.data[i];
	}
	put8(-sum);
}

#define RECORD(type, literal) \
	do { \
		begin(type); \
		PUT(literal); \
		end(); \
	} while (0)

/** Add bytes until the checksum has the value \p sum */
static void end_with_sum(ut8 sum) {
	const size_t length = file.size + 1 - file.record - 2;
	ut8 total = sum + (length & 0xff) + (length >> 8);
	for (size_t i = file.record; i < file.size; i++) {
		total += file.data[i];
	}
	put8(-total);
	end();
}

/** The buffer has exactly the size of the file, so that ASan reports what reads behind it */
static RzBinObject *open_with(const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_bytes(file.data, file.size);
	file.bin = rz_bin_new();
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "file.omf";
	file.bf = rz_bin_open_buf(file.bin, buf, &opt);
	rz_buf_free(buf);
	return file.bf && file.bf->o && file.bf->o->bin_obj ? file.bf->o : NULL;
}

static void *open_omf(void) {
	RzBinObject *o = open_with("omf");
	return o ? ((rz_bin_omf_base_obj *)o->bin_obj)->target_obj : NULL;
}

static void close_file(void) {
	rz_bin_free(file.bin);
	file.size = 0;
}

static const RzBinSymbol *symbol_at(size_t i) {
	const RzPVector *symbols = rz_bin_object_get_symbols(file.bf->o);
	return symbols ? rz_pvector_at(symbols, i) : NULL;
}

static size_t symbols_count(void) {
	const RzPVector *symbols = rz_bin_object_get_symbols(file.bf->o);
	return symbols ? rz_pvector_len(symbols) : 0;
}

// The name of the module has nothing to do with the type of the record, whatever its last character is.
static bool test_omf_detection(void) {
	RECORD(0x80, "\x01p");
	mu_assert_notnull(open_with("omf"), "short module name which ends with 'p'");
	mu_assert_streq(file.bf->o->info->rclass, "OMF96", "dialect of the short name");
	close_file();
	RECORD(0x80, "\x0axC166 xxxr");
	mu_assert_notnull(open_with(NULL), "module name with C166 in it");
	mu_assert_streq(file.bf->o->info->rclass, "OMF96", "dialect of the name with C166");
	close_file();
	RECORD(0x70, KEIL166);
	mu_assert_notnull(open_with(NULL), "C166 object file");
	mu_assert_streq(file.bf->o->info->rclass, "OMF166", "dialect of the C166 object file");
	close_file();
	RECORD(0x70, KEIL51);
	mu_assert_notnull(open_with(NULL), "8051 object file");
	mu_assert_streq(file.bf->o->info->rclass, "OMF51", "dialect of the 8051 object file");
	close_file();
	PUT("\x80\x02\x00");
	mu_assert_null(open_with("omf"), "file without a name");
	close_file();
	mu_end;
}

static void put_large_record(size_t length) {
	RECORD(0x70, KEIL166);
	begin(0xe5);
	memset(file.data + file.size, 1, length - 1);
	file.size += length - 1;
	end();
}

// The length of a record and the size of its header do not fit into 16 bits.
static bool test_omf_large_records(void) {
	for (size_t length = 0xfffb; length < 0xffff; length++) {
		put_large_record(length);
		mu_assert_notnull(open_omf(), "large record");
		close_file();
		put_large_record(length);
		file.data[file.size - 1]++;
		mu_assert_null(open_omf(), "large record with a wrong checksum");
		close_file();
	}
	mu_end;
}

static void omf166_public_symbol(const char *header, size_t size) {
	begin(0xb3);
	put(header, size);
}

static bool test_omf166_names(void) {
	RECORD(0x70, KEIL166);
	begin(0x96);
	put_name('A', 255);
	put_name('B', 3);
	end();
	// CODE section, name 1, class 2, at 0xc01234
	RECORD(0xb0, "\x80\x00\xc0\x00\x34\x12\x10\x00\x01\x02\x01");
	omf166_public_symbol("\x00\x00\xc0\x00", 4);
	put_name('a', 255);
	PUT("\x00\x01\x20\x4b");
	end();
	// a block without a symbol
	begin(0xb7);
	PUT("\x00\x00\xc0\x00");
	put_name('b', 255);
	PUT("\x00\x02\x30\x00\x80\x00\x00\x4b");
	end();
	// the name reaches behind the record, there is no offset
	omf166_public_symbol("\x00\x00\xc0\x00", 4);
	PUT("\x20name");
	end();
	rz_bin_omf166_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const RzPVector *sections = rz_bin_object_get_sections_all(file.bf->o);
	mu_assert_eq(rz_pvector_len(sections), 1, "sections");
	const RzBinSection *section = rz_pvector_at(sections, 0);
	mu_assert_eq(strlen(section->name), 254 + 4, "length of the name of the section");
	mu_assert_eq(section->vaddr, 0xc01234, "address of the section");
	const OMF_symbol *symbol = rz_pvector_at(obj->symbols_vec, 1);
	mu_assert_eq(strlen(symbol->name), 254, "length of the name of the symbol");
	mu_assert_eq(symbol->offset, 0x100, "offset of the symbol");
	symbol = rz_pvector_at(obj->symbols_vec, 2);
	mu_assert_eq(strlen(symbol->name), 254, "length of the name of the block");
	mu_assert_eq(symbol->size, 0x30, "size of the block");
	symbol = rz_pvector_at(obj->symbols_vec, 0);
	mu_assert_eq(symbol->offset, 0, "offset of the symbol without one");
	close_file();
	mu_end;
}

static bool test_omf166_short_records(void) {
	// a comment without a class, a module header, vectors and data without a type
	RECORD(0x70, KEIL166);
	RECORD(0x88, "");
	rz_bin_omf166_obj *obj = open_omf();
	mu_assert_notnull(obj, "short comment");
	const OMF_coments *comment = rz_pvector_at(obj->coments_vec, 0);
	mu_assert_eq(comment->n, 0, "length of the comment");
	mu_assert_streq(comment->text, "", "comment");
	close_file();
	RECORD(0x70, KEIL166);
	RECORD(0xb9, "\xc0\x00\x00");
	mu_assert_null(open_omf(), "data without a type");
	close_file();
	RECORD(0x70, KEIL166);
	RECORD(0xb9, "\xc0\x00\x00\x02");
	mu_assert_notnull(open_omf(), "data without a byte");
	const RzPVector *maps = rz_bin_object_get_maps(file.bf->o);
	const RzBinMap *map = rz_pvector_at(maps, 1);
	mu_assert_eq(map->psize, 0, "size of the data");
	close_file();
	const ut8 types[] = { 0xb0, 0xc5, 0xb7, 0x94, 0x70, 0xf0, 0x80 };
	for (size_t i = 0; i < sizeof(types); i++) {
		RECORD(0x70, KEIL166);
		begin(types[i]);
		put8(types[i] == 0xf0 ? 0x24 : 0x00);
		end();
		mu_assert_notnull(open_omf(), "short record");
		close_file();
	}
	mu_end;
}

static void put_short_debug_records(void) {
	static const ut8 types[] = { 0x61, 0x62, 0x63, 0x64 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		begin(types[i]);
		// 0x64: more elements than the record has
		put16(0xffff);
		end();
	}
}

// Only builds with RZ_BUILD_DEBUG read these records, to log them.
static bool test_omf_short_debug_records(void) {
	RECORD(0x70, KEIL166);
	put_short_debug_records();
	RECORD(0xe7, "");
	mu_assert_notnull(open_omf(), "OMF166 with short debug records");
	close_file();
	RECORD(0x70, KEIL51);
	put_short_debug_records();
	mu_assert_notnull(open_omf(), "OMF51 with short debug records");
	close_file();
	mu_end;
}

static bool test_omf166_components(void) {
	RECORD(0x70, KEIL166);
	RECORD(0xf0, "\x20\x02\x00"
		     "\x44\x00\x01\x00\x00\x00\x00\x00\x01"
		     "a"
		     "\x42\x00\x02\x00\x00\x00\x00\x00\x01"
		     "b");
	rz_bin_omf166_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const OMF_type *type = ht_up_find(obj->ht_types, 0x80, NULL);
	mu_assert_notnull(type, "component list");
	mu_assert_eq(type->descriptor.components.count, 2, "components");
	mu_assert_streq(type->descriptor.components.comp[1].name, "b", "second component");
	mu_assert_eq(type->descriptor.components.comp[1].offset, 2, "offset of the second component");
	close_file();

	RECORD(0x70, KEIL166);
	RECORD(0xf0, "\x20\x00\x00");
	mu_assert_null(open_omf(), "no component");
	close_file();
	RECORD(0x70, KEIL166);
	RECORD(0xf0, "\x20\xff\xff"
		     "\x44\x00\x01\x00\x00\x00\x00\x00\x01"
		     "a");
	mu_assert_null(open_omf(), "more components than the record has bytes");
	close_file();
	mu_end;
}

static bool test_omf166_type_cycles(void) {
	RECORD(0x70, KEIL166);
	// 0x80 is a pointer to itself, 0x81 an array of it, 0x82 and 0x83 are an array and a pointer to each other
	RECORD(0xf0, "\x21\x02\x01\x00\x00\x80\x00");
	RECORD(0xf0, "\x22\x01\x00\x80\x00\x05\x00\x00\x00");
	RECORD(0xf0, "\x22\x01\x00\x83\x00\xff\xff\xff\xff");
	RECORD(0xf0, "\x21\x02\x01\x00\x00\x82\x00");
	// 0x84 is a pointer to a pointer to int, 0x86 an array of it
	RECORD(0xf0, "\x21\x02\x01\x00\x00\x85\x00");
	RECORD(0xf0, "\x21\x02\x01\x00\x00\x44\x00");
	RECORD(0xf0, "\x22\x01\x00\x84\x00\x03\x00\x00\x00");
	rz_bin_omf166_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const OMF_type *type = ht_up_find(obj->ht_types, 0x86, NULL);
	mu_assert_streq(type->label, "int * * array[3]", "array of pointers");
	mu_assert_eq(type->descriptor.array.ti, 0x84, "type of the elements");
	for (ut16 start = 0x80; start < 0x87; start++) {
		size_t length = 0;
		for (ut16 index = start; index; length++) {
			mu_assert("chain of types without an end", length < 8);
			type = ht_up_find(obj->ht_types, index, NULL);
			index = !type ? 0 : type->descr_type == POINTER_DESCRIPTOR ? type->descriptor.pointer.ti
				: type->descr_type == ARRAY_DESCRIPTOR             ? type->descriptor.array.ti
										   : 0;
		}
	}
	close_file();
	mu_end;
}

// The index of a type has 7 bits, the first of the types with the same index stays.
static bool test_omf166_many_types(void) {
	RECORD(0x70, KEIL166);
	for (size_t i = 0; i < 130; i++) {
		begin(0xf0);
		PUT("\x24\x01\x04\x00\x00\x00\x00\x00");
		put_name(i < 128 ? 'a' : 'b', 3);
		end();
	}
	rz_bin_omf166_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	for (ut16 index = 0x80; index < 0x100; index++) {
		mu_assert_notnull(ht_up_find(obj->ht_types, index, NULL), "type");
	}
	const OMF_type *type = ht_up_find(obj->ht_types, 0x81, NULL);
	mu_assert_streq(type->label, "axx", "second type");
	close_file();
	mu_end;
}

static bool test_omf51_groups(void) {
	RECORD(0x70, KEIL51);
	RECORD(0x9a, "\x01\x00\x00"
		     "\x06main.c"
		     "\x07"
		     "C:\\src\\");
	begin(0x9a);
	PUT("\x02\x00\x00");
	put_name('n', 200);
	put_name('p', 200);
	end();
	begin(0x9a);
	PUT("\x03\x00\x00");
	put_name('n', 255);
	put_name('p', 255);
	end();
	RECORD(0x92, "\x01\x00\x00"
		     "\x00\x0a\x00\x00\x10\x00\x80");
	RECORD(0x92, "\x02\x00\x00"
		     "\x00\x0b\x00\x00\x20\x00\x80");
	RECORD(0x92, "\x03\x00\x00"
		     "\x00\x0c\x00\x00\x30\x00\x80");
	rz_bin_omf51_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const OMF_groupdef *group = rz_pvector_at(obj->group_vec, 0);
	mu_assert_streq(group->name, "main.c", "name of the group");
	mu_assert_streq(group->path, "C:\\src\\", "path of the group");
	const OMF_linnums *line = rz_pvector_at(obj->linnums_vec, 0);
	mu_assert_streq(line->filename, "C:\\src\\main.c", "file of the line");
	mu_assert_eq(line->LineNumber, 10, "number of the line");
	mu_assert_eq(line->address, 0x800010, "address of the line");
	for (size_t i = 1; i < 3; i++) {
		line = rz_pvector_at(obj->linnums_vec, i);
		mu_assert_notnull(line, "line");
		mu_assert_eq(rz_str_nlen(line->filename, sizeof(line->filename)), 254, "length of the long file name");
	}
	close_file();
	mu_end;
}

static bool test_omf51_records(void) {
	// groups without a name
	for (size_t size = 0; size < 4; size++) {
		RECORD(0x70, KEIL51);
		begin(0x9a);
		put("\x01\x00\x00", size);
		end();
		rz_bin_omf51_obj *obj = open_omf();
		mu_assert_notnull(obj, "short group");
		mu_assert_eq(rz_pvector_len(obj->group_vec), 1, "groups");
		close_file();
	}
	RECORD(0x70, KEIL51);
	RECORD(0x94, "\x00\x00\x00\x00");
	mu_assert_null(open_omf(), "data without an address");
	close_file();

	RECORD(0x70, KEIL51);
	RECORD(0x94, "\x00\x00\x00\x00\x00\x00\x03\x00\x80\x00\x11\x22\x33");
	begin(0x84);
	PUT("\x01\x10\x00\x03\x00\x80\x00\x00\x10\x00\x00\x00\x02\x00");
	put_name('s', 255);
	end();
	begin(0xc0);
	put_name('m', 255);
	end();
	begin(0x70);
	put8(0xff);
	put_name('t', 255);
	end();
	begin(0x8e);
	PUT("\x01\x00\x02\x02\x00\x03\x00\x03\x00\x80\x00\x04main");
	end();
	rz_bin_omf51_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const RzBinMap *map = rz_pvector_at(rz_bin_object_get_maps(file.bf->o), 0);
	mu_assert_eq(map->psize, 3, "size of the data");
	mu_assert_eq(map->vaddr, 0x800003, "address of the data");
	const RzBinSection *section = rz_pvector_at(rz_bin_object_get_sections_all(file.bf->o), 0);
	mu_assert_eq(strlen(section->name), 255, "length of the name of the section");
	mu_assert_eq(section->vaddr, 0x800003, "address of the section");
	mu_assert_eq(symbols_count(), 1, "symbols");
	mu_assert_streq(symbol_at(0)->name, "main", "symbol");
	mu_assert_eq(symbol_at(0)->vaddr, 0x800003, "address of the symbol");
	close_file();
	mu_end;
}

/** A module with the names "", CODE, DATA and with a code and a data segment */
static void omf96_segments(void) {
	RECORD(0x80, "\x05"
		     "a.asm");
	RECORD(0x96, "\x00\x04"
		     "CODE\x04"
		     "DATA");
	RECORD(0x98, "\x28\x20\x00\x02\x02\x01");
	RECORD(0x98, "\x48\x10\x00\x03\x03\x01");
}

static bool test_omf96_segments(void) {
	omf96_segments();
	RECORD(0x9a, "\x03\xff\x01\xff\x02");
	RECORD(0xa0, "\x01\x04\x00\x90\x90");
	RECORD(0xa0, "\x02\x00\x00hello");
	RECORD(0x90, "\x00\x01\x06_start\x04\x00\x00\x03"
		     "end\x06\x00\x00");
	rz_bin_omf96_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const OMF_group *group = rz_pvector_at(obj->groups_vec, 0);
	mu_assert_eq(group->count, 2, "segments of the group");
	const RzPVector *maps = rz_bin_object_get_maps(file.bf->o);
	mu_assert_eq(rz_pvector_len(maps), 2, "maps");
	const RzBinMap *map = rz_pvector_at(maps, 0);
	mu_assert_streq(map->name, "CODE_CODE", "name of the map");
	mu_assert_eq(map->perm, RZ_PERM_RX, "permissions of the map");
	mu_assert_eq(map->vaddr, 0x10014, "address of the map");
	mu_assert_eq(map->psize, 2, "size of the map");
	mu_assert_eq(symbols_count(), 2, "symbols");
	mu_assert_streq(symbol_at(1)->name, "end", "second symbol");
	mu_assert_eq(symbol_at(1)->vaddr, 0x10016, "address of the second symbol");
	const RzBinAddr *entry = rz_pvector_at(rz_bin_object_get_entries(file.bf->o), 0);
	mu_assert_notnull(entry, "entry");
	close_file();
	mu_end;
}

// The offsets of 32 bit records have 32 bits.
static bool test_omf96_symbols32(void) {
	omf96_segments();
	RECORD(0x91, "\x00\x01\x01"
		     "a\x04\x00\x00\x00\x00\x01"
		     "b\x06\x00\x01\x00\x00");
	RECORD(0xb7, "\x00\x01\x01"
		     "c\x08\x00\x02\x00\x00");
	mu_assert_notnull(open_omf(), "loaded");
	mu_assert_eq(symbols_count(), 3, "symbols");
	mu_assert_streq(symbol_at(0)->name, "a", "first name");
	mu_assert_eq(symbol_at(0)->vaddr, 0x10014, "first address");
	mu_assert_streq(symbol_at(1)->name, "b", "second name");
	mu_assert_eq(symbol_at(1)->vaddr, 0x20016, "second address");
	mu_assert_streq(symbol_at(2)->name, "c", "third name");
	mu_assert_eq(symbol_at(2)->vaddr, 0x30018, "third address");
	close_file();
	mu_end;
}

static bool test_omf96_groups(void) {
	// The checksum is not a part of the list, 0xff is as good as any other.
	omf96_segments();
	begin(0x9a);
	PUT("\x03\xff\x01\x00");
	end_with_sum(0xff);
	mu_assert_eq(file.data[file.size - 1], 0xff, "checksum");
	RECORD(0x8a, "\x00");
	rz_bin_omf96_obj *obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	const OMF_group *group = rz_pvector_at(obj->groups_vec, 0);
	mu_assert_eq(group->count, 1, "segments of the group");
	close_file();
	// 0xff + 0x9a + 2 + 0x64 + 1
	RECORD(0x80, "\x01"
		     "a");
	begin(0x9a);
	PUT("\x65");
	end();
	mu_assert_eq(file.data[file.size - 1], 0xff, "checksum of the empty group");
	RECORD(0x8a, "\x00");
	obj = open_omf();
	mu_assert_notnull(obj, "loaded");
	group = rz_pvector_at(obj->groups_vec, 0);
	mu_assert_eq(group->count, 0, "segments of the empty group");
	close_file();

	omf96_segments();
	RECORD(0x9a, "\x03\xff\x7f\xff\x00");
	obj = open_omf();
	mu_assert_notnull(obj, "unknown segments");
	group = rz_pvector_at(obj->groups_vec, 0);
	mu_assert_eq(group->count, 2, "segments of the group");
	mu_assert_eq(group->sections[0], 0x7f, "unknown segment");
	close_file();

	omf96_segments();
	begin(0x9a);
	put8(3);
	for (size_t i = 0; i < 300; i++) {
		PUT("\xff\x01");
	}
	end();
	obj = open_omf();
	mu_assert_notnull(obj, "too many segments");
	group = rz_pvector_at(obj->groups_vec, 0);
	mu_assert_eq(group->index, 3, "index of the group");
	mu_assert_eq(group->count, 255, "segments of the group");
	mu_assert_eq(group->vaddr, 0, "address of the group");
	close_file();

	omf96_segments();
	RECORD(0x9a, "\x00\xff\x01");
	mu_assert_null(open_omf(), "group without a name");
	close_file();
	mu_end;
}

static bool test_omf96_broken(void) {
	// a fixup without data
	omf96_segments();
	RECORD(0x9c, "\xc4\x02\x06\x01\x01");
	rz_bin_omf96_obj *obj = open_omf();
	mu_assert_notnull(obj, "fixup");
	const OMF1_1_relocs *reloc = rz_pvector_at(obj->relocs_vec, 0);
	mu_assert_eq(reloc->ledata_seg_index, 0, "segment of the fixup");
	close_file();
	// data of an unknown segment
	omf96_segments();
	RECORD(0xa0, "\x01\x00\x00x");
	RECORD(0xa0, "\x07\x00\x00x");
	mu_assert_notnull(open_omf(), "data of an unknown segment");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_maps(file.bf->o)), 0, "maps");
	close_file();
	// data of a segment with an unknown name
	RECORD(0x80, "\x01"
		     "a");
	RECORD(0x98, "\x28\x20\x00\x02\x02\x01");
	RECORD(0xa0, "\x01\x00\x00x");
	mu_assert_notnull(open_omf(), "segment with an unknown name");
	const RzPVector *maps = rz_bin_object_get_maps(file.bf->o);
	mu_assert_notnull(maps, "maps");
	const RzBinMap *map = rz_pvector_at(maps, 0);
	mu_assert_streq(map->name, "UNKNOWN_UNKNOWN", "name of the map");
	close_file();
	// the index has two bytes, there is no place for the offset
	omf96_segments();
	RECORD(0xa0, "\x80\x01\x00");
	mu_assert_null(open_omf(), "data without an offset");
	close_file();
	// long names, and a name which reaches behind the record
	omf96_segments();
	begin(0x8c);
	put_name('e', 255);
	put8(0);
	end();
	begin(0x90);
	PUT("\x00\x01");
	put_name('e', 255);
	PUT("\x02\x00\x00");
	end();
	RECORD(0x90, "\x00\x01\x20"
		     "ab");
	obj = open_omf();
	mu_assert_notnull(obj, "long names");
	mu_assert_eq(symbols_count(), 1, "symbols");
	mu_assert_eq(strlen(symbol_at(0)->name), 254, "length of the name");
	const OMF_symbol *symbol = rz_pvector_at(obj->symbols_vec, 0);
	mu_assert_true(symbol->is_extdef, "name of an external symbol");
	close_file();
	mu_end;
}

#if __linux__ && UINTPTR_MAX == UINT64_MAX

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

// rz_arch reads these types, librz/bin/odin/omf_abi.odin mirrors them.
static bool test_omf_layout(void) {
	check_offset(rz_bin_omf_base_obj, size, 8);
	check_offset(rz_bin_omf_base_obj, bits, 16);
	check_offset(rz_bin_omf_base_obj, base_addr, 24);
	check_offset(rz_bin_omf_base_obj, target_id, 32);
	check_offset(rz_bin_omf_base_obj, target_obj, 40);
	check_offset(rz_bin_omf_base_obj, load_record, 48);
	check_offset(rz_bin_omf_base_obj, init_internal_storage, 56);
	check_offset(rz_bin_omf_base_obj, get_bits, 64);
	check_offset(rz_bin_omf_base_obj, load_omf_content, 72);
	check_offset(rz_bin_omf_base_obj, is_valid_omf_type, 80);
	check_offset(rz_bin_omf_base_obj, omf_structure, 88);
	check_offset(rz_bin_omf_base_obj, free_all_omf_obj, 96);
	check_offset(rz_bin_omf_base_obj, post_init, 104);
	check_offset(rz_bin_omf_base_obj, max_record_size, 112);
	check_offset(rz_bin_omf_base_obj, sections, 120);
	check_offset(rz_bin_omf_base_obj, maps, 128);
	check_offset(rz_bin_omf_base_obj, symbols, 136);
	check_offset(rz_bin_omf_base_obj, get_entry, 144);
	check_offset(rz_bin_omf_base_obj, info, 152);
	check_offset(rz_bin_omf_base_obj, baddr, 160);
	check_size(rz_bin_omf_base_obj, 168);
	check_offset(rz_bin_omf166_obj, base_addr, 8);
	check_offset(rz_bin_omf166_obj, cpu, 16);
	check_offset(rz_bin_omf166_obj, modinfo, 20);
	check_offset(rz_bin_omf166_obj, TI_INDEX, 21);
	check_offset(rz_bin_omf166_obj, SEC_INDEX, 24);
	check_offset(rz_bin_omf166_obj, typedb, 32);
	check_offset(rz_bin_omf166_obj, ht_types, 40);
	check_offset(rz_bin_omf166_obj, includes_vec, 48);
	check_offset(rz_bin_omf166_obj, ledatas_vec, 56);
	check_offset(rz_bin_omf166_obj, lnames_vec, 64);
	check_offset(rz_bin_omf166_obj, deplsts_vec, 72);
	check_offset(rz_bin_omf166_obj, linnums_vec, 80);
	check_offset(rz_bin_omf166_obj, regmsks_vec, 88);
	check_offset(rz_bin_omf166_obj, coments_vec, 96);
	check_offset(rz_bin_omf166_obj, sections_vec, 104);
	check_offset(rz_bin_omf166_obj, symbols_vec, 112);
	check_offset(rz_bin_omf166_obj, blocks_vec, 120);
	check_offset(rz_bin_omf166_obj, pe_vec, 128);
	check_offset(rz_bin_omf166_obj, interrupts, 136);
	check_offset(rz_bin_omf166_obj, nb_symbol, 144);
	check_size(rz_bin_omf166_obj, 152);
	check_offset(rz_bin_omf51_obj, base_addr, 8);
	check_offset(rz_bin_omf51_obj, cpu, 16);
	check_offset(rz_bin_omf51_obj, modinfo, 20);
	check_offset(rz_bin_omf51_obj, TI_INDEX, 24);
	check_offset(rz_bin_omf51_obj, SEC_INDEX, 28);
	check_offset(rz_bin_omf51_obj, typedb, 32);
	check_offset(rz_bin_omf51_obj, ht_types, 40);
	check_offset(rz_bin_omf51_obj, regs_vec, 48);
	check_offset(rz_bin_omf51_obj, group_vec, 56);
	check_offset(rz_bin_omf51_obj, includes_vec, 64);
	check_offset(rz_bin_omf51_obj, ledatas_vec, 72);
	check_offset(rz_bin_omf51_obj, lnames_vec, 80);
	check_offset(rz_bin_omf51_obj, deplsts_vec, 88);
	check_offset(rz_bin_omf51_obj, linnums_vec, 96);
	check_offset(rz_bin_omf51_obj, regmsks_vec, 104);
	check_offset(rz_bin_omf51_obj, coments_vec, 112);
	check_offset(rz_bin_omf51_obj, sections_vec, 120);
	check_offset(rz_bin_omf51_obj, symbols_vec, 128);
	check_offset(rz_bin_omf51_obj, blocks_vec, 136);
	check_offset(rz_bin_omf51_obj, pe_vec, 144);
	check_offset(rz_bin_omf51_obj, interrupts, 152);
	check_size(rz_bin_omf51_obj, 160);
	check_offset(rz_bin_omf96_obj, base_addr, 8);
	check_offset(rz_bin_omf96_obj, modinfo, 16);
	check_offset(rz_bin_omf96_obj, names, 24);
	check_offset(rz_bin_omf96_obj, nb_name, 32);
	check_offset(rz_bin_omf96_obj, sections, 40);
	check_offset(rz_bin_omf96_obj, SEC_INDEX, 48);
	check_offset(rz_bin_omf96_obj, nb_section, 52);
	check_offset(rz_bin_omf96_obj, source_filename, 56);
	check_offset(rz_bin_omf96_obj, records, 312);
	check_offset(rz_bin_omf96_obj, lnames_vec, 320);
	check_offset(rz_bin_omf96_obj, pe_vec, 328);
	check_offset(rz_bin_omf96_obj, coments_vec, 336);
	check_offset(rz_bin_omf96_obj, linnums_vec, 344);
	check_offset(rz_bin_omf96_obj, symbols_vec, 352);
	check_offset(rz_bin_omf96_obj, extdef_vec, 360);
	check_offset(rz_bin_omf96_obj, groups_vec, 368);
	check_offset(rz_bin_omf96_obj, sections_vec, 376);
	check_offset(rz_bin_omf96_obj, relocs_vec, 384);
	check_size(rz_bin_omf96_obj, 392);
	check_offset(OMF_pes, size, 0);
	check_offset(OMF_pes, SegmentNumber8, 4);
	check_offset(OMF_pes, use32, 5);
	check_offset(OMF_pes, seg_idx, 6);
	check_offset(OMF_pes, isVector, 8);
	check_offset(OMF_pes, data_type, 9);
	check_offset(OMF_pes, offset, 12);
	check_offset(OMF_pes, paddr, 16);
	check_offset(OMF_pes, psize, 20);
	check_size(OMF_pes, 24);
	check_offset(OMF_linnums, LineNumber, 2);
	check_offset(OMF_linnums, address, 8);
	check_offset(OMF_linnums, n, 16);
	check_offset(OMF_linnums, filename, 17);
	check_size(OMF_linnums, 272);
	check_offset(OMF_lnames, name, 2);
	check_size(OMF_lnames, 258);
	check_offset(OMF_ledatas, offset, 2);
	check_size(OMF_ledatas, 4);
	check_offset(OMF_debug_includes, n, 2);
	check_offset(OMF_debug_includes, name, 3);
	check_offset(OMF_debug_includes, timestamp, 260);
	check_size(OMF_debug_includes, 264);
	check_offset(OMF_blocks, SectionIndex, 2);
	check_offset(OMF_blocks, FrameNumber, 4);
	check_offset(OMF_blocks, n, 6);
	check_offset(OMF_blocks, name, 7);
	check_offset(OMF_blocks, BlockOffset16, 262);
	check_offset(OMF_blocks, BlockLength16, 264);
	check_offset(OMF_blocks, PInfoProcedure, 266);
	check_offset(OMF_blocks, TI, 268);
	check_size(OMF_blocks, 270);
	check_offset(OMF_coments, nopurge, 2);
	check_offset(OMF_coments, nolist, 3);
	check_offset(OMF_coments, is_filename, 4);
	check_offset(OMF_coments, n, 5);
	check_offset(OMF_coments, text, 6);
	check_size(OMF_coments, 262);
	check_offset(OMF_sections, class_index, 2);
	check_offset(OMF_sections, Type, 3);
	check_offset(OMF_sections, X, 4);
	check_offset(OMF_sections, H, 5);
	check_offset(OMF_sections, bitpos, 6);
	check_offset(OMF_sections, SecAtr, 7);
	check_offset(OMF_sections, SegmentNumber8, 8);
	check_offset(OMF_sections, offset, 12);
	check_offset(OMF_sections, Seclen, 16);
	check_offset(OMF_sections, isXSec, 20);
	check_offset(OMF_sections, n51, 21);
	check_offset(OMF_sections, name51, 22);
	check_size(OMF_sections, 280);
	check_offset(OMF_symbol, base, 4);
	check_offset(OMF_symbol, n, 8);
	check_offset(OMF_symbol, name, 9);
	check_offset(OMF_symbol, size, 264);
	check_offset(OMF_symbol, seg_idx, 272);
	check_offset(OMF_symbol, offset, 276);
	check_offset(OMF_symbol, rec_type, 280);
	check_offset(OMF_symbol, ti, 282);
	check_offset(OMF_symbol, V, 284);
	check_offset(OMF_symbol, REP, 285);
	check_offset(OMF_symbol, REP8, 286);
	check_offset(OMF_symbol, bpos, 287);
	check_offset(OMF_symbol, type51, 288);
	check_offset(OMF_symbol, is_extdef, 289);
	check_size(OMF_symbol, 296);
	check_offset(OMF_types, is_data, 2);
	check_offset(OMF_types, size, 4);
	check_offset(OMF_types, label, 8);
	check_offset(OMF_types, user, 16);
	check_size(OMF_types, 24);
	check_offset(OMF_component, ti, 2);
	check_offset(OMF_component, offset, 4);
	check_offset(OMF_component, REP8, 8);
	check_offset(OMF_component, POS8, 9);
	check_offset(OMF_component, n, 10);
	check_offset(OMF_component, name, 11);
	check_size(OMF_component, 268);
	check_offset(OMF_components, count, 2);
	check_offset(OMF_components, comp, 8);
	check_size(OMF_components, 16);
	check_offset(OMF_type, descr_type, 2);
	check_offset(OMF_type, is_data, 3);
	check_offset(OMF_type, descriptor, 8);
	check_offset(OMF_type, descriptor.pointer.attrib, 9);
	check_offset(OMF_type, descriptor.pointer.ti, 10);
	check_offset(OMF_type, descriptor.function.rtype_ti, 10);
	check_offset(OMF_type, descriptor.function.parmlist_ti, 12);
	check_offset(OMF_type, descriptor.array.attrib, 9);
	check_offset(OMF_type, descriptor.array.ti, 10);
	check_offset(OMF_type, descriptor.array.dimsz, 12);
	check_offset(OMF_type, descriptor.struct_union.n, 9);
	check_offset(OMF_type, descriptor.struct_union.tagname, 10);
	check_offset(OMF_type, descriptor.struct_union.size, 268);
	check_offset(OMF_type, descriptor.struct_union.member_ti, 272);
	check_offset(OMF_type, label, 280);
	check_offset(OMF_type, rz_type, 288);
	check_size(OMF_type, 296);
	check_offset(OMF_groupdef, path_n, 2);
	check_offset(OMF_groupdef, path, 3);
	check_offset(OMF_groupdef, name_n, 258);
	check_offset(OMF_groupdef, name, 259);
	check_size(OMF_groupdef, 514);
	check_offset(OMF_regs, type, 2);
	check_offset(OMF_regs, unk2, 4);
	check_offset(OMF_regs, unk3, 6);
	check_offset(OMF_regs, addr, 8);
	check_offset(OMF_regs, unk4, 12);
	check_offset(OMF_regs, unk5, 14);
	check_offset(OMF_regs, unk6, 16);
	check_offset(OMF_regs, n, 18);
	check_offset(OMF_regs, name, 19);
	check_size(OMF_regs, 276);
	check_offset(OMF1_1_sections, seg_attr, 1);
	check_offset(OMF1_1_sections, seg_alignment, 2);
	check_offset(OMF1_1_sections, seg_combination, 3);
	check_offset(OMF1_1_sections, seg_b, 4);
	check_offset(OMF1_1_sections, seg_p, 5);
	check_offset(OMF1_1_sections, seg_length, 8);
	check_offset(OMF1_1_sections, seg_name_idx, 12);
	check_offset(OMF1_1_sections, class_name_idx, 14);
	check_offset(OMF1_1_sections, overlay_name_idx, 16);
	check_offset(OMF1_1_sections, frame_number, 18);
	check_offset(OMF1_1_sections, offset, 20);
	check_offset(OMF1_1_sections, paddr, 24);
	check_offset(OMF1_1_sections, bits, 28);
	check_offset(OMF1_1_sections, in_group, 29);
	check_offset(OMF1_1_sections, vaddr, 32);
	check_size(OMF1_1_sections, 40);
	check_offset(OMF1_1_relocs, mode, 2);
	check_offset(OMF1_1_relocs, location, 3);
	check_offset(OMF1_1_relocs, data_record_offset, 4);
	check_offset(OMF1_1_relocs, fix_data, 8);
	check_offset(OMF1_1_relocs, F, 9);
	check_offset(OMF1_1_relocs, Frame, 10);
	check_offset(OMF1_1_relocs, T, 11);
	check_offset(OMF1_1_relocs, P, 12);
	check_offset(OMF1_1_relocs, Targt, 13);
	check_offset(OMF1_1_relocs, targdisp, 16);
	check_offset(OMF1_1_relocs, ledata_index, 20);
	check_offset(OMF1_1_relocs, ledata_seg_index, 21);
	check_offset(OMF1_1_relocs, Frame_Datum, 22);
	check_offset(OMF1_1_relocs, Target_Datum, 23);
	check_size(OMF1_1_relocs, 24);
	check_offset(OMF_group, count, 2);
	check_offset(OMF_group, sections, 4);
	check_offset(OMF_group, vaddr, 1024);
	check_size(OMF_group, 1028);
	check_offset(OMF_extdef, n, 2);
	check_offset(OMF_extdef, name, 3);
	check_offset(OMF_extdef, record_type, 258);
	check_size(OMF_extdef, 260);
	check_offset(rz_bin_c166_obj, base_addr, 8);
	check_offset(rz_bin_c166_obj, cpu, 16);
	check_offset(rz_bin_c166_obj, interrupts, 24);
	check_size(rz_bin_c166_obj, 32);
	check_offset(OMF_record, size, 2);
	check_offset(OMF_record, checksum, 4);
	check_size(OMF_record, 6);
	mu_end;
}

#endif

int all_tests(void) {
	mu_run_test(test_omf_detection);
	mu_run_test(test_omf_large_records);
	mu_run_test(test_omf166_names);
	mu_run_test(test_omf166_short_records);
	mu_run_test(test_omf_short_debug_records);
	mu_run_test(test_omf166_components);
	mu_run_test(test_omf166_type_cycles);
	mu_run_test(test_omf166_many_types);
	mu_run_test(test_omf51_groups);
	mu_run_test(test_omf51_records);
	mu_run_test(test_omf96_segments);
	mu_run_test(test_omf96_symbols32);
	mu_run_test(test_omf96_groups);
	mu_run_test(test_omf96_broken);
#if __linux__ && UINTPTR_MAX == UINT64_MAX
	mu_run_test(test_omf_layout);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
