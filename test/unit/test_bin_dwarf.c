// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_bin_dwarf.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/mach0/mach0.h"

/// Content of a section
typedef struct {
	ut8 data[2048];
	size_t size;
	bool big_endian;
} Section;

static void put(Section *s, ut64 value, size_t size) {
	for (size_t i = 0; i < size; i++) {
		s->data[s->size++] = value >> 8 * (s->big_endian ? size - 1 - i : i);
	}
}

static void put_uleb(Section *s, ut64 value) {
	do {
		ut8 byte = value & 0x7f;
		value >>= 7;
		put(s, byte | (value ? 0x80 : 0), 1);
	} while (value);
}

static void put_str(Section *s, const char *str) {
	do {
		put(s, (ut8)*str, 1);
	} while (*str++);
}

static void put_bytes(Section *s, const ut8 *bytes, size_t size) {
	memcpy(s->data + s->size, bytes, size);
	s->size += size;
}

#define PUT(s, ...) \
	do { \
		const ut8 put_bytes_[] = { __VA_ARGS__ }; \
		put_bytes(s, put_bytes_, sizeof(put_bytes_)); \
	} while (0)

/// Begins a unit, the result is the argument for unit_end()
static size_t unit_begin(Section *s, bool is_64bit) {
	if (is_64bit) {
		put(s, UT32_MAX, 4);
		put(s, 0, 8);
	} else {
		put(s, 0, 4);
	}
	return s->size;
}

static void unit_end(Section *s, size_t begin, bool is_64bit) {
	const size_t end = s->size;
	const size_t length_size = is_64bit ? 8 : 4;
	s->size = begin - length_size;
	put(s, end - begin, length_size);
	s->size = end;
}

/// The copy is not larger than the content, so that ASAN finds every access outside of it
static RzBinEndianReader *reader(const Section *s) {
	RzBinEndianReader *R = RZ_NEW0(RzBinEndianReader);
	R->data = malloc(s->size);
	memcpy(R->data, s->data, s->size);
	R->owned = true;
	R->length = s->size;
	R->big_endian = s->big_endian;
	return R;
}

static RzBinDWARF *dwarf_new(const Section *abbrev, const Section *info) {
	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	dw->abbrev = rz_bin_dwarf_abbrev_new(reader(abbrev));
	if (dw->abbrev) {
		dw->info = rz_bin_dwarf_info_from_buf(reader(info), dw);
	}
	return dw;
}

static RzBinDwarfCompUnit *unit_at(const RzBinDWARF *dw, size_t index) {
	return dw->info && index < rz_vector_len(&dw->info->units) ? rz_vector_index_ptr(&dw->info->units, index) : NULL;
}

static RzBinDwarfDie *die_at(const RzBinDwarfCompUnit *unit, size_t index) {
	return unit && index < rz_vector_len(&unit->dies) ? rz_vector_index_ptr(&unit->dies, index) : NULL;
}

static void info_header(Section *s, ut16 version, ut64 abbrev_offset, ut8 address_size, bool is_64bit) {
	put(s, version, 2);
	if (version == 5) {
		put(s, DW_UT_compile, 1);
		put(s, address_size, 1);
	}
	put(s, abbrev_offset, is_64bit ? 8 : 4);
	if (version < 5) {
		put(s, address_size, 1);
	}
}

/// An abbreviation, followed by pairs of attribute and form
static void abbrev_decl(Section *s, ut64 code, DW_TAG tag, bool children, const ut16 *specs, size_t count) {
	put_uleb(s, code);
	put_uleb(s, tag);
	put(s, children, 1);
	for (size_t i = 0; i < count; i++) {
		put_uleb(s, specs[i]);
	}
	put(s, 0, 2);
}

#define ABBREV(s, code, tag, children, ...) \
	do { \
		const ut16 specs_[] = { __VA_ARGS__ }; \
		abbrev_decl(s, code, tag, children, specs_, RZ_ARRAY_SIZE(specs_)); \
	} while (0)

bool test_dwarf_layout(void) {
	mu_assert_eq(sizeof(RzBinEndianReader), 48, "reader");
	mu_assert_eq(offsetof(RzBinEndianReader, owned), 8, "reader.owned");
	mu_assert_eq(offsetof(RzBinEndianReader, length), 16, "reader.length");
	mu_assert_eq(offsetof(RzBinEndianReader, offset), 24, "reader.offset");
	mu_assert_eq(offsetof(RzBinEndianReader, big_endian), 32, "reader.big_endian");
	mu_assert_eq(offsetof(RzBinEndianReader, relocations), 40, "reader.relocations");
	mu_assert_eq(sizeof(RzBinDwarfAttrSpec), 16, "attr spec");
	mu_assert_eq(offsetof(RzBinDwarfAttrSpec, special), 8, "attr spec.special");
	mu_assert_eq(sizeof(RzBinDwarfAttrValue), 56, "attr value");
	mu_assert_eq(offsetof(RzBinDwarfAttrValue, block), 8, "attr value.block");
	mu_assert_eq(sizeof(RzBinDwarfAttr), 64, "attr");
	mu_assert_eq(offsetof(RzBinDwarfAttr, value), 8, "attr.value");
	mu_assert_eq(sizeof(RzBinDwarfEncoding), 6, "encoding");
	mu_assert_eq(offsetof(RzBinDwarfEncoding, version), 2, "encoding.version");
	mu_assert_eq(offsetof(RzBinDwarfEncoding, is_64bit), 4, "encoding.is_64bit");
	mu_assert_eq(sizeof(RzBinDwarfCompUnitHdr), 56, "unit header");
	mu_assert_eq(offsetof(RzBinDwarfCompUnitHdr, ut), 16, "unit header.ut");
	mu_assert_eq(offsetof(RzBinDwarfCompUnitHdr, dwo_id), 24, "unit header.dwo_id");
	mu_assert_eq(offsetof(RzBinDwarfCompUnitHdr, type_offset), 32, "unit header.type_offset");
	mu_assert_eq(offsetof(RzBinDwarfCompUnitHdr, header_size), 40, "unit header.header_size");
	mu_assert_eq(offsetof(RzBinDwarfCompUnitHdr, encoding), 48, "unit header.encoding");
	mu_assert_eq(sizeof(RzVector), 56, "vector");
	mu_assert_eq(sizeof(RzBinDwarfDie), 120, "die");
	mu_assert_eq(offsetof(RzBinDwarfDie, tag), 8, "die.tag");
	mu_assert_eq(offsetof(RzBinDwarfDie, has_children), 24, "die.has_children");
	mu_assert_eq(offsetof(RzBinDwarfDie, attrs), 32, "die.attrs");
	mu_assert_eq(offsetof(RzBinDwarfDie, unit_offset), 88, "die.unit_offset");
	mu_assert_eq(offsetof(RzBinDwarfDie, sibling), 112, "die.sibling");
	mu_assert_eq(sizeof(RzBinDwarfCompUnit), 224, "unit");
	mu_assert_eq(offsetof(RzBinDwarfCompUnit, dies), 72, "unit.dies");
	mu_assert_eq(offsetof(RzBinDwarfCompUnit, name), 128, "unit.name");
	mu_assert_eq(offsetof(RzBinDwarfCompUnit, language), 160, "unit.language");
	mu_assert_eq(offsetof(RzBinDwarfCompUnit, low_pc), 168, "unit.low_pc");
	mu_assert_eq(offsetof(RzBinDwarfCompUnit, rnglists_base), 216, "unit.rnglists_base");
	mu_assert_eq(sizeof(RzBinDwarfInfo), 104, "info");
	mu_assert_eq(offsetof(RzBinDwarfInfo, die_by_offset), 64, "info.die_by_offset");
	mu_assert_eq(offsetof(RzBinDwarfInfo, location_encoding), 96, "info.location_encoding");
	mu_assert_eq(sizeof(RzBinDwarfAbbrevDecl), 88, "abbrev decl");
	mu_assert_eq(offsetof(RzBinDwarfAbbrevDecl, defs), 32, "abbrev decl.defs");
	mu_assert_eq(sizeof(RzBinDwarfAbbrevTable), 64, "abbrev table");
	mu_assert_eq(sizeof(RzBinDwarfAbbrev), 24, "abbrev");
	mu_assert_eq(sizeof(RzBinDwarfFileEntryFormat), 8, "file entry format");
	mu_assert_eq(sizeof(RzBinDwarfFileEntry), 48, "file entry");
	mu_assert_eq(offsetof(RzBinDwarfFileEntry, md5), 32, "file entry.md5");
	mu_assert_eq(sizeof(RzBinDwarfLineUnitHdr), 280, "line header");
	mu_assert_eq(offsetof(RzBinDwarfLineUnitHdr, line_base), 28, "line header.line_base");
	mu_assert_eq(offsetof(RzBinDwarfLineUnitHdr, encoding), 36, "line header.encoding");
	mu_assert_eq(offsetof(RzBinDwarfLineUnitHdr, std_opcode_lengths), 48, "line header.std_opcode_lengths");
	mu_assert_eq(offsetof(RzBinDwarfLineUnitHdr, directories), 112, "line header.directories");
	mu_assert_eq(offsetof(RzBinDwarfLineUnitHdr, file_names), 224, "line header.file_names");
	mu_assert_eq(sizeof(RzBinDwarfLineOp), 64, "line op");
	mu_assert_eq(offsetof(RzBinDwarfLineOp, opcode), 12, "line op.opcode");
	mu_assert_eq(offsetof(RzBinDwarfLineOp, args), 16, "line op.args");
	mu_assert_eq(sizeof(RzBinDwarfLineUnit), 336, "line unit");
	mu_assert_eq(sizeof(RzBinDwarfLine), 24, "line");
	mu_assert_eq(sizeof(RzBinDwarfARangeSet), 48, "arange set");
	mu_assert_eq(offsetof(RzBinDwarfARangeSet, version), 10, "arange set.version");
	mu_assert_eq(offsetof(RzBinDwarfARangeSet, aranges), 40, "arange set.aranges");
	mu_assert_eq(sizeof(RzBinDwarfARanges), 16, "aranges");
	mu_assert_eq(sizeof(RzBinDwarfListsHdr), 32, "lists header");
	mu_assert_eq(offsetof(RzBinDwarfListsHdr, offset_entry_count), 16, "lists header.offset_entry_count");
	mu_assert_eq(sizeof(RzBinDwarfAddr), 8, "addr");
	mu_assert_eq(sizeof(RzBinDwarfStr), 8, "str");
	mu_assert_eq(sizeof(RzBinDwarfStrOffsets), 32, "str offsets");
	mu_assert_eq(offsetof(RzBinDwarfStrOffsets, padding), 24, "str offsets.padding");
	mu_assert_eq(sizeof(RzBinDwarfRawRngListEntry), 24, "raw range");
	mu_assert_eq(sizeof(RzBinDwarfRngList), 120, "range list");
	mu_assert_eq(sizeof(RzBinDwarfRngLists), 64, "range lists");
	mu_assert_eq(sizeof(RzBinDwarfRawLocListEntry), 72, "raw location");
	mu_assert_eq(offsetof(RzBinDwarfRawLocListEntry, startx_length.data), 24, "raw location.data");
	mu_assert_eq(sizeof(RzBinDwarfLocListEntry), 32, "location list entry");
	mu_assert_eq(sizeof(RzBinDwarfLocList), 128, "location list");
	mu_assert_eq(sizeof(RzBinDwarfLocLists), 64, "location lists");
	mu_assert_eq(offsetof(RzBinDwarfLocLists, by_offset), 56, "location lists.by_offset");
	mu_assert_eq(sizeof(RzBinDWARF), 88, "dwarf");
	mu_assert_eq(sizeof(RzBinDwarfValue), 16, "value");
	mu_assert_eq(sizeof(RzBinDwarfPiece), 40, "piece");
	mu_assert_eq(sizeof(RzBinDwarfEvaluationState), 16, "evaluation state");
	mu_assert_eq(sizeof(RzBinDwarfEvaluation), 336, "evaluation");
	mu_assert_eq(offsetof(RzBinDwarfEvaluation, max_iterations), 88, "evaluation.max_iterations");
	mu_assert_eq(offsetof(RzBinDwarfEvaluation, addr_mask), 112, "evaluation.addr_mask");
	mu_assert_eq(offsetof(RzBinDwarfEvaluation, pc), 176, "evaluation.pc");
	mu_assert_eq(offsetof(RzBinDwarfEvaluation, result), 280, "evaluation.result");
	mu_assert_eq(sizeof(RzBinDwarfEvaluationResult), 56, "evaluation result");
	RzBinDwarfEvaluationResult memory = { .requires_memory = { .size = 8, .has_space = true, .space = 5, .base_type = 7 } };
	mu_assert_eq(((const ut8 *)&memory)[17] & 1, 1, "evaluation result.has_space");
	mu_assert_eq(((const ut64 *)&memory)[3], 5, "evaluation result.space");
	mu_assert_eq(((const ut64 *)&memory)[4], 7, "evaluation result.base_type");
	mu_assert_eq(sizeof(RzBinDwarfLocation), 72, "location");
	mu_assert_eq(offsetof(RzBinDwarfLocation, encoding), 16, "location.encoding");
	mu_assert_eq(offsetof(RzBinDwarfLocation, bytes), 24, "location.bytes");
	mu_assert_eq(sizeof(RzBinDWARFDumpOption), 80, "dump option");
	mu_assert_eq(offsetof(RzBinDWARFDumpOption, value_detail), 73, "dump option.value_detail");
	// Read by the Odin version
	mu_assert_eq(offsetof(struct obj_t, kv), 888, "mach0.kv");
	mu_assert_eq(offsetof(struct obj_t, uuidn), 912, "mach0.uuidn");
	mu_end;
}

bool test_dwarf_enum(void) {
	mu_assert_streq(rz_bin_dwarf_tag(DW_TAG_compile_unit), "DW_TAG_compile_unit", "tag");
	mu_assert_streq(rz_bin_dwarf_tag(DW_TAG_GNU_call_site), "DW_TAG_GNU_call_site", "sparse tag");
	mu_assert_null(rz_bin_dwarf_tag(0x3fff), "unknown tag");
	mu_assert_null(rz_bin_dwarf_tag(-1), "negative tag");
	mu_assert_streq(rz_bin_dwarf_attr(DW_AT_loclists_base), "DW_AT_loclists_base", "attribute");
	mu_assert_streq(rz_bin_dwarf_attr(DW_AT_APPLE_origin), "DW_AT_APPLE_origin", "sparse attribute");
	mu_assert_null(rz_bin_dwarf_attr(0x1fff), "unknown attribute");
	mu_assert_streq(rz_bin_dwarf_attr(DW_AT_data_bit_offset), "DW_AT_data_bit_offset", "bit offset");
	mu_assert_streq(rz_bin_dwarf_form(DW_FORM_addrx4), "DW_FORM_addrx4", "form");
	mu_assert_streq(rz_bin_dwarf_form(DW_FORM_GNU_strp_alt), "DW_FORM_GNU_strp_alt", "sparse form");
	mu_assert_null(rz_bin_dwarf_form(0x1000), "unknown form");
	mu_assert_streq(rz_bin_dwarf_lang_for_demangle(DW_LANG_Rust), "rust", "language for demangling");
	mu_assert_notnull(rz_bin_dwarf_lang(DW_LANG_BORLAND_Delphi), "sparse language");
	mu_assert_null(rz_bin_dwarf_op(0x1000), "unknown operation");
	mu_end;
}

static bool check_unit(ut16 version, bool is_64bit, bool big_endian, ut8 address_size) {
	Section abbrev = { .big_endian = big_endian };
	Section info = { .big_endian = big_endian };
	ABBREV(&abbrev, 1, DW_TAG_compile_unit, true,
		DW_AT_name, DW_FORM_string, DW_AT_low_pc, DW_FORM_addr, DW_AT_high_pc, DW_FORM_data8,
		DW_AT_stmt_list, version < 4 ? DW_FORM_data4 : DW_FORM_sec_offset);
	ABBREV(&abbrev, 2, DW_TAG_variable, false,
		DW_AT_location, DW_FORM_block1, DW_AT_const_value, DW_FORM_sdata, DW_AT_type, DW_FORM_ref2);
	put(&abbrev, 0, 1);

	size_t unit = unit_begin(&info, is_64bit);
	info_header(&info, version, 0, address_size, is_64bit);
	const size_t first = info.size;
	put_uleb(&info, 1);
	put_str(&info, "a.c");
	put(&info, 0x1234, address_size);
	put(&info, 0x100, 8);
	put(&info, 0x42, version >= 4 && is_64bit ? 8 : 4);
	const size_t second = info.size;
	put_uleb(&info, 2);
	put(&info, 1 + address_size, 1);
	put(&info, DW_OP_addr, 1);
	put(&info, 0x5678, address_size);
	put(&info, 0x7e, 1);
	put(&info, second, 2);
	put(&info, 0, 1);
	unit_end(&info, unit, is_64bit);

	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(dw->info, "info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 1, "units");
	mu_assert_eq(dw->info->die_count, 3, "dies");
	RzBinDwarfCompUnit *cu = unit_at(dw, 0);
	mu_assert_eq(cu->hdr.encoding.version, version, "version");
	mu_assert_eq(cu->hdr.encoding.is_64bit, is_64bit, "format");
	mu_assert_eq(cu->hdr.encoding.address_size, address_size, "address size");
	mu_assert_streq(cu->name, "a.c", "name");
	mu_assert_eq(cu->low_pc, 0x1234, "low pc");
	mu_assert_eq(cu->high_pc, 0x100, "high pc");
	mu_assert_eq(cu->stmt_list, 0x42, "line table");
	RzBinDwarfDie *die = die_at(cu, 1);
	mu_assert_eq(die->offset, second, "offset");
	mu_assert_eq(die->depth, 1, "depth");
	mu_assert_ptreq(ht_up_find(dw->info->die_by_offset, second, NULL), die, "die by offset");
	mu_assert_ptreq(ht_up_find(dw->info->die_by_offset, first, NULL), die_at(cu, 0), "die by offset");
	mu_assert_ptreq(ht_up_find(dw->info->unit_by_offset, 0, NULL), cu, "unit by offset");
	mu_assert_eq(rz_bin_dwarf_attr_sdata(rz_bin_dwarf_die_get_attr(die, DW_AT_const_value)), -2, "constant");
	mu_assert_eq(rz_bin_dwarf_attr_udata(rz_bin_dwarf_die_get_attr(die, DW_AT_type)), second, "reference");
	mu_assert_null(rz_bin_dwarf_die_get_attr(die, DW_AT_name), "missing attribute");

	const RzBinDwarfBlock *block = rz_bin_dwarf_attr_block(rz_bin_dwarf_die_get_attr(die, DW_AT_location));
	mu_assert_eq(block->length, 1 + address_size, "block");
	RzBinDwarfLocation *loc = rz_bin_dwarf_location_from_block(block, dw, cu, NULL);
	RzBinDWARFDumpOption opt = { 0 };
	char *str = rz_bin_dwarf_location_to_string(loc, &opt);
	mu_assert_streq_free(str, "address 0x5678", "address in the byte order of the section");
	rz_bin_dwarf_location_free(loc);

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_bin_dwarf_dump(dw, &sb);
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), "DW_AT_const_value [DW_FORM_sdata]\t: -2\n"), "dump");
	rz_strbuf_fini(&sb);
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_info(void) {
	for (ut16 version = 2; version <= 5; version++) {
		for (int variant = 0; variant < 8; variant++) {
			if (!check_unit(version, variant & 1, variant & 2, variant & 4 ? 4 : 8)) {
				return false;
			}
		}
	}
	mu_end;
}

bool test_dwarf_info_abbrev_codes(void) {
	// The codes are neither consecutive nor sorted
	Section abbrev = { 0 };
	Section info = { 0 };
	ABBREV(&abbrev, 7, DW_TAG_variable, false, DW_AT_name, DW_FORM_string);
	ABBREV(&abbrev, 200, DW_TAG_compile_unit, true, DW_AT_name, DW_FORM_string);
	ABBREV(&abbrev, 1, DW_TAG_base_type, false, DW_AT_byte_size, DW_FORM_data1);
	put(&abbrev, 0, 1);
	size_t unit = unit_begin(&info, false);
	info_header(&info, 4, 0, 8, false);
	put_uleb(&info, 200);
	put_str(&info, "unit");
	put_uleb(&info, 1);
	put(&info, 4, 1);
	put_uleb(&info, 7);
	put_str(&info, "variable");
	put(&info, 0, 1);
	unit_end(&info, unit, false);

	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	RzBinDwarfCompUnit *cu = unit_at(dw, 0);
	mu_assert_notnull(cu, "unit");
	mu_assert_eq(rz_vector_len(&cu->dies), 4, "dies");
	mu_assert_eq(die_at(cu, 0)->tag, DW_TAG_compile_unit, "tag");
	mu_assert_streq(cu->name, "unit", "name");
	mu_assert_eq(die_at(cu, 1)->tag, DW_TAG_base_type, "tag");
	mu_assert_eq(die_at(cu, 2)->tag, DW_TAG_variable, "tag");
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_info_padding(void) {
	// A unit can be longer than its entries
	Section abbrev = { 0 };
	Section info = { 0 };
	ABBREV(&abbrev, 1, DW_TAG_compile_unit, true, DW_AT_name, DW_FORM_string);
	put(&abbrev, 0, 1);
	size_t second = 0;
	for (size_t i = 0; i < 2; i++) {
		second = info.size;
		size_t unit = unit_begin(&info, false);
		info_header(&info, 4, 0, 8, false);
		put_uleb(&info, 1);
		put_str(&info, i ? "second" : "first");
		put(&info, 0, 5);
		unit_end(&info, unit, false);
	}
	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(dw->info, "info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 2, "units");
	mu_assert_eq(unit_at(dw, 1)->offset, second, "offset");
	mu_assert_streq(unit_at(dw, 1)->name, "second", "name");
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_info_location_encoding(void) {
	Section abbrev = { 0 };
	Section info = { 0 };
	ABBREV(&abbrev, 1, DW_TAG_variable, false, DW_AT_location, DW_FORM_sec_offset);
	put(&abbrev, 0, 1);
	for (size_t i = 0; i < 40; i++) {
		size_t unit = unit_begin(&info, i % 2);
		info_header(&info, 4, 0, i % 2 ? 4 : 8, i % 2);
		put_uleb(&info, 1);
		put(&info, 0x10 * i, i % 2 ? 8 : 4);
		unit_end(&info, unit, i % 2);
	}
	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(dw->info, "info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 40, "units");
	for (size_t i = 0; i < 40; i++) {
		mu_assert_ptreq(ht_up_find(dw->info->location_encoding, 0x10 * i, NULL),
			&unit_at(dw, i)->hdr.encoding, "encoding of the unit with the location");
	}
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_info_comp_dir(void) {
	// The first unit uses the second line table
	Section abbrev = { 0 };
	Section info = { 0 };
	ABBREV(&abbrev, 1, DW_TAG_compile_unit, false, DW_AT_comp_dir, DW_FORM_string, DW_AT_stmt_list, DW_FORM_sec_offset);
	ABBREV(&abbrev, 2, DW_TAG_compile_unit, false, DW_AT_comp_dir, DW_FORM_string);
	put(&abbrev, 0, 1);
	static const char *dirs[] = { "/a", "/b", "/c" };
	for (size_t i = 0; i < 3; i++) {
		size_t unit = unit_begin(&info, false);
		info_header(&info, 4, 0, 8, false);
		put_uleb(&info, i == 2 ? 2 : 1);
		put_str(&info, dirs[i]);
		if (i != 2) {
			put(&info, i ? 0 : 0x50, 4);
		}
		unit_end(&info, unit, false);
	}
	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(dw->info, "info");
	mu_assert_streq(ht_up_find(dw->info->comp_dir_by_offset, 0x50, NULL), "/a", "directory of the first unit");
	mu_assert_streq(ht_up_find(dw->info->comp_dir_by_offset, 0, NULL), "/b", "directory of the second unit");
	mu_assert_eq(unit_at(dw, 2)->stmt_list, UT64_MAX, "unit without a line table");
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_info_malformed(void) {
	Section abbrev = { 0 };
	ABBREV(&abbrev, 1, DW_TAG_variable, false, DW_AT_location, DW_FORM_block);
	put(&abbrev, 0, 1);

	// The end of the block wraps around at the end of the address space
	Section info = { 0 };
	size_t unit = unit_begin(&info, false);
	info_header(&info, 4, 0, 8, false);
	put_uleb(&info, 1);
	put_uleb(&info, UT64_MAX);
	unit_end(&info, unit, false);
	RzBinDWARF *dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(die_at(unit_at(dw, 0), 0), "entry");
	mu_assert_null(rz_bin_dwarf_die_get_attr(die_at(unit_at(dw, 0), 0), DW_AT_location), "block outside of the section");
	rz_bin_dwarf_free(dw);

	// Reserved values of the initial length
	info.size = 0;
	put(&info, 0xfffffff5, 4);
	info_header(&info, 4, 0, 8, false);
	put(&info, 0, 1);
	dw = dwarf_new(&abbrev, &info);
	mu_assert_notnull(dw->info, "info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 0, "unit with a reserved length");
	rz_bin_dwarf_free(dw);

	// The last string is not terminated
	Section abbrev_string = { 0 };
	ABBREV(&abbrev_string, 1, DW_TAG_compile_unit, false, DW_AT_name, DW_FORM_string);
	put(&abbrev_string, 0, 1);
	info.size = 0;
	unit = unit_begin(&info, false);
	info_header(&info, 4, 0, 8, false);
	put_uleb(&info, 1);
	PUT(&info, 'a', 'b', 'c');
	unit_end(&info, unit, false);
	dw = dwarf_new(&abbrev_string, &info);
	mu_assert_notnull(unit_at(dw, 0), "unit");
	mu_assert_null(unit_at(dw, 0)->name, "unterminated name");
	rz_bin_dwarf_free(dw);

	// The abbreviation ends in its attributes
	Section truncated = { 0 };
	PUT(&truncated, 1, DW_TAG_variable, 0, DW_AT_name, DW_FORM_string, DW_AT_type);
	mu_assert_null(rz_bin_dwarf_abbrev_new(reader(&truncated)), "truncated abbreviation");
	mu_end;
}

bool test_dwarf_str(void) {
	Section s = { 0 };
	put_str(&s, "first");
	put_str(&s, "second");
	PUT(&s, 'l', 'a', 's', 't');
	RzBinDwarfStr *str = rz_bin_dwarf_str_new(reader(&s));
	mu_assert_streq(rz_bin_dwarf_str_get(str, 0), "first", "first string");
	mu_assert_streq(rz_bin_dwarf_str_get(str, 6), "second", "second string");
	mu_assert_streq(rz_bin_dwarf_str_get(str, 8), "cond", "end of a string");
	mu_assert_null(rz_bin_dwarf_str_get(str, 13), "unterminated string");
	mu_assert_null(rz_bin_dwarf_str_get(str, s.size), "end of the section");
	mu_assert_streq(rz_bin_dwarf_str_get(str, 0), "first", "first string");
	mu_assert_null(rz_bin_dwarf_str_get(str, 1ULL << 63), "offset which does not fit into a signed number");
	mu_assert_null(rz_bin_dwarf_str_get(str, UT64_MAX), "largest offset");
	rz_bin_dwarf_str_free(str);
	mu_end;
}

bool test_dwarf_addr(void) {
	Section s = { .big_endian = true };
	put(&s, 0x1000, 4);
	put(&s, 0x2000, 4);
	RzBinDwarfAddr *addr = rz_bin_dwarf_addr_new(reader(&s));
	ut64 value = 0;
	mu_assert_true(rz_bin_dwarf_addr_get(addr, &value, 4, 0, 1), "address");
	mu_assert_eq(value, 0x2000, "address");
	mu_assert_false(rz_bin_dwarf_addr_get(addr, &value, 4, 0, 2), "index outside of the section");
	mu_assert_true(rz_bin_dwarf_addr_get(addr, &value, 4, 0, 0), "address");
	mu_assert_false(rz_bin_dwarf_addr_get(addr, &value, 4, 1ULL << 63, 0), "base outside of the section");
	mu_assert_false(rz_bin_dwarf_addr_get(addr, &value, 3, 0, 0), "unknown address size");
	rz_bin_dwarf_addr_free(addr);
	mu_end;
}

bool test_dwarf_aranges(void) {
	Section s = { 0 };
	for (int i = 0; i < 2; i++) {
		size_t set = unit_begin(&s, i);
		put(&s, 2, 2);
		put(&s, 0x30 * i, i ? 8 : 4);
		put(&s, 4, 1);
		put(&s, 0, 1);
		while ((s.size - set + (i ? 12 : 4)) % 8) {
			put(&s, 0, 1);
		}
		put(&s, 0x1000, 4);
		put(&s, 0x20, 4);
		put(&s, 0, 8);
		unit_end(&s, set, i);
	}
	RzBinDwarfARanges *aranges = rz_bin_dwarf_aranges_new(reader(&s));
	mu_assert_eq(rz_list_length(aranges->list), 2, "sets");
	RzBinDwarfARangeSet *set = rz_list_get_n(aranges->list, 1);
	mu_assert_true(set->is_64bit, "format");
	mu_assert_eq(set->debug_info_offset, 0x30, "unit");
	mu_assert_eq(set->aranges_count, 2, "ranges");
	mu_assert_eq(set->aranges[0].addr, 0x1000, "address");
	mu_assert_eq(set->aranges[0].length, 0x20, "length");
	rz_bin_dwarf_aranges_free(aranges);
	mu_end;
}

/// Header of version 4 with the directory "dir" and the file "a.c" in it, std_opcode_lengths included
static void line_header(Section *s, bool is_64bit) {
	put(s, 4, 2);
	put(s, 0, is_64bit ? 8 : 4);
	PUT(s, 1, 1, 1, 0xfb, 14, 13);
	PUT(s, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1);
	put_str(s, "dir");
	put(s, 0, 1);
	put_str(s, "a.c");
	PUT(s, 1, 0, 0);
	put(s, 0, 1);
}

static RzBinDwarfLine *line_new(const Section *s, RzBinDWARF *dw) {
	RzBinDwarfEncoding encoding = { .address_size = 8 };
	return rz_bin_dwarf_line_new(reader(s), &encoding, dw);
}

bool test_dwarf_line(void) {
	for (int variant = 0; variant < 4; variant++) {
		const bool is_64bit = variant & 1;
		Section s = { .big_endian = variant & 2 };
		for (int i = 0; i < 2; i++) {
			size_t unit = unit_begin(&s, is_64bit);
			line_header(&s, is_64bit);
			PUT(&s, 0, 9, DW_LNE_set_address);
			put(&s, 0x1000 * (i + 1), 8);
			PUT(&s, DW_LNS_advance_line, 9, DW_LNS_copy);
			// address += 1, line += 1
			PUT(&s, 13 + 14 + 6);
			PUT(&s, DW_LNS_advance_pc, 4, 0, 1, DW_LNE_end_sequence);
			// one more sequence that ends with an operation of one byte
			PUT(&s, DW_LNS_copy, DW_LNS_negate_stmt, DW_LNS_set_basic_block, DW_LNS_const_add_pc);
			unit_end(&s, unit, is_64bit);
		}
		RzBinDwarfLine *line = line_new(&s, NULL);
		mu_assert_notnull(line, "line");
		mu_assert_eq(rz_pvector_len(line->units), 2, "units");
		RzBinDwarfLineUnit *unit = rz_pvector_at(line->units, 1);
		mu_assert_eq(rz_vector_len(&unit->ops), 10, "all operations of the unit");
		mu_assert_eq(rz_vector_len(&unit->hdr.file_names), 1, "files");
		mu_assert_eq(line->lines->samples_count, 8, "samples");
		RzBinSourceLineSample *sample = &line->lines->samples[2];
		mu_assert_eq(sample->address, 0x1000, "address");
		mu_assert_eq(sample->line, 10, "line");
		mu_assert_streq(sample->file, "dir/a.c", "file");
		mu_assert_eq(line->lines->samples[3].address, 0x1001, "address");
		mu_assert_eq(line->lines->samples[3].line, 11, "line");
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		rz_bin_dwarf_line_units_dump(line, &sb);
		mu_assert_notnull(strstr(rz_strbuf_get(&sb), "DW_LNE_set_address\t0x2000\n"), "dump");
		rz_strbuf_fini(&sb);
		rz_bin_dwarf_line_free(line);
	}
	mu_end;
}

bool test_dwarf_line_define_file(void) {
	Section s = { 0 };
	size_t unit = unit_begin(&s, false);
	line_header(&s, false);
	PUT(&s, 0, 8, DW_LNE_define_file, 'b', '.', 'c', 0, 1, 0, 0);
	PUT(&s, DW_LNS_set_file, 2, DW_LNS_copy, DW_LNS_copy, DW_LNS_negate_stmt, DW_LNS_negate_stmt, DW_LNS_negate_stmt);
	unit_end(&s, unit, false);
	RzBinDwarfLine *line = line_new(&s, NULL);
	mu_assert_notnull(line, "line");
	RzBinDwarfLineUnit *lu = rz_pvector_at(line->units, 0);
	mu_assert_eq(rz_vector_len(&lu->hdr.file_names), 2, "files");
	mu_assert_eq(line->lines->samples_count, 2, "samples");
	mu_assert_streq(line->lines->samples[0].file, "dir/b.c", "file");
	rz_bin_dwarf_line_free(line);
	mu_end;
}

/// Header of version 5 until the formats of the directories
static size_t line_header_v5(Section *s) {
	size_t unit = unit_begin(s, false);
	put(s, 5, 2);
	PUT(s, 8, 0);
	put(s, 0, 4);
	PUT(s, 1, 1, 1, 0xfb, 14, 1);
	return unit;
}

bool test_dwarf_line_v5(void) {
	static const ut8 md5[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
	for (int big_endian = 0; big_endian < 2; big_endian++) {
		Section s = { .big_endian = big_endian };
		size_t unit = line_header_v5(&s);
		PUT(&s, 1, DW_LNCT_path, DW_FORM_string);
		put_uleb(&s, 2);
		put_str(&s, "/src");
		put_str(&s, "/inc");
		PUT(&s, 3, DW_LNCT_path, DW_FORM_string, DW_LNCT_directory_index, DW_FORM_udata, DW_LNCT_MD5, DW_FORM_data16);
		put_uleb(&s, 1);
		put_str(&s, "a.h");
		put_uleb(&s, 1);
		put_bytes(&s, md5, sizeof(md5));
		unit_end(&s, unit, false);
		RzBinDwarfLine *line = line_new(&s, NULL);
		mu_assert_eq(rz_pvector_len(line->units), 1, "units");
		RzBinDwarfLineUnit *lu = rz_pvector_at(line->units, 0);
		mu_assert_eq(rz_pvector_len(&lu->hdr.directories), 2, "directories");
		mu_assert_eq(rz_vector_len(&lu->hdr.file_names), 1, "files");
		RzBinDwarfFileEntry *file = rz_vector_index_ptr(&lu->hdr.file_names, 0);
		mu_assert_streq(file->path_name, "a.h", "file");
		mu_assert_memeq(file->md5, md5, sizeof(md5), "digest in the order of the section");
		RzBinDWARF dw = { 0 };
		mu_assert_streq_free(rz_bin_dwarf_file_path(&dw, lu, 0), "/inc/a.h", "path");
		mu_assert_null(rz_bin_dwarf_file_path(&dw, lu, 1), "path of an unknown file");
		rz_bin_dwarf_line_free(line);
	}

	// No byte of the section belongs to the entries, so their number is not limited by its size
	Section s = { 0 };
	size_t unit = line_header_v5(&s);
	PUT(&s, 1, DW_LNCT_path, DW_FORM_string, 0);
	PUT(&s, 1, DW_LNCT_path, DW_FORM_flag_present);
	put_uleb(&s, 1000);
	unit_end(&s, unit, false);
	RzBinDwarfLine *line = line_new(&s, NULL);
	mu_assert_eq(rz_pvector_len(line->units), 1, "units");
	RzBinDwarfLineUnit *lu = rz_pvector_at(line->units, 0);
	mu_assert_eq(rz_vector_len(&lu->hdr.file_names), 0, "empty files");
	rz_bin_dwarf_line_free(line);
	mu_end;
}

bool test_dwarf_line_malformed(void) {
	// The end of the operation wraps around at the end of the address space
	Section s = { 0 };
	size_t unit = unit_begin(&s, false);
	line_header(&s, false);
	put(&s, 0, 1);
	put_uleb(&s, UT64_MAX);
	put(&s, 0x70, 1);
	unit_end(&s, unit, false);
	RzBinDwarfLine *line = line_new(&s, NULL);
	mu_assert_eq(rz_pvector_len(line->units), 1, "units");
	RzBinDwarfLineUnit *lu = rz_pvector_at(line->units, 0);
	mu_assert_eq(rz_vector_len(&lu->ops), 0, "operation outside of the section");
	rz_bin_dwarf_line_free(line);
	mu_end;
}

bool test_dwarf_relocations_after_close(void) {
	// The file is closed when its lists are read
	RzBinDWARF *dw = rz_bin_dwarf_from_path("bins/elf/linux-example-x86-32.ko", NULL);
	mu_assert_notnull(dw, "dwarf");
	mu_assert_notnull(dw->info, "info");
	size_t count = 0;
	RzBinDwarfCompUnit *unit;
	rz_vector_foreach (&dw->info->units, unit) {
		RzBinDwarfDie *die;
		rz_vector_foreach (&unit->dies, die) {
			RzBinDwarfAttr *attr = rz_bin_dwarf_die_get_attr(die, DW_AT_ranges);
			if (attr && rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, unit, rz_bin_dwarf_attr_udata(attr))) {
				count++;
			}
		}
	}
	mu_assert_true(count > 0, "lists of ranges");
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_section_without_name(void) {
	RzBinFile bf = { .size = 4 };
	RzBinObject o = { 0 };
	bf.o = &o;
	RzBinSection section = { 0 };
	RzBinSection str = { .name = (char *)".debug_str.dwo", .paddr = 4 };
	o.sections = rz_pvector_new(NULL);
	rz_pvector_push(o.sections, &section);
	rz_pvector_push(o.sections, &str);
	// str is outside of the file
	mu_assert_null(rz_bin_dwarf_str_from_file(&bf), "section outside of the file");
	rz_pvector_free(o.sections);
	mu_end;
}

bool test_dwarf_loclists(void) {
	Section addr = { 0 };
	put(&addr, 0x500, 8);
	put(&addr, 0x1000, 8);
	Section s = { 0 };
	PUT(&s, DW_LLE_startx_length, 1, 0x10, 1, DW_OP_lit0);
	PUT(&s, DW_LLE_base_addressx, 0, DW_LLE_offset_pair, 1, 2, 1, DW_OP_lit1);
	PUT(&s, DW_LLE_default_location, 1, DW_OP_lit2, DW_LLE_end_of_list);
	const size_t unknown = s.size;
	PUT(&s, 0x42, DW_LLE_end_of_list);
	const size_t huge = s.size;
	PUT(&s, DW_LLE_default_location);
	put_uleb(&s, UT64_MAX);
	PUT(&s, DW_LLE_end_of_list);

	RzBinDwarfAddr *da = rz_bin_dwarf_addr_new(reader(&addr));
	RzBinDwarfLocLists *lists = rz_bin_dwarf_loclists_new(reader(&s), NULL);
	RzBinDwarfCompUnit cu = { .hdr.encoding = { .address_size = 8, .version = 5 } };
	RzBinDwarfLocList *list = rz_bin_dwarf_loclists_get(lists, da, &cu, 0);
	mu_assert_notnull(list, "list");
	mu_assert_eq(rz_pvector_len(&list->raw_entries), 5, "raw entries");
	mu_assert_eq(rz_pvector_len(&list->entries), 3, "entries");
	RzBinDwarfLocListEntry *entry = rz_pvector_at(&list->entries, 0);
	mu_assert_eq(entry->range.begin, 0x1000, "begin of DW_LLE_startx_length");
	mu_assert_eq(entry->range.end, 0x1010, "end of DW_LLE_startx_length");
	mu_assert_eq(entry->expression->length, 1, "expression");
	entry = rz_pvector_at(&list->entries, 1);
	mu_assert_eq(entry->range.begin, 0x501, "begin of DW_LLE_offset_pair");
	mu_assert_eq(entry->range.end, 0x502, "end of DW_LLE_offset_pair");
	mu_assert_ptreq(rz_bin_dwarf_loclists_get(lists, da, &cu, 0), list, "known list");
	mu_assert_null(rz_bin_dwarf_loclists_get(lists, da, &cu, unknown), "unknown kind of entry");
	mu_assert_null(rz_bin_dwarf_loclists_get(lists, da, &cu, huge), "expression outside of the section");
	mu_assert_null(rz_bin_dwarf_loclists_get(lists, da, &cu, UT64_MAX), "offset outside of the section");
	rz_bin_dwarf_loclists_free(lists);
	rz_bin_dwarf_addr_free(da);
	mu_end;
}

bool test_dwarf_address_size(void) {
	// No address is read, so the size in the header of the unit is not checked
	Section s = { 0 };
	PUT(&s, DW_LLE_offset_pair, 0x80, 0x2, 0x81, 0x2, 0, DW_LLE_end_of_list);
	RzBinDwarfLocLists *lists = rz_bin_dwarf_loclists_new(reader(&s), NULL);
	RzBinDwarfCompUnit cu = { .hdr.encoding = { .address_size = 9, .version = 5 }, .low_pc = 0x1000 };
	RzBinDwarfLocList *list = rz_bin_dwarf_loclists_get(lists, NULL, &cu, 0);
	mu_assert_notnull(list, "list");
	mu_assert_eq(rz_pvector_len(&list->entries), 1, "entries");
	RzBinDwarfLocListEntry *entry = rz_pvector_at(&list->entries, 0);
	mu_assert_eq(entry->range.begin, 0x1100, "begin");
	mu_assert_eq(entry->range.end, 0x1101, "end");
	rz_bin_dwarf_loclists_free(lists);

	s.data[0] = DW_RLE_offset_pair;
	s.data[5] = DW_RLE_end_of_list;
	RzBinDwarfRngLists *ranges = rz_bin_dwarf_rnglists_new(reader(&s), NULL);
	RzBinDwarfRngList *rng = rz_bin_dwarf_rnglists_get(ranges, NULL, &cu, 0);
	mu_assert_notnull(rng, "list");
	RzBinDwarfRange *range = rz_pvector_at(&rng->entries, 0);
	mu_assert_notnull(range, "range");
	mu_assert_eq(range->begin, 0x1100, "begin");
	mu_assert_eq(range->end, 0x1101, "end");
	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	dw->rnglists = ranges;
	rz_bin_dwarf_free(dw);
	mu_end;
}

/// A file with one section
static RzBinFile *file_new(RzBinSection *section, const Section *content) {
	RzBinFile *bf = RZ_NEW0(RzBinFile);
	bf->size = content->size;
	bf->buf = rz_buf_new_with_bytes(content->data, content->size);
	bf->o = RZ_NEW0(RzBinObject);
	bf->o->info = RZ_NEW0(RzBinInfo);
	bf->o->info->bits = 64;
	bf->o->relocs = RZ_NEW0(RzBinRelocStorage);
	bf->o->sections = rz_pvector_new(NULL);
	section->size = content->size;
	rz_pvector_push(bf->o->sections, section);
	return bf;
}

static void file_free(RzBinFile *bf) {
	rz_pvector_free(bf->o->sections);
	free(bf->o->relocs);
	free(bf->o->info);
	free(bf->o);
	rz_buf_free(bf->buf);
	free(bf);
}

/// Header of a section which is compressed with ZSTD
static void put_chdr(Section *s, ut64 size) {
	put(s, 2, 4);
	put(s, 0, 4);
	put(s, size, 8);
	put(s, 1, 8);
}

bool test_dwarf_section_compressed(void) {
	Section s = { 0 };
	put_chdr(&s, 6);
	PUT(&s, 0x28, 0xb5, 0x2f, 0xfd, 0x20, 6, 0x31, 0, 0, 'h', 'e', 'l', 'l', 'o', 0);
	RzBinSection section = { .name = ".debug_str", .flags = 1 << 11 };
	RzBinFile *bf = file_new(&section, &s);
	RzBinDwarfStr *str = rz_bin_dwarf_str_from_file(bf);
	mu_assert_notnull(str, "compressed section");
	mu_assert_streq(rz_bin_dwarf_str_get(str, 0), "hello", "string");
	rz_bin_dwarf_str_free(str);
	file_free(bf);

	// Without content, this only fails if leaks are detected
	s.size = 0;
	put_chdr(&s, 0);
	PUT(&s, 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0, 1, 0, 0);
	bf = file_new(&section, &s);
	mu_assert_null(rz_bin_dwarf_str_from_file(bf), "empty section");
	file_free(bf);
	mu_end;
}

bool test_dwarf_empty_build_id(void) {
	Section s = { 0 };
	put(&s, 4, 4);
	put(&s, 0, 4);
	put(&s, 3, 4);
	put_str(&s, "GNU");
	RzBinSection section = { .name = ".note.gnu.build-id" };
	RzBinFile *bf = file_new(&section, &s);
	RzList *directories = rz_list_newf(NULL);
	mu_assert_null(rz_bin_dwarf_search_debug_file_directory(bf, directories), "file without a build id");
	rz_list_free(directories);
	file_free(bf);
	mu_end;
}

bool test_dwarf_line_relocation(void) {
	Section s = { 0 };
	size_t unit = unit_begin(&s, false);
	line_header(&s, false);
	PUT(&s, 0, 9, DW_LNE_set_address);
	const size_t operand = s.size;
	put(&s, 0, 8);
	PUT(&s, DW_LNS_copy, DW_LNS_negate_stmt, DW_LNS_negate_stmt, DW_LNS_negate_stmt);
	unit_end(&s, unit, false);
	RzBinSection section = { .name = ".debug_line", .vaddr = 0x100 };
	RzBinFile *bf = file_new(&section, &s);
	RzBinReloc reloc = { .section_vaddr = 0x100, .vaddr = 0x100 + operand, .addend = 0x1234 };
	RzBinReloc *relocs[] = { &reloc, &reloc };
	bf->o->relocs->relocs = relocs;
	bf->o->relocs->relocs_count = 2;
	RzBinDwarfLine *line = rz_bin_dwarf_line_from_file(NULL, bf);
	mu_assert_notnull(line, "line");
	mu_assert_eq(line->lines->samples_count, 1, "samples");
	mu_assert_eq(line->lines->samples[0].address, 0x1234, "relocated operand of DW_LNE_set_address");
	rz_bin_dwarf_line_free(line);
	file_free(bf);
	mu_end;
}

static const RzBinDWARFDumpOption eval_opt = {
	.expr_sep = ",",
	.composite_sep = ",",
	.value_detail = true,
};

/// Evaluates an expression in a unit with 8 byte addresses and the base types at the offsets of eval_dwarf()
static char *eval_in(const RzBinDWARF *dw, const RzBinDwarfDie *fn, const ut8 *expr, size_t size) {
	RzBinDwarfCompUnit unit = { .hdr.encoding = { .address_size = 8, .version = 4 } };
	RzBinDwarfBlock block = { .data = (ut8 *)expr, .length = size };
	RzBinDwarfLocation *loc = rz_bin_dwarf_location_from_block(&block, dw, dw->info ? unit_at(dw, 0) : &unit, fn);
	char *str = loc ? rz_bin_dwarf_location_to_string(loc, &eval_opt) : NULL;
	rz_bin_dwarf_location_free(loc);
	return str;
}

#define assert_eval_in(dw, fn, expected, ...) \
	do { \
		const ut8 expr_[] = { __VA_ARGS__ }; \
		char *str_ = eval_in(dw, fn, expr_, sizeof(expr_)); \
		mu_assert_streq_free(str_, expected, #__VA_ARGS__); \
	} while (0)

#define assert_eval(expected, ...) assert_eval_in(&dw, NULL, expected, __VA_ARGS__)

bool test_dwarf_eval(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("address 0x5", DW_OP_lit5);
	assert_eval("reg3", DW_OP_reg3);
	assert_eval("reg4-2", DW_OP_breg4, 0x7e);
	assert_eval("CFA+0", DW_OP_call_frame_cfa);
	assert_eval(" 0x0102", DW_OP_implicit_value, 2, 1, 2);
	assert_eval("<evaluation waiting>", DW_OP_lit1, DW_OP_deref);
	assert_eval("<evaluation waiting>", DW_OP_fbreg, 0);
	assert_eval("<decoding error>", DW_OP_addr, 0);
	assert_eval("composite: [(.0, 32): reg1,(.0, 32): reg2]", DW_OP_reg1, DW_OP_piece, 4, DW_OP_reg2, DW_OP_piece, 4);
	assert_eval("stack+7 : GENERIC", DW_OP_lit3, DW_OP_plus_uconst, 4, DW_OP_stack_value);
	assert_eval("stack+3 : GENERIC", DW_OP_lit3, DW_OP_lit4, DW_OP_swap, DW_OP_stack_value);
	assert_eval("stack+3 : GENERIC", DW_OP_lit3, DW_OP_lit4, DW_OP_over, DW_OP_stack_value);
	mu_end;
}

bool test_dwarf_eval_constants(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("stack+fffffffffffffffe : GENERIC", DW_OP_const1s, 0xfe, DW_OP_stack_value);
	assert_eval("stack+fffffffffffffffe : GENERIC", DW_OP_consts, 0x7e, DW_OP_stack_value);
	assert_eval("stack+80 : GENERIC", DW_OP_consts, 0x80, 0x01, DW_OP_stack_value);
	mu_end;
}

bool test_dwarf_eval_operand_order(void) {
	// The second entry of the stack is the left operand
	RzBinDWARF dw = { 0 };
	assert_eval("stack+2 : GENERIC", DW_OP_lit5, DW_OP_lit3, DW_OP_minus, DW_OP_stack_value);
	assert_eval("stack+3 : GENERIC", DW_OP_lit12, DW_OP_lit4, DW_OP_div, DW_OP_stack_value);
	assert_eval("stack+2 : GENERIC", DW_OP_lit14, DW_OP_lit4, DW_OP_mod, DW_OP_stack_value);
	assert_eval("stack+10 : GENERIC", DW_OP_lit1, DW_OP_lit4, DW_OP_shl, DW_OP_stack_value);
	assert_eval("stack+2 : GENERIC", DW_OP_lit16, DW_OP_lit3, DW_OP_shr, DW_OP_stack_value);
	assert_eval("stack+fffffffffffffffe : GENERIC", DW_OP_const1s, 0xf8, DW_OP_lit2, DW_OP_shra, DW_OP_stack_value);
	assert_eval("stack+1 : GENERIC", DW_OP_lit5, DW_OP_lit3, DW_OP_gt, DW_OP_stack_value);
	assert_eval("stack+1 : GENERIC", DW_OP_lit5, DW_OP_lit3, DW_OP_ge, DW_OP_stack_value);
	assert_eval("stack+0 : GENERIC", DW_OP_lit5, DW_OP_lit3, DW_OP_lt, DW_OP_stack_value);
	assert_eval("stack+0 : GENERIC", DW_OP_lit5, DW_OP_lit3, DW_OP_le, DW_OP_stack_value);
	mu_end;
}

bool test_dwarf_eval_rot(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("stack+2 : GENERIC", DW_OP_lit1, DW_OP_lit2, DW_OP_lit3, DW_OP_rot, DW_OP_stack_value);
	assert_eval("stack+1 : GENERIC", DW_OP_lit1, DW_OP_lit2, DW_OP_lit3, DW_OP_rot, DW_OP_drop, DW_OP_stack_value);
	assert_eval("stack+3 : GENERIC", DW_OP_lit1, DW_OP_lit2, DW_OP_lit3, DW_OP_rot, DW_OP_drop, DW_OP_drop, DW_OP_stack_value);
	// Values which are locations are freed when there are too few of them
	assert_eval("empty", DW_OP_breg1, 0, DW_OP_swap);
	assert_eval("empty", DW_OP_breg1, 0, DW_OP_breg2, 0, DW_OP_rot);
	mu_end;
}

bool test_dwarf_eval_branch(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("stack+1 : GENERIC", DW_OP_lit1, DW_OP_skip, 1, 0, DW_OP_lit2, DW_OP_stack_value);
	assert_eval("stack+7 : GENERIC", DW_OP_lit7, DW_OP_lit1, DW_OP_bra, 1, 0, DW_OP_lit9, DW_OP_stack_value);
	assert_eval("stack+9 : GENERIC", DW_OP_lit7, DW_OP_lit0, DW_OP_bra, 1, 0, DW_OP_lit9, DW_OP_stack_value);
	// before the begin of the expression
	assert_eval("empty", DW_OP_lit1, DW_OP_skip, 0xf0, 0xff, DW_OP_stack_value);
	mu_end;
}

bool test_dwarf_eval_endless(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("empty", DW_OP_skip, 0xfd, 0xff);
	assert_eval("empty", DW_OP_lit1, DW_OP_bra, 0xfc, 0xff);
	mu_end;
}

bool test_dwarf_eval_overflow(void) {
	RzBinDWARF dw = { 0 };
	assert_eval("stack+8000000000000000 : GENERIC",
		DW_OP_const8u, 0, 0, 0, 0, 0, 0, 0, 0x80, DW_OP_const1s, 0xff, DW_OP_div, DW_OP_stack_value);
	assert_eval("stack+8000000000000000 : GENERIC",
		DW_OP_const8u, 0, 0, 0, 0, 0, 0, 0, 0x80, DW_OP_abs, DW_OP_stack_value);
	assert_eval("empty", DW_OP_lit1, DW_OP_lit0, DW_OP_div, DW_OP_stack_value);
	mu_end;
}

/// The base types int, unsigned char and signed char, and a function with an expression as its frame base
static RzBinDWARF *eval_dwarf(ut8 offsets[4], const ut8 *frame_base, size_t frame_base_size) {
	Section abbrev = { 0 };
	Section info = { 0 };
	ABBREV(&abbrev, 1, DW_TAG_base_type, false, DW_AT_encoding, DW_FORM_data1, DW_AT_byte_size, DW_FORM_data1);
	ABBREV(&abbrev, 2, DW_TAG_subprogram, false, DW_AT_frame_base, DW_FORM_exprloc);
	put(&abbrev, 0, 1);
	size_t unit = unit_begin(&info, false);
	info_header(&info, 4, 0, 8, false);
	static const ut8 types[][2] = { { DW_ATE_signed, 4 }, { DW_ATE_unsigned, 1 }, { DW_ATE_signed, 1 } };
	for (size_t i = 0; i < 3; i++) {
		offsets[i] = info.size;
		PUT(&info, 1, types[i][0], types[i][1]);
	}
	offsets[3] = info.size;
	put_uleb(&info, 2);
	put_uleb(&info, frame_base_size);
	put_bytes(&info, frame_base, frame_base_size);
	unit_end(&info, unit, false);
	return dwarf_new(&abbrev, &info);
}

bool test_dwarf_eval_typed(void) {
	ut8 types[4];
	static const ut8 frame_base[] = { DW_OP_call_frame_cfa };
	RzBinDWARF *dw = eval_dwarf(types, frame_base, sizeof(frame_base));
	mu_assert_notnull(dw->info, "info");
	const ut8 i32 = types[0];
	const ut8 u8 = types[1];
	const ut8 i8 = types[2];
	assert_eval_in(dw, NULL, "stack-2 : I32", DW_OP_const_type, i32, 4, 0xfe, 0xff, 0xff, 0xff, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack-2 : I8", DW_OP_const_type, i8, 1, 0xfe, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack+254 : U8", DW_OP_const_type, u8, 1, 0xfe, DW_OP_stack_value);
	// Results have the type of the operands
	assert_eval_in(dw, NULL, "stack+2 : I32", DW_OP_const_type, i32, 4, 0xfe, 0xff, 0xff, 0xff, DW_OP_abs, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack+2 : I8", DW_OP_const_type, i8, 1, 0xfe, DW_OP_neg, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack+1 : U8", DW_OP_const_type, u8, 1, 0xfe, DW_OP_not, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack+1 : U8", DW_OP_const_type, u8, 1, 0xfe, DW_OP_plus_uconst, 3, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack-5 : I8", DW_OP_const_type, i8, 1, 0xfe, DW_OP_const_type, i8, 1, 3, DW_OP_minus, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack-6 : I8", DW_OP_const_type, i8, 1, 0xfe, DW_OP_const_type, i8, 1, 3, DW_OP_mul, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack-2 : I8", DW_OP_const_type, i8, 1, 0xfa, DW_OP_const_type, i8, 1, 3, DW_OP_div, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack-1 : I8", DW_OP_const_type, i8, 1, 0xf9, DW_OP_const_type, i8, 1, 3, DW_OP_mod, DW_OP_stack_value);
	// INT32_MIN / -1 and INT32_MIN % -1
	assert_eval_in(dw, NULL, "stack-2147483648 : I32",
		DW_OP_const_type, i32, 4, 0, 0, 0, 0x80, DW_OP_const_type, i32, 4, 0xff, 0xff, 0xff, 0xff, DW_OP_div, DW_OP_stack_value);
	assert_eval_in(dw, NULL, "stack+0 : I32",
		DW_OP_const_type, i32, 4, 0, 0, 0, 0x80, DW_OP_const_type, i32, 4, 0xff, 0xff, 0xff, 0xff, DW_OP_mod, DW_OP_stack_value);
	assert_eval_in(dw, die_at(unit_at(dw, 0), 3), "CFA+5", DW_OP_fbreg, 5);
	rz_bin_dwarf_free(dw);
	mu_end;
}

bool test_dwarf_eval_frame_base_recursion(void) {
	// The frame base depends on itself
	ut8 types[4];
	static const ut8 frame_base[] = { DW_OP_fbreg, 0 };
	RzBinDWARF *dw = eval_dwarf(types, frame_base, sizeof(frame_base));
	assert_eval_in(dw, die_at(unit_at(dw, 0), 3), "<evaluation waiting>", DW_OP_fbreg, 5);
	rz_bin_dwarf_free(dw);
	mu_end;
}

/// Evaluates an expression with a value on the stack
static char *eval_from(RzBinDwarfValue value, const ut8 *expr, size_t size) {
	RzBinDWARF dw = { 0 };
	RzBinDwarfCompUnit unit = { .hdr.encoding = { .address_size = 8, .version = 4 } };
	RzBinEndianReader block = { .data = (ut8 *)expr, .length = size };
	RzBinDwarfEvaluation *eval = rz_bin_dwarf_evaluation_new(&block, &dw, &unit, NULL);
	eval->state.start = &value;
	RzBinDwarfEvaluationResult result = { 0 };
	char *str = NULL;
	if (rz_bin_dwarf_evaluation_evaluate(eval, &result) && result.kind == EvaluationResult_COMPLETE) {
		RzBinDwarfPiece *piece = rz_vector_head(rz_bin_dwarf_evaluation_result(eval));
		str = rz_bin_dwarf_location_to_string(piece->location, &eval_opt);
	}
	rz_bin_dwarf_evaluation_free(eval);
	return str;
}

bool test_dwarf_eval_start(void) {
	static const ut8 neg[] = { DW_OP_neg, DW_OP_stack_value };
	static const ut8 convert[] = { DW_OP_convert, 0, DW_OP_stack_value };
	RzBinDwarfValue value = { .type = RzBinDwarfValueType_F32, .f32 = 1.5 };
	mu_assert_streq_free(eval_from(value, neg, sizeof(neg)), "stack-1.500000 : F32", "negated float");
	mu_assert_streq_free(eval_from(value, convert, sizeof(convert)), "stack+1 : GENERIC", "converted float");
	value.type = RzBinDwarfValueType_F64;
	value.f64 = 1e300;
	mu_assert_streq_free(eval_from(value, convert, sizeof(convert)), "stack+ffffffffffffffff : GENERIC", "large float");
	value.f64 = -2;
	mu_assert_streq_free(eval_from(value, convert, sizeof(convert)), "stack+0 : GENERIC", "negative float");
	value.type = RzBinDwarfValueType_I64;
	value.i64 = INT64_MIN;
	mu_assert_streq_free(eval_from(value, neg, sizeof(neg)), "stack-9223372036854775808 : I64", "smallest number");
	mu_end;
}

bool test_dwarf_expression_dump(void) {
	static const ut8 expr[] = { DW_OP_xderef, DW_OP_skip, 3, 0, DW_OP_consts, 0x7f, DW_OP_nop };
	RzBinDwarfEncoding encoding = { .address_size = 8, .version = 4 };
	RzBinDwarfBlock block = { .data = (ut8 *)expr, .length = sizeof(expr) };
	mu_assert_streq_free(rz_bin_dwarf_expression_to_string(&encoding, &block, &eval_opt),
		"expressions: [DW_OP_xderef base_type: 0x0, size: 8, space: 1,DW_OP_skip 3,DW_OP_consts 0xffffffffffffffff,DW_OP_nop]",
		"expression");
	mu_end;
}

bool test_dwarf_location_clone(void) {
	RzBinDwarfLocation *outer = RZ_NEW0(RzBinDwarfLocation);
	RzBinDwarfLocation *inner = RZ_NEW0(RzBinDwarfLocation);
	RzBinDwarfPiece piece = { .location = inner, .has_size_in_bits = true, .size_in_bits = 8 };
	inner->kind = RzBinDwarfLocationKind_COMPOSITE;
	inner->composite = rz_vector_new(sizeof(RzBinDwarfPiece), NULL, NULL);
	outer->kind = RzBinDwarfLocationKind_COMPOSITE;
	outer->composite = rz_vector_new(sizeof(RzBinDwarfPiece), NULL, NULL);
	rz_vector_push(outer->composite, &piece);
	RzBinDwarfLocation *clone = rz_bin_dwarf_location_clone(outer);
	mu_assert_notnull(clone, "clone");
	RzBinDwarfPiece *copy = rz_vector_index_ptr(clone->composite, 0);
	mu_assert_ptrneq(copy->location, inner, "location of the piece");
	mu_assert_ptrneq(copy->location->composite, inner->composite, "pieces of the piece");
	rz_bin_dwarf_location_free(copy->location);
	rz_bin_dwarf_location_free(clone);
	rz_bin_dwarf_location_free(inner);
	rz_bin_dwarf_location_free(outer);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dwarf_layout);
	mu_run_test(test_dwarf_enum);
	mu_run_test(test_dwarf_info);
	mu_run_test(test_dwarf_info_abbrev_codes);
	mu_run_test(test_dwarf_info_padding);
	mu_run_test(test_dwarf_info_location_encoding);
	mu_run_test(test_dwarf_info_comp_dir);
	mu_run_test(test_dwarf_info_malformed);
	mu_run_test(test_dwarf_str);
	mu_run_test(test_dwarf_addr);
	mu_run_test(test_dwarf_aranges);
	mu_run_test(test_dwarf_line);
	mu_run_test(test_dwarf_line_define_file);
	mu_run_test(test_dwarf_line_v5);
	mu_run_test(test_dwarf_line_malformed);
	mu_run_test(test_dwarf_line_relocation);
	mu_run_test(test_dwarf_relocations_after_close);
	mu_run_test(test_dwarf_section_without_name);
	mu_run_test(test_dwarf_section_compressed);
	mu_run_test(test_dwarf_empty_build_id);
	mu_run_test(test_dwarf_eval_start);
	mu_run_test(test_dwarf_loclists);
	mu_run_test(test_dwarf_address_size);
	mu_run_test(test_dwarf_eval);
	mu_run_test(test_dwarf_eval_constants);
	mu_run_test(test_dwarf_eval_operand_order);
	mu_run_test(test_dwarf_eval_rot);
	mu_run_test(test_dwarf_eval_branch);
	mu_run_test(test_dwarf_eval_endless);
	mu_run_test(test_dwarf_eval_overflow);
	mu_run_test(test_dwarf_eval_typed);
	mu_run_test(test_dwarf_eval_frame_base_recursion);
	mu_run_test(test_dwarf_expression_dump);
	mu_run_test(test_dwarf_location_clone);
	return tests_passed != tests_run;
}

mu_main(all_tests)
