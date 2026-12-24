// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// A location list, and the index of the unit which uses it.
@(private = "file")
Location_Use :: struct {
	offset:     u64,
	unit_index: u64,
}

@(private = "file")
Unit_Parser :: struct {
	info:           ^Dwarf_Info,
	dw:             ^Dwarf,
	// Elements are of type Location_Use. The encoding of a unit is only known by
	// its address when all units are in the vector.
	location_uses:  util.Vector,
	// Offset of a table to ^util.HtUP, code to ^Dwarf_Abbrev_Decl. It only has
	// the tables without consecutive codes.
	codes_by_table: ^util.HtUP,
}

@(private = "file")
release_die :: proc "c" (element, user: rawptr) {
	util.rz_vector_fini(&(^Dwarf_Die)(element).attrs)
}

@(private = "file")
release_unit :: proc "c" (element, user: rawptr) {
	util.rz_vector_fini(&(^Dwarf_Unit)(element).dies)
}

@(private = "file")
release_table :: proc "c" (table: rawptr) {
	util.ht_up_free((^util.HtUP)(table))
}

// Offset of the end of the unit, which can be beyond the section.
@(private = "file")
unit_end :: #force_inline proc "contextless" (unit: ^Dwarf_Unit) -> u64 {
	return unit.offset + unit.hdr.length + (12 if unit.hdr.encoding.is_64bit else 4)
}

@(private = "file")
apply_attribute :: proc "contextless" (parser: ^Unit_Parser, unit: ^Dwarf_Unit, attribute: ^Dwarf_Attribute) {
	dw := parser.dw
	value := attribute.value.unsigned
	#partial switch attribute.at {
	case .Name:
		unit.name = rz_bin_dwarf_attr_string(attribute, dw, unit.str_offsets_base)
	case .Comp_Dir:
		unit.comp_dir = rz_bin_dwarf_attr_string(attribute, dw, unit.str_offsets_base)
	case .Producer:
		unit.producer = rz_bin_dwarf_attr_string(attribute, dw, unit.str_offsets_base)
	case .GNU_Dwo_Name, .Dwo_Name:
		unit.dwo_name = rz_bin_dwarf_attr_string(attribute, dw, unit.str_offsets_base)
	case .Language:
		unit.language = Dwarf_Language(u32(value))
	case .Low_Pc:
		unit.low_pc = dwarf_attribute_address(attribute, dw, unit.hdr.encoding.address_size, unit.addr_base)
	case .High_Pc:
		unit.high_pc = dwarf_attribute_address(attribute, dw, unit.hdr.encoding.address_size, unit.addr_base)
	case .Stmt_List:
		unit.stmt_list = value
	case .Str_Offsets_Base:
		unit.str_offsets_base = value
	case .GNU_Addr_Base, .Addr_Base:
		unit.addr_base = value
	case .Loclists_Base:
		unit.loclists_base = value
	case .Rnglists_Base:
		unit.rnglists_base = value
	}
	if (attribute.at == .Comp_Dir || attribute.at == .Stmt_List) &&
	   unit.stmt_list < max(u64) &&
	   unit.comp_dir != nil {
		util.ht_up_insert(parser.info.comp_dir_by_offset, unit.stmt_list, rawptr(unit.comp_dir))
	}
}

// Other attributes of the unit depend on these.
@(private = "file", rodata)
BASE_ATTRIBUTES := [?]Dwarf_Attribute_Name {
	.Str_Offsets_Base,
	.Addr_Base,
	.GNU_Addr_Base,
	.Loclists_Base,
	.Rnglists_Base,
}

@(private = "file")
read_attributes :: proc "contextless" (
	parser: ^Unit_Parser,
	unit: ^Dwarf_Unit,
	die: ^Dwarf_Die,
	decl: ^Dwarf_Abbrev_Decl,
) {
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"0x%llx:\t%s%s [%lld] %s\n",
			die.offset,
			util.rz_str_indent(c.int(die.depth)),
			rz_bin_dwarf_tag(die.tag),
			die.abbrev_code,
			rz_bin_dwarf_children(die.has_children),
		)
	}
	reader := parser.info.R
	for &spec in vector_elements(&decl.defs, Dwarf_Attribute_Spec) {
		attribute := Dwarf_Attribute {
			at   = spec.at,
			form = spec.form,
		}
		if !dwarf_read_attribute_value(
			reader,
			spec.form,
			unit.hdr.encoding,
			unit.offset,
			spec.special,
			&attribute.value,
		) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"DWARF: failed attr: 0x%llx %s [%s]\n",
				die.offset,
				rz_bin_dwarf_attr(spec.at),
				rz_bin_dwarf_form(spec.form),
			)
			continue
		}
		#partial switch spec.at {
		case .Sibling:
			die.sibling = attribute.value.unsigned
		case .Location:
			#partial switch attribute.value.kind {
			case .Loclist_Ptr, .Reference, .UConstant, .Sec_Offset:
				use := Location_Use{attribute.value.unsigned, unit.index}
				util.rz_vector_push(&parser.location_uses, &use)
			}
		}
		util.rz_vector_push(&die.attrs, &attribute)
	}

	if die.tag == .Compile_Unit || die.tag == .Skeleton_Unit {
		for name in BASE_ATTRIBUTES {
			if attribute := rz_bin_dwarf_die_get_attr(die, name); attribute != nil {
				apply_attribute(parser, unit, attribute)
			}
		}
		for &attribute in vector_elements(&die.attrs, Dwarf_Attribute) {
			apply_attribute(parser, unit, &attribute)
		}
	}
}

// Returns the declarations of the table by their code. The first one with a
// code wins.
@(private = "file")
codes_of_table :: proc "contextless" (parser: ^Unit_Parser, table: ^Dwarf_Abbrev_Table) -> ^util.HtUP {
	codes := (^util.HtUP)(util.ht_up_find(parser.codes_by_table, u64(table.offset), nil))
	if codes != nil {
		return codes
	}
	codes = util.ht_up_new(nil, nil)
	if codes == nil {
		return nil
	}
	for &decl in vector_elements(&table.abbrevs, Dwarf_Abbrev_Decl) {
		util.ht_up_insert(codes, decl.code, &decl)
	}
	util.ht_up_insert(parser.codes_by_table, u64(table.offset), codes)
	return codes
}

@(private = "file")
decl_by_code :: proc "contextless" (
	parser: ^Unit_Parser,
	table: ^Dwarf_Abbrev_Table,
	code: u64,
) -> ^Dwarf_Abbrev_Decl {
	// Compilers number the declarations consecutively.
	if code <= u64(table.abbrevs.len) {
		decl := &([^]Dwarf_Abbrev_Decl)(table.abbrevs.a)[code - 1]
		if decl.code == code {
			return decl
		}
	}
	codes := codes_of_table(parser, table)
	return (^Dwarf_Abbrev_Decl)(util.ht_up_find(codes, code, nil)) if codes != nil else nil
}

// Reads the entries of the unit, until its end or the first malformed one.
@(private = "file")
read_dies :: proc "contextless" (parser: ^Unit_Parser, unit: ^Dwarf_Unit, table: ^Dwarf_Abbrev_Table) {
	reader := parser.info.R
	end := unit_end(unit)
	depth := 0
	for reader.offset < end {
		offset := reader.offset
		code, ok := reader_read_unsigned(reader)
		if !ok {
			return
		}
		die := Dwarf_Die {
			offset      = offset,
			unit_offset = c.size_t(unit.offset),
			index       = unit.dies.len,
			depth       = c.size_t(depth),
			abbrev_code = code,
		}
		if code == 0 {
			// It ends a list of children, and is an entry on its own.
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"0x%llx:\t%sNULL\n",
					offset,
					util.rz_str_indent(c.int(depth)),
				)
			}
			util.rz_vector_push(&unit.dies, &die)
			depth -= 1
			if depth <= 0 {
				return
			}
			continue
		}
		decl := decl_by_code(parser, table, code)
		if decl == nil {
			return
		}
		if decl.defs.len != 0 {
			util.rz_vector_init(&die.attrs, size_of(Dwarf_Attribute), nil, nil)
			util.rz_vector_reserve(&die.attrs, decl.defs.len)
		}
		die.tag = decl.tag
		die.has_children = decl.has_children
		if die.has_children == .Yes {
			depth += 1
		}
		read_attributes(parser, unit, &die, decl)
		util.rz_vector_push(&unit.dies, &die)
	}
}

// A unit of a split file has the same bases as its skeleton in the main file.
@(private = "file")
copy_from_skeleton :: proc "contextless" (unit: ^Dwarf_Unit, parent: ^Dwarf_Info) {
	for &skeleton in vector_elements(&parent.units, Dwarf_Unit) {
		if skeleton.hdr.ut != .Skeleton || skeleton.hdr.dwo_id != unit.hdr.dwo_id {
			continue
		}
		unit.str_offsets_base = skeleton.str_offsets_base
		unit.addr_base = skeleton.addr_base
		unit.loclists_base = skeleton.loclists_base
		unit.rnglists_base = skeleton.rnglists_base
		unit.stmt_list = skeleton.stmt_list
		unit.comp_dir = skeleton.comp_dir
		unit.low_pc = skeleton.low_pc
		unit.high_pc = skeleton.high_pc
	}
}

@(private = "file")
read_header :: proc "contextless" (parser: ^Unit_Parser, unit: ^Dwarf_Unit) -> (ok: bool) {
	reader := parser.info.R
	header := &unit.hdr
	length, is_64bit := reader_read_initial_length(reader) or_return
	header.length = length
	header.encoding.is_64bit = c.bool(is_64bit)
	if length > reader_remaining(reader) {
		return false
	}
	start := reader.offset
	header.encoding.version = reader_read(reader, u16) or_return
	if header.encoding.version == 5 {
		header.ut = Dwarf_Unit_Type(reader_read(reader, u8) or_return)
		header.encoding.address_size = reader_read(reader, u8) or_return
		header.abbrev_offset = reader_read_offset(reader, is_64bit) or_return
		#partial switch header.ut {
		case .Skeleton, .Split_Compile:
			header.dwo_id = reader_read(reader, u64) or_return
		case .Type, .Split_Type:
			header.type_sig = reader_read(reader, u64) or_return
			header.type_offset = reader_read_offset(reader, is_64bit) or_return
		}
		if parent := parser.dw.parent; header.ut == .Split_Compile && parent != nil && parent.info != nil {
			copy_from_skeleton(unit, parent.info)
		}
	} else {
		header.abbrev_offset = reader_read_offset(reader, is_64bit) or_return
		header.encoding.address_size = reader_read(reader, u8) or_return
	}
	header.header_size = reader.offset - start
	return true
}

// Reads the units until one of them is malformed. Returns false if the
// abbreviations of a unit are missing.
@(private = "file")
read_units :: proc "contextless" (parser: ^Unit_Parser) -> bool {
	info := parser.info
	reader := info.R
	for index: u64 = 0; reader.offset < reader.length; index += 1 {
		unit := Dwarf_Unit {
			offset    = reader.offset,
			stmt_list = max(u64),
			index     = index,
		}
		util.rz_vector_init(&unit.dies, size_of(Dwarf_Die), release_die, nil)
		if !read_header(parser, &unit) {
			return true
		}
		table := (^Dwarf_Abbrev_Table)(
			util.ht_up_find(parser.dw.abbrev.by_offset, unit.hdr.abbrev_offset, nil),
		)
		if table == nil {
			return false
		}
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"0x%llx:\tcompile unit length = 0x%llx, abbr_offset: 0x%llx\n",
				unit.offset,
				unit.hdr.length,
				unit.hdr.abbrev_offset,
			)
		}
		read_dies(parser, &unit, table)
		info.die_count += unit.dies.len
		util.rz_vector_push(&info.units, &unit)
		// There can be padding after the entries.
		reader.offset = max(reader.offset, unit_end(&unit))
	}
	return true
}

// Returns the first attribute with the name, or nil.
@(export)
rz_bin_dwarf_die_get_attr :: proc "c" (die: ^Dwarf_Die, name: Dwarf_Attribute_Name) -> ^Dwarf_Attribute {
	if !util.precondition(die != nil) {
		return nil
	}
	for &attribute in vector_elements(&die.attrs, Dwarf_Attribute) {
		if attribute.at == name {
			return &attribute
		}
	}
	return nil
}

@(export)
rz_bin_dwarf_info_free :: proc "c" (info: ^Dwarf_Info) {
	if info == nil {
		return
	}
	reader_free(info.R)
	util.rz_vector_fini(&info.units)
	util.ht_up_free(info.comp_dir_by_offset)
	util.ht_up_free(info.die_by_offset)
	util.ht_up_free(info.unit_by_offset)
	util.ht_up_free(info.location_encoding)
	util.free(info)
}

@(private = "file")
read_info :: proc "contextless" (info: ^Dwarf_Info, dw: ^Dwarf) -> bool {
	parser := Unit_Parser {
		info           = info,
		dw             = dw,
		codes_by_table = util.ht_up_new(nil, release_table),
	}
	util.rz_vector_init(&parser.location_uses, size_of(Location_Use), nil, nil)
	defer util.rz_vector_fini(&parser.location_uses)
	if parser.codes_by_table == nil {
		return false
	}
	ok := read_units(&parser)
	util.ht_up_free(parser.codes_by_table)
	if !ok {
		return false
	}

	// The units and entries have their final addresses now.
	units := vector_elements(&info.units, Dwarf_Unit)
	for use in vector_elements(&parser.location_uses, Location_Use) {
		util.ht_up_insert(info.location_encoding, use.offset, &units[use.unit_index].hdr.encoding)
	}
	info.die_by_offset = util.ht_up_new_size(u32(info.die_count), nil, nil)
	if info.die_by_offset == nil {
		return false
	}
	info.unit_by_offset = util.ht_up_new_size(u32(len(units)), nil, nil)
	if info.unit_by_offset == nil {
		return false
	}
	for &unit in units {
		util.ht_up_insert(info.unit_by_offset, unit.offset, &unit)
		if unit.hdr.ut == .Skeleton && unit.dies.len == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Invalid DW_UT_skeleton [0x%llx]\n",
				unit.offset,
			)
		}
		for &die in vector_elements(&unit.dies, Dwarf_Die) {
			util.ht_up_insert(info.die_by_offset, die.offset, &die)
		}
	}
	return true
}

// Takes ownership of the reader, also if it returns nil. dw must have
// abbreviations, and its other sections are used for the strings and addresses.
@(export)
rz_bin_dwarf_info_from_buf :: proc "c" (reader: ^Endian_Reader, dw: ^Dwarf) -> ^Dwarf_Info {
	if !util.precondition(reader != nil && dw != nil && dw.abbrev != nil) {
		return nil
	}
	if reader.length == 0 {
		reader_free(reader)
		return nil
	}
	info := (^Dwarf_Info)(util.calloc(1, size_of(Dwarf_Info)))
	if info == nil {
		return nil
	}
	info.R = reader
	util.rz_vector_init(&info.units, size_of(Dwarf_Unit), release_unit, nil)
	info.comp_dir_by_offset = util.ht_up_new(nil, nil)
	info.location_encoding = util.ht_up_new(nil, nil)
	if info.comp_dir_by_offset == nil || info.location_encoding == nil || !read_info(info, dw) {
		rz_bin_dwarf_info_free(info)
		return nil
	}
	return info
}

@(export)
rz_bin_dwarf_info_from_file :: proc "c" (dw: ^Dwarf, file: ^Bin_File) -> ^Dwarf_Info {
	if !util.precondition(file != nil && dw != nil && dw.abbrev != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_info")
	return rz_bin_dwarf_info_from_buf(reader, dw) if reader != nil else nil
}

@(export)
rz_bin_dwarf_debug_info_dump :: proc "c" (info: ^Dwarf_Info, dw: ^Dwarf, sb: ^util.String_Buffer) {
	if !util.precondition(info != nil && sb != nil) {
		return
	}
	if info.units.len != 0 {
		util.rz_strbuf_append(sb, "\n.debug_info content:\n")
	}
	for &unit in vector_elements(&info.units, Dwarf_Unit) {
		type := unit.hdr.ut if u32(unit.hdr.ut) != 0 else .Compile
		util.rz_strbuf_appendf(sb, "0x%08llx:\t%s\n", unit.offset, rz_bin_dwarf_unit_type(type))
		util.rz_strbuf_appendf(sb, "\tLength\t0x%llx\n", unit.hdr.length)
		util.rz_strbuf_appendf(sb, "\tVersion\t%d\n", c.int(unit.hdr.encoding.version))
		util.rz_strbuf_appendf(sb, "\tAbbrev Offset\t0x%llx\n", unit.hdr.abbrev_offset)
		util.rz_strbuf_appendf(sb, "\tPointer Size\t%d\n", c.int(unit.hdr.encoding.address_size))
		util.rz_strbuf_append(sb, "\n")
		for &die in vector_elements(&unit.dies, Dwarf_Die) {
			util.rz_strbuf_appendf(
				sb,
				"%#08llx: %s [%llu]\n",
				die.offset,
				rz_bin_dwarf_tag(die.tag),
				die.abbrev_code,
			)
			if die.abbrev_code != 0 {
				for &attribute in vector_elements(&die.attrs, Dwarf_Attribute) {
					rz_bin_dwarf_attr_dump(&attribute, dw, unit.str_offsets_base, sb)
					util.rz_strbuf_append(sb, "\n")
				}
			}
			util.rz_strbuf_append(sb, "\n")
		}
	}
}
