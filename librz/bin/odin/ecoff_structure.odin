// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Reads the member as a number. Signed ones are extended.
@(private = "file")
value_of :: #force_inline proc "contextless" (record: rawptr, member: ^Ecoff_Member) -> u64 {
	at := rawptr(uintptr(record) + uintptr(member.offset))
	switch member.kind {
	case .Address, .Signed_Address:
		return (^u64)(at)^
	case .Signed, .Size, .Procedure:
		return u64((^i32)(at)^)
	case .Mask, .Section_Flags, .Element, .Bits_32, .Bits_16:
		return u64((^u32)(at)^)
	case .Half, .Version, .Optional_Magic:
		return u64((^u16)(at)^)
	case .Signed_Half:
		return u64((^i16)(at)^)
	case .Boolean, .Unsigned, .Decimal, .Alignment, .Language, .Debug_Level, .Symbol_Type, .Storage_Class:
	}
	return u64((^u32)(at)^ >> member.shift & (1 << member.bits - 1))
}

@(private = "file")
add_flag_names :: proc "contextless" (names: ^util.Structured_Data, table: []Ecoff_Flag, flags: u32) {
	for &flag in table {
		if ecoff_has_flag(flags, &flag) {
			util.rz_structured_data_array_add_string(names, flag.name)
		}
	}
}

// Adds a map with the flags, and returns the array for their names in it.
@(private = "file")
add_flags :: proc "contextless" (parent: ^util.Structured_Data, name: cstring, flags: u32) -> ^util.Structured_Data {
	info := util.rz_structured_data_map_add_map(parent, name)
	util.rz_structured_data_map_add_unsigned(info, "value", u64(flags), true)
	return util.rz_structured_data_map_add_array(info, "readable")
}

@(private = "file")
add_section_flags :: proc "contextless" (parent: ^util.Structured_Data, name: cstring, flags: u32) {
	names := add_flags(parent, name, flags)
	if flags == 0 {
		util.rz_structured_data_array_add_string(names, ECOFF_REGULAR_SECTION)
		return
	}
	add_flag_names(names, ecoff_section_flags[:], flags)
}

@(private = "file")
add_version :: proc "contextless" (parent: ^util.Structured_Data, name: cstring, version: u16) {
	text: [16]u8 = ---
	util.snprintf(raw_data(text[:]), len(text), "v%u.%u", c.uint(version >> 8), c.uint(version & 0xff))
	util.rz_structured_data_map_add_string(parent, name, cstring(raw_data(text[:])))
}

// Adds the first procedure of the file. The map is empty if it is not in the table.
@(private = "file")
add_first_procedure :: proc "contextless" (
	object: ^Ecoff_Object,
	parent: ^util.Structured_Data,
	name: cstring,
	index: int,
) {
	info := util.rz_structured_data_map_add_map(parent, name)
	procedures := vector_elements(&object.procedures, Ecoff_Procedure)
	if index >= 0 && index < len(procedures) {
		add_members(object, info, &procedures[index], ecoff_procedure_members(object.format))
	}
}

// Adds the members of the record to the map in the order of the table.
@(private = "file")
add_members :: proc "contextless" (
	object: ^Ecoff_Object,
	info: ^util.Structured_Data,
	record: rawptr,
	members: []Ecoff_Member,
) {
	add_unsigned :: util.rz_structured_data_map_add_unsigned
	add_string :: util.rz_structured_data_map_add_string
	array: ^util.Structured_Data
	for &member in members {
		name := member.name
		value := value_of(record, &member)
		switch member.kind {
		case .Bits_32, .Bits_16:
		case .Address, .Mask, .Size, .Half, .Unsigned:
			add_unsigned(info, name, value, true)
		case .Decimal:
			add_unsigned(info, name, value, false)
		case .Alignment:
			add_unsigned(info, name, 1 << value, false)
		case .Signed_Address, .Signed, .Signed_Half:
			util.rz_structured_data_map_add_signed(info, name, i64(value))
		case .Boolean:
			util.rz_structured_data_map_add_boolean(info, name, value != 0)
		case .Element:
			if name != nil {
				array = util.rz_structured_data_map_add_array(info, name)
			}
			util.rz_structured_data_array_add_unsigned(array, value, true)
		case .Section_Flags:
			add_section_flags(info, name, u32(value))
		case .Version:
			add_version(info, name, u16(value))
		case .Optional_Magic:
			add_string(info, name, ecoff_optional_magic_name(u16(value)))
		case .Language:
			add_string(info, name, ecoff_language_name(u32(value)))
		case .Debug_Level:
			add_string(info, name, ecoff_debug_level_name(u32(value)))
		case .Symbol_Type:
			add_string(info, name, ecoff_symbol_type_name(u32(value)))
		case .Storage_Class:
			add_string(info, name, ecoff_storage_class_name(u32(value)))
		case .Procedure:
			add_first_procedure(object, info, name, int(i64(value)))
		}
	}
}

@(private = "file")
add_header :: proc "contextless" (object: ^Ecoff_Object, parent: ^util.Structured_Data) -> bool {
	header := &object.header
	info := util.rz_structured_data_map_add_map(parent, "filehdr")
	util.rz_structured_data_map_add_string(info, "f_magic", object.machine.description)
	util.rz_structured_data_map_add_unsigned(info, "f_nscns", u64(header.section_count), false)
	if header.time_date <= 0 {
		util.rz_structured_data_map_add_unsigned(info, "f_timdat", u64(header.time_date), true)
	} else {
		text := util.rz_time_stamp_to_str(u32(header.time_date))
		if text == nil {
			return false
		}
		util.rz_structured_data_map_add_string(info, "f_timdat", text)
		util.free(rawptr(text))
	}
	util.rz_structured_data_map_add_unsigned(info, "f_symptr", u64(header.symbols_offset), true)
	util.rz_structured_data_map_add_signed(info, "f_nsyms", i64(header.symbol_count))
	util.rz_structured_data_map_add_unsigned(info, "f_opthdr", u64(header.optional_size), true)
	names := add_flags(info, "f_flags", u32(header.flags))
	add_flag_names(names, ecoff_file_flags[:], u32(header.flags))
	if object.machine.is_64 {
		add_flag_names(names, ecoff_file_flags_alpha[:], u32(header.flags))
	}
	return true
}

@(private = "file")
add_sections :: proc "contextless" (object: ^Ecoff_Object, parent: ^util.Structured_Data) {
	sections := util.rz_structured_data_map_add_array(parent, "sections")
	for &section in vector_elements(&object.sections, Ecoff_Section) {
		info := util.rz_structured_data_array_add_map(sections)
		util.rz_structured_data_map_add_string(info, "s_name", section.name)
		add_members(object, info, &section, ecoff_section_members[:])
	}
}

@(private = "file")
old_section_name :: proc "contextless" (object: ^Ecoff_Object, number: u16) -> cstring {
	DEBUG :: 0xfffe
	sections := vector_elements(&object.sections, Ecoff_Section)
	switch number {
	case DEBUG:
		return "N_DEBUG"
	case COFF_SECTION_NUMBER_ABSOLUTE:
		return "N_ABS"
	case COFF_SECTION_NUMBER_UNDEFINED:
		return "N_UNDEF"
	}
	if number <= u16(max(i16)) && int(number) <= len(sections) {
		return sections[number - 1].name
	}
	return "unknown"
}

@(private = "file")
add_old_symbols :: proc "contextless" (object: ^Ecoff_Object, parent: ^util.Structured_Data) {
	symbols := util.rz_structured_data_map_add_array(parent, "symbols")
	for &symbol in vector_elements(&object.old_symbols, Ecoff_Old_Symbol) {
		info := util.rz_structured_data_array_add_map(symbols)
		util.rz_structured_data_map_add_string(info, "e_name", symbol.text)
		util.rz_structured_data_map_add_unsigned(info, "e_value", u64(symbol.value), true)
		util.rz_structured_data_map_add_string(info, "e_scnum", old_section_name(object, symbol.section_number))
		util.rz_structured_data_map_add_unsigned(info, "e_type", u64(symbol.type), true)
		util.rz_structured_data_map_add_string(info, "e_sclass", ecoff_old_class_name(symbol.class))
		util.rz_structured_data_map_add_unsigned(info, "e_numaux", u64(symbol.aux_count), true)
	}
}

@(private = "file")
add_symbol :: proc "contextless" (object: ^Ecoff_Object, info: ^util.Structured_Data, symbol: ^Ecoff_Symbol) {
	util.rz_structured_data_map_add_string(info, "name", symbol.name if symbol.name != nil else "")
	add_members(object, info, symbol, ecoff_symbol_members[:])
}

@(private = "file")
add_symbols :: proc "contextless" (object: ^Ecoff_Object, parent: ^util.Structured_Data) {
	header := util.rz_structured_data_map_add_map(parent, "symbolic_hdr")
	add_members(object, header, &object.symbolic_header, ecoff_symbolic_members[:])
	is_alpha := object.format == .Alpha
	members := ecoff_symbolic_members_alpha[:] if is_alpha else ecoff_symbolic_members_mips[:]
	add_members(object, header, &object.symbolic_header, members)

	symbols := util.rz_structured_data_map_add_array(parent, "local_syms")
	for &symbol in vector_elements(&object.symbols, Ecoff_Symbol) {
		add_symbol(object, util.rz_structured_data_array_add_map(symbols), &symbol)
	}
	externals := util.rz_structured_data_map_add_array(parent, "external_syms")
	for &symbol in vector_elements(&object.externals, Ecoff_Symbol) {
		info := util.rz_structured_data_array_add_map(externals)
		add_symbol(object, util.rz_structured_data_map_add_map(info, "asym"), &symbol)
		add_members(object, info, &symbol, ecoff_external_members[:])
	}
	files := util.rz_structured_data_map_add_array(parent, "fdes")
	for &file in vector_elements(&object.files, Ecoff_File) {
		info := util.rz_structured_data_array_add_map(files)
		add_members(object, info, &file, ecoff_file_members(object.format))
	}
	procedures := util.rz_structured_data_map_add_array(parent, "pdes")
	for &procedure in vector_elements(&object.procedures, Ecoff_Procedure) {
		info := util.rz_structured_data_array_add_map(procedures)
		add_members(object, info, &procedure, ecoff_procedure_members(object.format))
	}
}

// Returns a map with all headers and tables of the file, or nil.
ecoff_new_structure :: proc "contextless" (object: ^Ecoff_Object) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	if !add_header(object, root) {
		util.rz_structured_data_free(root)
		return nil
	}
	is_64 := object.machine.is_64
	members := ecoff_optional_members_alpha[:] if is_64 else ecoff_optional_members_mips[:]
	add_members(object, util.rz_structured_data_map_add_map(root, "aouthdr"), &object.optional_header, members)
	add_sections(object, root)
	if is_64 || object.format != .None {
		add_symbols(object, root)
	} else {
		add_old_symbols(object, root)
	}
	return root
}
