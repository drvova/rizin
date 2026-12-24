// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// OMF51 of the Keil tools for 8051. The format of these records is not documented,
// most of them have no known name.

@(private = "file")
SECTION :: 0x84
@(private = "file")
SYMBOLS :: 0x8e
@(private = "file")
LINES :: 0x92
@(private = "file")
PEDATA :: OMF_LINNUM
@(private = "file")
UNKNOWN_98 :: 0x98
@(private = "file")
SOURCE_FILE :: OMF_GRPDEF
@(private = "file")
NAMES_C0 :: 0xc0
@(private = "file")
NAMES_C4 :: 0xc4
@(private = "file")
UNKNOWN_C8 :: 0xc8
@(private = "file")
ENTRYPOINT :: 0xca
@(private = "file")
REGISTERS :: 0xd0

Omf51_Storage :: struct {
	using object:       Omf51_Object,
	// The addresses of the registers.
	register_addresses: ^util.Integer_Set,
}

@(private = "file")
is_valid_type :: proc "c" (type: u8) -> c.bool {
	switch type {
	case OMF_UNKNOWN0 ..= OMF_UNKNOWN4, OMF_DEPLST, OMF_THEADR, SECTION, OMF_COMMENT, OMF_EXTDEF, SYMBOLS,
	     OMF_PUBDEF, LINES, PEDATA, UNKNOWN_98, SOURCE_FILE, NAMES_C0, NAMES_C4, OMF_ALIAS, UNKNOWN_C8,
	     ENTRYPOINT, REGISTERS:
		return true
	}
	omf_log_invalid_type(type, "is_valid_omf51_type")
	return false
}

@(private = "file")
max_record_size :: proc "c" () -> u16 {
	return max(u16)
}

@(private = "file")
get_bits :: proc "c" (target: rawptr) -> u8 {
	return 8
}

@(private = "file")
init_storage :: proc "c" (target: rawptr) -> c.bool {
	object := (^Omf51_Storage)(target)
	object.register_addresses = util.rz_set_u_new()
	return(
		object.register_addresses != nil &&
		omf_init_vectors(
			{
				&object.sections,
				&object.symbols,
				&object.blocks,
				&object.image,
				&object.names,
				&object.deplsts,
				&object.lines,
				&object.comments,
				&object.includes,
				&object.groups,
				&object.registers,
				&object.data,
			},
		) \
	)
}

@(private = "file")
free_object :: proc "c" (target: rawptr) {
	object := (^Omf51_Storage)(target)
	if object == nil {
		return
	}
	util.rz_set_u_free(object.register_addresses)
	omf_free_vectors(
		{
			object.sections,
			object.symbols,
			object.blocks,
			object.image,
			object.names,
			object.deplsts,
			object.lines,
			object.comments,
			object.includes,
			object.groups,
			object.registers,
			object.data,
		},
	)
	util.free(object)
}

// Read a name with its length and move the cursor behind it. A name which does not
// fit into the record is not read, the cursor stays behind the length.
@(private = "file")
read_symbol_name :: proc "contextless" (cursor: ^Omf_Cursor, name: ^Omf_Name, procedure: cstring) -> (length: u8, ok: bool) {
	length = omf_read_u8(cursor)
	if !omf_has_name(cursor^, length) {
		log_error("Invalid sym record (overflow)\n", procedure)
		return length, false
	}
	omf_copy_name(name, cursor^, int(length))
	cursor.at += int(length)
	return length, true
}

@(private = "file")
load_registers :: proc "contextless" (object: ^Omf51_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	for cursor.at < int(record.size) {
		register: Omf51_Register
		register.unknown1 = omf_read_u16(cursor)
		register.type = omf_read_u8(cursor)
		register.addr = u32(omf_read_u16(cursor))
		register.unknown4 = omf_read_u16(cursor)
		register.unknown5 = omf_read_u16(cursor)
		register.unknown6 = omf_read_u16(cursor)
		ok: bool
		register.n, ok = read_symbol_name(cursor, &register.name, "load_d0_data")
		if !ok || util.rz_set_u_contains(object.register_addresses, u64(register.addr)) {
			continue
		}
		added := omf_add_new(object.registers, Omf51_Register)
		if added == nil {
			return false
		}
		added^ = register
		util.rz_set_u_add(object.register_addresses, u64(register.addr))
	}
	return true
}

@(private = "file")
load_symbols :: proc "contextless" (object: ^Omf51_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	for cursor.at < int(record.size) {
		// An unknown number of two bytes, the type, and two more unknown numbers.
		cursor.at += 2
		type := omf_read_u8(cursor)
		cursor.at += 4
		offset := omf_read_u32(cursor)
		name: Omf_Name
		length := read_symbol_name(cursor, &name, "load_8e_data") or_continue
		symbol := omf_add_new(object.symbols, Omf_Symbol)
		if symbol == nil {
			return false
		}
		symbol.rec_type = record.type
		symbol.type51 = type
		symbol.offset = offset
		symbol.n = length
		symbol.name = name
	}
	return true
}

// The section has the values of the last entry of the record.
@(private = "file")
load_section :: proc "contextless" (object: ^Omf51_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	section := omf_add_new(object.sections, Omf_Section)
	if section == nil {
		return false
	}
	for cursor.at < int(record.size) {
		// Unknown, and a second size.
		cursor.at += 3
		section.offset = omf_read_u32(cursor)
		cursor.at += 1
		section.length = u32(omf_read_u16(cursor))
		cursor.at += 2
		section.type = omf_read_u8(cursor)
		cursor.at += 1
		section.name_length = omf_read_u8(cursor)
		omf_copy_name(&section.name, cursor^, int(section.name_length))
		cursor.at += int(section.name_length)
	}
	return true
}

// Load the name of a source file and its directory.
@(private = "file")
load_source_file :: proc "contextless" (object: ^Omf51_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	group := omf_add_new(object.groups, Omf51_Group)
	if group == nil {
		return false
	}
	cursor.at += 3
	for cursor.at + 3 < int(record.size) {
		length := omf_read_u8(cursor)
		if group.name_length == 0 {
			group.name_length = length
			omf_copy_name(&group.name, cursor^, int(length))
		} else {
			group.path_length = length
			omf_copy_name(&group.path, cursor^, int(length))
		}
		cursor.at += int(length)
	}
	return true
}

@(private = "file")
load_image_data :: proc "contextless" (
	object: ^Omf51_Storage,
	record: ^Omf_Record,
	cursor: ^Omf_Cursor,
	file_offset: u64,
) -> bool {
	segment_number := omf_read_u8(cursor)
	cursor.at += 5
	offset := omf_read_u32(cursor)
	if cursor.at > len(cursor.record) - 1 {
		log_error("Invalid Pedata record (bad size)\n", "load_omf51_pedata")
		return false
	}
	data := omf_add_new(object.image, Omf_Image_Data)
	if data == nil {
		return false
	}
	data.segment_number = segment_number
	data.offset = offset
	data.psize = u32(len(cursor.record) - cursor.at - 1)
	data.size = data.psize
	data.paddr = u32(file_offset) + u32(cursor.at)
	return true
}

@(private = "file")
load_lines :: proc "contextless" (object: ^Omf51_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	group_index := omf_read_index(cursor)
	unknown16 := omf_read_u16(cursor)
	group := omf_at(object.groups, int(group_index) - 1, Omf51_Group)
	for cursor.at < int(record.size) {
		if group == nil {
			return false
		}
		line := omf_add_new(object.lines, Omf_Line)
		if line == nil {
			return false
		}
		unknown8 := omf_read_u8(cursor)
		line.line_number = omf_read_u16(cursor)
		cursor.at += 1
		offset := omf_read_u16(cursor)
		line.address = u64(omf_read_u8(cursor)) << 16 | u64(offset)
		line.n = group.path_length + group.name_length + 1
		filename := omf_text(&line.filename)
		util.snprintf(&line.filename[0], len(line.filename), "%s%s", omf_text(&group.path), omf_text(&group.name))
		if unknown16 != 0 || unknown8 != 0 {
			libc.printf(
				"\t\tGroupIndex: 0x%02x, unk16: 0x%04x, unk8: 0x%02x, LineNumber: %d, address: 0x%06llx, `%s`\n",
				c.int(group_index),
				c.int(unknown16),
				c.int(unknown8),
				c.int(line.line_number),
				c.ulonglong(line.address),
				filename,
			)
		}
	}
	return true
}

// Only read in debug builds, as it is only of use for the development of the parser.
@(private = "file")
load_include :: proc "contextless" (object: ^Omf51_Storage, cursor: ^Omf_Cursor) -> bool {
	when BUILD_DEBUG {
		include := omf_add_new(object.includes, Omf_Include)
		if include == nil {
			return false
		}
		include.timestamp = omf_read_u32(cursor)
		include.index = omf_read_u16(cursor)
		include.n = omf_read_u8(cursor)
		omf_copy_name(&include.name, cursor^, int(include.n))
		omf51_trace_include(include)
	}
	return true
}

@(private = "file")
load_content :: proc "c" (
	target: rawptr,
	record: ^Omf_Record,
	buffer: [^]u8,
	file_offset: u64,
	buffer_size: c.size_t,
) -> c.bool {
	object := (^Omf51_Storage)(target)
	cursor := omf_cursor(buffer, buffer_size)
	switch record.type {
	case SECTION:
		return load_section(object, record, &cursor)
	case ENTRYPOINT:
		object.base_addr = u64(omf_read_u32(&cursor))
	case REGISTERS:
		return load_registers(object, record, &cursor)
	case SYMBOLS:
		return load_symbols(object, record, &cursor)
	case LINES:
		omf51_trace_record(
			"load_linnum92_data",
			"load_omf: 0x92          [%05d] (%5llu) [0x%08llx] 0x%02x (%zu)\n",
			record,
			cursor,
			file_offset,
		)
		return load_lines(object, record, &cursor)
	case PEDATA:
		return load_image_data(object, record, &cursor, file_offset)
	case SOURCE_FILE:
		return load_source_file(object, record, &cursor)
	case OMF_INCLUDES:
		omf51_trace_record(
			"load_omf_unk1",
			"load_omf: INCLUDES 0x61 [%05d] (%5llu) [0x%08llx] 0x%02x (%zu)\t\t",
			record,
			cursor,
			file_offset,
		)
		return load_include(object, &cursor)
	case OMF_UNKNOWN2:
		omf51_trace_record(
			"load_omf_unk2",
			"load_omf: UNKNOWN2 0x62 [%05d] (%5llu) [0x%08llx] 0x%02x (%zu)\t\t",
			record,
			cursor,
			file_offset,
		)
		omf51_trace_scope(cursor)
	case OMF_UNKNOWN3:
		omf51_trace_record(
			"load_omf_unk3",
			"load_omf: UNKNOWN3 0x63 [%05d] (%5llu) [0x%08llx] 0x%02x (%zu)\t\t",
			record,
			cursor,
			file_offset,
		)
		omf51_trace_start(cursor)
	case OMF_UNKNOWN4:
		omf51_trace_record(
			"load_omf_unk4",
			"load_omf: UNKNOWN4 0x64 [%05d] (%5llu) [0x%08llx] 0x%02x (%zu)\t\t",
			record,
			cursor,
			file_offset,
		)
		when BUILD_DEBUG {
			count := omf_read_u16(&cursor)
			if count == 0 {
				return false
			}
			omf51_trace_references(&cursor, count)
		}
	}
	// The other valid types have nothing which is used.
	return true
}

@(private = "file")
post_init :: proc "c" (target: rawptr) -> c.bool {
	util.rz_pvector_sort((^Omf51_Storage)(target).lines, omf_compare_lines, nil)
	return true
}

@(private = "file")
entry :: proc "c" (target: rawptr) -> ^Bin_Addr {
	for symbol in elements((^Omf51_Storage)(target).symbols, Omf_Symbol) {
		if util.strcmp(omf_text(&symbol.name), "main") == 0 {
			address := new_zeroed(Bin_Addr)
			if address != nil {
				address.vaddr = u64(symbol.base + symbol.offset)
			}
			return address
		}
	}
	return nil
}

@(private = "file")
maps :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	for data in elements((^Omf51_Storage)(target).image, Omf_Image_Data) {
		name := omf_data_type_name(data.data_type)
		permissions := omf_data_type_permissions(data.data_type)
		mapping := omf_new_map(data, u64(data.offset), util.rz_str_dup(name), permissions)
		if mapping == nil {
			util.rz_pvector_free(result)
			return nil
		}
		append_pointer(result, mapping)
	}
	return result
}

@(private = "file")
sections :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for source in elements((^Omf51_Storage)(target).sections, Omf_Section) {
		// The class of the section is not known.
		section := omf_new_section(source, util.rz_str_newf("%s_", omf_text(&source.name)))
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		append_pointer(result, section)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	return omf_new_symbols((^Omf51_Storage)(target).symbols)
}

@(private = "file")
info :: proc "c" (target: rawptr) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.bclass = util.rz_str_dup(OMF_CLASS_NAME)
	result.rclass = util.rz_str_dup("OMF51")
	result.compiler = util.rz_str_dup("keil")
	result.os = util.rz_str_dup("8051")
	result.machine = util.rz_str_dup("Palm8051")
	result.arch = util.rz_str_dup("8051")
	result.has_va = true
	result.bits = 8
	return result
}

@(private = "file")
baddr :: proc "c" (target: rawptr) -> u64 {
	return (^Omf51_Storage)(target).base_addr
}

@(rodata)
omf51_dialect := Omf_Object {
	init_internal_storage = init_storage,
	get_bits              = get_bits,
	load_omf_content      = load_content,
	is_valid_omf_type     = is_valid_type,
	free_all_omf_obj      = free_object,
	post_init             = post_init,
	max_record_size       = max_record_size,
	sections              = sections,
	maps                  = maps,
	symbols               = symbols,
	get_entry             = entry,
	info                  = info,
	baddr                 = baddr,
}
