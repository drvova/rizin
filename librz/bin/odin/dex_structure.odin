// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The description of all tables of a file.

@(private = "file")
decimal :: #force_inline proc "contextless" (output: ^util.Structured_Data, key: cstring, value: u64) {
	util.rz_structured_data_map_add_unsigned(output, key, value, false)
}

@(private = "file")
hexadecimal :: #force_inline proc "contextless" (output: ^util.Structured_Data, key: cstring, value: u64) {
	util.rz_structured_data_map_add_unsigned(output, key, value, true)
}

@(private = "file")
hexdump :: #force_inline proc "contextless" (output: ^util.Structured_Data, key: cstring, data: []u8) {
	util.rz_structured_data_map_add_bytes(output, key, raw_data(data), c.size_t(len(data)), .Hexdump)
}

// Returns a map which was added to an array, or nil.
@(private = "file")
append_map :: proc "contextless" (output: ^util.Structured_Data) -> ^util.Structured_Data {
	entry := util.rz_structured_data_new_map()
	if entry != nil {
		util.rz_structured_data_array_add(output, entry)
	}
	return entry
}

// Returns an array which was added to a map, or nil.
@(private = "file")
add_array :: proc "contextless" (output: ^util.Structured_Data, key: cstring) -> ^util.Structured_Data {
	entry := util.rz_structured_data_new_array()
	if entry != nil {
		util.rz_structured_data_map_add(output, key, entry)
	}
	return entry
}

@(private = "file")
add_indices :: proc "contextless" (output: ^util.Structured_Data, key: cstring, indices: []u16) -> bool {
	if len(indices) == 0 {
		return true
	}
	array := add_array(output, key)
	if array == nil {
		return false
	}
	for index in indices {
		util.rz_structured_data_array_add_unsigned(array, u64(index), false)
	}
	return true
}

@(private = "file")
add_strings :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	array := add_array(output, "strings_detail")
	if array == nil {
		return false
	}
	for pointer in util.pointers(dex.strings) {
		source := (^Dex_String)(pointer)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		decimal(entry, "size", source.size)
		hexadecimal(entry, "offset", source.offset)
	}
	return true
}

@(private = "file")
add_protos :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	array := add_array(output, "proto_ids_detail")
	if array == nil {
		return false
	}
	for pointer in util.pointers(dex.proto_ids) {
		proto := (^Dex_Proto_Id)(pointer)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		decimal(entry, "shorty_idx", u64(proto.shorty_idx))
		decimal(entry, "return_type_idx", u64(proto.return_type_idx))
		decimal(entry, "type_list_size", u64(proto.type_list_size))
		hexadecimal(entry, "offset", proto.offset)
		add_indices(entry, "type_list", proto.type_list[:proto.type_list_size]) or_return
	}
	return true
}

@(private = "file")
add_fields :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	array := add_array(output, "field_ids_detail")
	if array == nil {
		return false
	}
	for pointer in util.pointers(dex.field_ids) {
		field := (^Dex_Field_Id)(pointer)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		decimal(entry, "class_idx", u64(field.class_idx))
		decimal(entry, "type_idx", u64(field.type_idx))
		decimal(entry, "name_idx", u64(field.name_idx))
		hexadecimal(entry, "offset", field.offset)
	}
	return true
}

@(private = "file")
add_methods :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	array := add_array(output, "method_ids_detail")
	if array == nil {
		return false
	}
	for pointer in util.pointers(dex.method_ids) {
		method := (^Dex_Method_Id)(pointer)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		decimal(entry, "class_idx", u64(method.class_idx))
		decimal(entry, "proto_idx", u64(method.proto_idx))
		decimal(entry, "name_idx", u64(method.name_idx))
		hexadecimal(entry, "offset", method.offset)
		if method.code_offset != 0 {
			hexadecimal(entry, "code_offset", method.code_offset)
			decimal(entry, "code_size", method.code_size)
		}
	}
	return true
}

@(private = "file")
add_encoded_fields :: proc "contextless" (output: ^util.Structured_Data, key: cstring, fields: ^util.List) -> bool {
	array := add_array(output, key)
	if array == nil {
		return false
	}
	for node := fields.head; node != nil; node = node.next {
		field := (^Dex_Encoded_Field)(node.val)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		hexadecimal(entry, "offset", field.offset)
		decimal(entry, "field_idx", field.field_idx)
		decimal(entry, "access_flags", field.access_flags)
	}
	return true
}

@(private = "file")
add_encoded_methods :: proc "contextless" (output: ^util.Structured_Data, key: cstring, methods: ^util.List) -> bool {
	array := add_array(output, key)
	if array == nil {
		return false
	}
	for node := methods.head; node != nil; node = node.next {
		method := (^Dex_Encoded_Method)(node.val)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		hexadecimal(entry, "offset", method.offset)
		decimal(entry, "method_idx", method.method_idx)
		decimal(entry, "access_flags", method.access_flags)
		decimal(entry, "registers_size", u64(method.registers_size))
		decimal(entry, "ins_size", u64(method.ins_size))
		decimal(entry, "outs_size", u64(method.outs_size))
		decimal(entry, "tries_size", u64(method.tries_size))
		hexadecimal(entry, "debug_info_offset", u64(method.debug_info_offset))
		decimal(entry, "code_size", u64(method.code_size))
		hexadecimal(entry, "code_offset", method.code_offset)
	}
	return true
}

@(private = "file")
add_classes :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	array := add_array(output, "class_defs_detail")
	if array == nil {
		return false
	}
	for pointer in util.pointers(dex.class_defs) {
		class := (^Dex_Class_Def)(pointer)
		entry := append_map(array)
		if entry == nil {
			return false
		}
		decimal(entry, "class_idx", u64(class.class_idx))
		decimal(entry, "access_flags", u64(class.access_flags))
		decimal(entry, "superclass_idx", u64(class.superclass_idx))
		hexadecimal(entry, "interfaces_offset", u64(class.interfaces_offset))
		decimal(entry, "source_file_idx", u64(class.source_file_idx))
		hexadecimal(entry, "annotations_offset", u64(class.annotations_offset))
		hexadecimal(entry, "class_data_offset", u64(class.class_data_offset))
		hexadecimal(entry, "static_values_offset", u64(class.static_values_offset))
		hexadecimal(entry, "offset", class.offset)
		add_indices(entry, "interfaces", class.interfaces[:class.n_interfaces]) or_return
		add_encoded_fields(entry, "static_fields", class.static_fields) or_return
		add_encoded_fields(entry, "instance_fields", class.instance_fields) or_return
		add_encoded_methods(entry, "direct_methods", class.direct_methods) or_return
		add_encoded_methods(entry, "virtual_methods", class.virtual_methods) or_return
	}
	return true
}

@(private = "file")
add_relocations :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	if dex.relocs_size == 0 {
		return true
	}
	entry := util.rz_structured_data_map_add_map(output, "relocs_detail")
	if entry == nil {
		return false
	}
	hexadecimal(entry, "relocs_offset", dex.relocs_offset)
	decimal(entry, "relocs_size", u64(dex.relocs_size))
	if dex.relocs_code != nil {
		hexdump(entry, "relocs_code", dex.relocs_code[:dex.relocs_size])
	}
	if dex.relocs_buffer == nil {
		return true
	}
	// The plugin gives the buffer to others, which can have changed it.
	size := util.rz_buf_size(dex.relocs_buffer)
	content := ([^]u8)(util.malloc(c.size_t(size)))
	if content != nil {
		util.rz_buf_read_at(dex.relocs_buffer, 0, content, size)
		hexdump(entry, "relocs_buffer", content[:size])
		util.free(content)
	}
	return true
}

@(private = "file")
add_header :: proc "contextless" (output: ^util.Structured_Data, dex: ^Bin_Dex) -> bool {
	identity := util.rz_structured_data_map_add_map(output, "identity")
	if identity == nil {
		return false
	}
	hexadecimal(identity, "header_offset", dex.header_offset)
	hexdump(identity, "magic", dex.magic[:])
	hexdump(identity, "version", dex.version[:])
	decimal(identity, "checksum", u64(dex.checksum))
	hexadecimal(identity, "checksum_offset", dex.checksum_offset)
	hexdump(identity, "signature", dex.signature[:])
	hexadecimal(identity, "signature_offset", dex.signature_offset)

	file := util.rz_structured_data_map_add_map(output, "file_info")
	if file == nil {
		return false
	}
	decimal(file, "file_size", u64(dex.file_size))
	decimal(file, "header_size", u64(dex.header_size))
	hexadecimal(file, "endian_tag", u64(dex.endian_tag))

	tables := util.rz_structured_data_map_add_map(output, "offsets_and_sizes")
	if tables == nil {
		return false
	}
	decimal(tables, "link_size", u64(dex.link_size))
	hexadecimal(tables, "link_offset", u64(dex.link_offset))
	hexadecimal(tables, "map_offset", u64(dex.map_offset))
	decimal(tables, "string_ids_size", u64(dex.string_ids_size))
	hexadecimal(tables, "string_ids_offset", u64(dex.string_ids_offset))
	decimal(tables, "type_ids_size", u64(dex.type_ids_size))
	hexadecimal(tables, "type_ids_offset", u64(dex.type_ids_offset))
	decimal(tables, "proto_ids_size", u64(dex.proto_ids_size))
	hexadecimal(tables, "proto_ids_offset", u64(dex.proto_ids_offset))
	decimal(tables, "field_ids_size", u64(dex.field_ids_size))
	hexadecimal(tables, "field_ids_offset", u64(dex.field_ids_offset))
	decimal(tables, "method_ids_size", u64(dex.method_ids_size))
	hexadecimal(tables, "method_ids_offset", u64(dex.method_ids_offset))
	decimal(tables, "class_defs_size", u64(dex.class_defs_size))
	hexadecimal(tables, "class_defs_offset", u64(dex.class_defs_offset))
	decimal(tables, "data_size", u64(dex.data_size))
	hexadecimal(tables, "data_offset", u64(dex.data_offset))
	return true
}

// Returns the description for the caller to free, or nil.
dex_structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	dex := (^Bin_Dex)(file.o.bin_obj)
	result := util.rz_structured_data_new_map()
	if result == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(result, "dex")
	if output == nil ||
	   !add_header(output, dex) ||
	   !add_strings(output, dex) ||
	   !add_protos(output, dex) ||
	   !add_fields(output, dex) ||
	   !add_methods(output, dex) ||
	   !add_classes(output, dex) ||
	   !add_relocations(output, dex) {
		util.rz_structured_data_free(result)
		return nil
	}
	return result
}
