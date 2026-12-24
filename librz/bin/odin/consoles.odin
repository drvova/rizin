// SPDX-FileCopyrightText: 2015-2019 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Helpers of the loaders for the files of consoles and home computers.

KIBIBYTE :: 1024

CONSOLE_PERM_RX :: io.PERM_R | io.PERM_X
CONSOLE_PERM_RW :: io.PERM_R | io.PERM_W
CONSOLE_PERM_RWX :: io.PERM_R | io.PERM_W | io.PERM_X

// An address with a name, e.g. of a register or of an interrupt vector.
Console_Symbol :: struct {
	name:    cstring,
	address: u64,
	size:    u32,
}

Console_Machine :: struct {
	type:    cstring,
	machine: cstring,
	os:      cstring,
	arch:    cstring,
	bits:    c.int,
}

// The object which load_buffer created, or nil.
console_object :: #force_inline proc "contextless" (file: ^Bin_File, $T: typeid) -> ^T {
	return (^T)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

// Read a structure of the file, whose bytes must all be in the buffer. The count
// of a single read does not tell this for a sparse buffer: it includes a gap if
// there is data after it.
console_read :: proc "contextless" (buffer: ^util.Buffer, offset: u64, value: ^$T) -> bool {
	if buffer.type == .Bytes || buffer.type == .Mmap {
		return cache_read(buffer, offset, value)
	}
	data := ([^]u8)(value)
	for i in 0 ..< u64(size_of(T)) {
		if util.rz_buf_read_at(buffer, offset + i, &data[i], 1) != 1 {
			return false
		}
	}
	return true
}

// Whether the magic is completely in the buffer at offset.
console_has_magic :: proc "contextless" (buffer: ^util.Buffer, offset: u64, magic: $T/[$N]u8) -> bool {
	found: T
	return cache_read(buffer, offset, &found) && found == magic
}

// Allocate a header and read it from the offset, or return nil.
console_new_header :: proc "contextless" ($T: typeid, buffer: ^util.Buffer, offset: u64) -> ^T {
	header := cache_new(T)
	if header != nil && !console_read(buffer, offset, header) {
		util.free(header)
		return nil
	}
	return header
}

// Append a copy of a record, e.g. of a section, which owns its strings.
console_append :: proc "contextless" (vector: ^util.Pointer_Vector, value: $T) -> ^T {
	copied := cache_new(T)
	if copied != nil {
		copied^ = value
		append_pointer(vector, copied)
	}
	return copied
}

console_new_sections :: proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
}

console_add_section :: proc "contextless" (
	sections: ^util.Pointer_Vector,
	name: cstring,
	#any_int offset, size, address, virtual_size: u64,
	permissions: u32,
) {
	console_append(
		sections,
		Bin_Section {
			name = util.rz_str_dup(name),
			paddr = offset,
			size = size,
			vaddr = address,
			vsize = virtual_size,
			perm = permissions,
		},
	)
}

// Move the sections of the maps to the vector and release the maps.
console_add_sections_of_maps :: proc "contextless" (sections, maps: ^util.Pointer_Vector) {
	if maps == nil {
		return
	}
	if moved := rz_bin_sections_of_maps(maps); moved != nil {
		for section in elements(moved, Bin_Section) {
			append_pointer(sections, section)
		}
		moved.v.len = 0
		util.rz_pvector_free(moved)
	}
	util.rz_pvector_free(maps)
}

// A vector with one entry point, or nil.
console_new_entry :: proc "contextless" (entry: Bin_Addr) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries != nil {
		console_append(entries, entry)
	}
	return entries
}

console_new_memory :: proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(rz_bin_mem_free)
}

console_add_memory :: proc "contextless" (
	memory: ^util.Pointer_Vector,
	name: cstring,
	address: u64,
	size: int,
	permissions: c.int = CONSOLE_PERM_RWX,
) -> ^Bin_Mem {
	return console_append(
		memory,
		Bin_Mem{name = util.rz_str_dup(name), addr = address, size = c.int(size), perms = permissions},
	)
}

console_new_symbols :: proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
}

console_add_symbol :: proc "contextless" (
	symbols: ^util.Pointer_Vector,
	name: cstring,
	address: u64,
	size: u32,
	#any_int ordinal: u32 = 0,
) {
	console_append(
		symbols,
		Bin_Symbol{name = util.rz_str_dup(name), paddr = address, vaddr = address, size = size, ordinal = ordinal},
	)
}

// The description of the file without its name.
console_new_info :: proc "contextless" (machine: Console_Machine) -> ^Bin_Info {
	info := cache_new(Bin_Info)
	if info != nil {
		info.type = util.rz_str_dup(machine.type)
		info.machine = util.rz_str_dup(machine.machine)
		info.os = util.rz_str_dup(machine.os)
		info.arch = util.rz_str_dup(machine.arch)
		info.bits = machine.bits
		info.has_va = true
	}
	return info
}

console_new_file_info :: proc "contextless" (file: ^Bin_File, machine: Console_Machine) -> ^Bin_Info {
	info := console_new_info(machine)
	if info != nil {
		info.file = util.rz_str_dup(file.file)
	}
	return info
}

// Copy a text which has no terminator if it uses all bytes.
console_text :: #force_inline proc "contextless" (text: []u8) -> cstring {
	return util.rz_str_ndup(raw_data(text), len(text))
}

// The description of the header consists of a map with one key, whose value is
// the map of the fields.
console_new_structure :: proc "contextless" (name: cstring) -> (root, fields: ^util.Structured_Data) {
	root = util.rz_structured_data_new_map()
	if root == nil {
		return nil, nil
	}
	fields = util.rz_structured_data_map_add_map(root, name)
	if fields == nil {
		util.rz_structured_data_free(root)
		return nil, nil
	}
	return
}

console_add_number :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key: cstring, number: $T) {
	util.rz_structured_data_map_add_unsigned(fields, key, u64(number), false)
}

console_add_hex :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key: cstring, number: $T) {
	util.rz_structured_data_map_add_unsigned(fields, key, u64(number), true)
}

console_add_string :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key, text: cstring) {
	util.rz_structured_data_map_add_string(fields, key, text if text != nil else "")
}

// Add a string and release it.
console_add_owned_string :: proc "contextless" (fields: ^util.Structured_Data, key, text: cstring) {
	console_add_string(fields, key, text)
	util.free(rawptr(text))
}

console_add_boolean :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key: cstring, value: bool) {
	util.rz_structured_data_map_add_boolean(fields, key, value)
}

console_add_text :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key: cstring, text: []u8) {
	util.rz_structured_data_map_add_string_n(fields, key, raw_data(text), c.size_t(len(text)))
}

console_add_hexdump :: #force_inline proc "contextless" (fields: ^util.Structured_Data, key: cstring, data: []u8) {
	util.rz_structured_data_map_add_bytes(fields, key, raw_data(data), c.size_t(len(data)), .Hexdump)
}
