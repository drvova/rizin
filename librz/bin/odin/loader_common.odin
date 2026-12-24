// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

// Helpers of the loaders for formats with a few fixed headers.

// The position from which the next member of a header is read.
Loader_Cursor :: struct {
	buffer:     ^util.Buffer,
	offset:     u64,
	big_endian: bool,
}

// Read a number or an array of bytes and move after it. The value must be
// completely in the buffer, otherwise it can have any content.
loader_read :: #force_inline proc "contextless" (cursor: ^Loader_Cursor, value: ^$T) -> bool {
	if util.rz_buf_read_at(cursor.buffer, cursor.offset, ([^]u8)(value), size_of(T)) != size_of(T) {
		return false
	}
	when T == u8 {
		// One byte has no order.
	} else when intrinsics.type_is_integer(T) {
		if cursor.big_endian {
			value^ = intrinsics.byte_swap(value^)
		}
	} else {
		#assert(intrinsics.type_elem_type(T) == u8)
	}
	cursor.offset += size_of(T)
	return true
}

// loader_read() for members of 32 bits.
loader_read_words :: proc "contextless" (cursor: ^Loader_Cursor, values: ..^u32) -> bool {
	for value in values {
		loader_read(cursor, value) or_return
	}
	return true
}

// Append a new section. Returns nil if there is no memory for it.
loader_add_section :: proc "contextless" (
	sections: ^util.Pointer_Vector,
	name: cstring,
	paddr, vaddr: u64,
	size, vsize: u64,
	perm: u32,
) -> ^Bin_Section {
	section := new_zeroed(Bin_Section)
	if section == nil {
		return nil
	}
	section.name = util.rz_str_dup(name)
	section.paddr = paddr
	section.vaddr = vaddr
	section.size = size
	section.vsize = vsize
	section.perm = perm
	if section.name == nil || !append_pointer(sections, section) {
		rz_bin_section_free(section)
		return nil
	}
	return section
}

loader_new_sections :: #force_inline proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
}

// Returns the entries of a file which has only one.
loader_new_entry :: proc "contextless" (paddr, vaddr: u64) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	if entry := new_zeroed(Bin_Addr); entry != nil {
		entry.paddr = paddr
		entry.vaddr = vaddr
		append_pointer(entries, entry)
	}
	return entries
}

// Returns the structure of a file, which consists of one map with the name.
// Both are nil on failure.
loader_new_structure :: proc "contextless" (name: cstring) -> (structure, root: ^util.Structured_Data) {
	structure = util.rz_structured_data_new_map()
	if structure == nil {
		return nil, nil
	}
	root = util.rz_structured_data_map_add_map(structure, name)
	if root == nil {
		util.rz_structured_data_free(structure)
		return nil, nil
	}
	return
}

// Add the bytes of a member as a hexdump.
loader_add_bytes :: #force_inline proc "contextless" (parent: ^util.Structured_Data, key: cstring, bytes: ^[$N]u8) {
	util.rz_structured_data_map_add_bytes(parent, key, &bytes[0], N, .Hexdump)
}

// Add the text of a member, which is not terminated if it uses all bytes.
loader_add_text :: #force_inline proc "contextless" (parent: ^util.Structured_Data, key: cstring, text: ^[$N]u8) {
	util.rz_structured_data_map_add_string_n(parent, key, &text[0], N)
}

// How the numbers of a structure are shown.
Loader_Number_Base :: enum {
	Decimal,
	Hexadecimal,
}

loader_add_number :: #force_inline proc "contextless" (
	parent: ^util.Structured_Data,
	key: cstring,
	number: u64,
	base: Loader_Number_Base,
) {
	util.rz_structured_data_map_add_unsigned(parent, key, number, base == .Hexadecimal)
}

// Add an array of numbers in hexadecimal. Returns false if there is no memory.
loader_add_numbers :: proc "contextless" (parent: ^util.Structured_Data, key: cstring, numbers: []$T) -> bool {
	array := util.rz_structured_data_map_add_array(parent, key)
	if array == nil {
		return false
	}
	for number in numbers {
		util.rz_structured_data_array_add_unsigned(array, u64(number), true)
	}
	return true
}

// The size in memory of a part of a file, the way most of these loaders show it:
// the remainder of the size is added, the size is not rounded up.
loader_padded_size :: #force_inline proc "contextless" (size, alignment: u64) -> u64 {
	return size + size % alignment if alignment != 0 else size
}

LOADER_PAGE_SIZE :: 4096
