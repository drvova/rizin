// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Loader for the executables (DOL) of the GameCube and the Wii.
// See https://wiibrew.org/wiki/DOL

@(private = "file")
TEXT_COUNT :: 7
@(private = "file")
DATA_COUNT :: 11

// Properties of the segments, which are 0 if a segment is not used.
@(private = "file")
Segments :: struct {
	text: [TEXT_COUNT]u32be,
	data: [DATA_COUNT]u32be,
}

@(private = "file")
Header :: struct {
	offsets:     Segments,
	addresses:   Segments,
	sizes:       Segments,
	bss_address: u32be,
	bss_size:    u32be,
	entry:       u32be,
}
#assert(size_of(Header) == 0xe4)

// With the padding.
@(private = "file")
HEADER_SIZE :: 0x100

@(private = "file")
BASE_ADDRESS :: 0x80004000

// There is no magic, so check whether the first segment is behind the header and
// the entry point in the memory for executables.
@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	size := util.rz_buf_size(buffer)
	if buffer == nil || size < HEADER_SIZE {
		return false
	}
	text, entry: u32be
	if !buffer_read(buffer, 0, &text) || !buffer_read(buffer, u64(offset_of(Header, entry)), &entry) {
		return false
	}
	return text >= HEADER_SIZE && u64(text) < size && text % 4 == 0 && entry & 0xf0000000 == 0x80000000
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if file == nil || object == nil || buffer == nil || util.rz_buf_size(buffer) < HEADER_SIZE {
		return false
	}
	header := console_new_header(Header, buffer, 0)
	if header == nil {
		return false
	}
	object.bin_obj = header
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(file.o.bin_obj)
	file.o.bin_obj = nil
}

@(private = "file")
add_segments :: proc "contextless" (
	sections: ^util.Pointer_Vector,
	name_format: cstring,
	offsets, addresses, sizes: []u32be,
	permissions: u32,
) {
	for offset, i in offsets {
		if offset == 0 || addresses[i] == 0 || sizes[i] == 0 {
			continue
		}
		console_append(
			sections,
			Bin_Section {
				name = util.rz_str_newf(name_format, c.uint(i)),
				paddr = u64(offset),
				vaddr = u64(addresses[i]),
				size = u64(sizes[i]),
				vsize = u64(sizes[i]),
				perm = permissions,
			},
		)
	}
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if !util.precondition(header != nil) {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	offsets, addresses, sizes := &header.offsets, &header.addresses, &header.sizes
	add_segments(result, ".text%u", offsets.text[:], addresses.text[:], sizes.text[:], CONSOLE_PERM_RX)
	add_segments(result, ".data%u", offsets.data[:], addresses.data[:], sizes.data[:], io.PERM_R)
	if size := header.bss_size; size != 0 {
		console_add_section(result, ".bss", max(u64), size, header.bss_address, size, CONSOLE_PERM_RW)
	}
	return result
}

// Returns max(u64) if the address is not in the code.
@(private = "file")
offset_in_file :: proc "contextless" (header: ^Header, address: u32be) -> u64 {
	for start, i in header.addresses.text {
		if address >= start && address - start < header.sizes.text[i] {
			return u64(header.offsets.text[i]) + u64(address - start)
		}
	}
	return max(u64)
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if !util.precondition(header != nil) {
		return nil
	}
	return console_new_entry({vaddr = u64(header.entry), paddr = offset_in_file(header, header.entry)})
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := console_new_file_info(file, {"ROM", "Nintendo Wii/GC", "wii-ios", "ppc", 32})
	if result != nil {
		result.big_endian = true
	}
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return BASE_ADDRESS
}

@(private = "file")
add_array :: proc "contextless" (fields: ^util.Structured_Data, key: cstring, values: []u32be) {
	array := util.rz_structured_data_map_add_array(fields, key)
	for value in values {
		util.rz_structured_data_array_add_unsigned(array, u64(value), true)
	}
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	header := console_object(file, Header)
	if !util.precondition(header != nil) {
		return nil
	}
	root, fields := console_new_structure("dol")
	if root == nil {
		return nil
	}
	add_array(fields, "text_paddr", header.offsets.text[:])
	add_array(fields, "text_vaddr", header.addresses.text[:])
	add_array(fields, "text_size", header.sizes.text[:])
	add_array(fields, "data_paddr", header.offsets.data[:])
	add_array(fields, "data_vaddr", header.addresses.data[:])
	add_array(fields, "data_size", header.sizes.data[:])
	console_add_hex(fields, "bss_addr", header.bss_address)
	console_add_hex(fields, "bss_size", header.bss_size)
	console_add_hex(fields, "entrypoint", header.entry)
	return root
}

@(export)
rz_bin_plugin_dol: Bin_Plugin = {
	name          = "dol",
	desc          = "Nintendo Dolphin binary",
	license       = "BSD",
	author        = "pancake",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	entries       = entries,
	sections      = sections,
	maps          = rz_bin_maps_of_file_sections,
	info          = info,
	baddr         = baddr,
	bin_structure = structure,
}
