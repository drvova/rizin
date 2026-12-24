// SPDX-FileCopyrightText: 2016-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The start of a file, all numbers are little endian. The magic ends with the
// version as a digit: the header of version 0 ends before parameters, the one of
// version 1 before tls_map.
@(private = "file")
Menuet_Header :: struct {
	magic:          [8]u8,
	header_version: u32, // The required OS in version 0
	program_start:  u32,
	image_size:     u32,
	memory_size:    u32,
	stack_pointer:  u32, // Reserved in version 0
	parameters:     u32,
	path:           u32,
	tls_map:        u32,
	import_start:   u32,
	import_end:     u32,
	entry_point:    u32,
}
#assert(size_of(Menuet_Header) == 52)

@(private = "file")
SMALLEST_SIZE :: 32
@(private = "file")
SIZE_OF_VERSION_1 :: int(offset_of(Menuet_Header, tls_map))

@(private = "file")
has_magic :: #force_inline proc "contextless" (magic: [8]u8) -> bool {
	magic := magic
	return string(magic[:7]) == "MENUET0"
}

// Returns the header as far as the file has it, the rest is 0. It is empty if the start
// of the file cannot be read, which includes some bytes after the longest header.
@(private = "file")
read_partial_header :: proc "contextless" (file: ^Bin_File) -> Menuet_Header {
	start: struct #raw_union {
		header: Menuet_Header,
		bytes:  [64]u8,
	}
	util.rz_buf_read_at(file.buf, 0, &start.bytes[0], min(size_of(start), util.rz_buf_size(file.buf)))
	return start.header
}

// Read the header of the version. is_truncated is set if the file is smaller than
// the header of version 2, which then ends like the one of version 1.
@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer) -> (header: Menuet_Header, is_truncated, ok: bool) {
	size := util.rz_buf_size(buffer)
	if size < SMALLEST_SIZE {
		return
	}
	cursor := Loader_Cursor {
		buffer = buffer,
	}
	loader_read(&cursor, &header.magic) or_return
	if !has_magic(header.magic) {
		return
	}
	loader_read_words(
		&cursor,
		&header.header_version,
		&header.program_start,
		&header.image_size,
		&header.memory_size,
		&header.stack_pointer,
	) or_return
	switch header.magic[7] {
	case '0':
		return header, false, true
	case '1', '2':
		loader_read_words(&cursor, &header.parameters, &header.path) or_return
	case:
		return
	}
	if header.magic[7] == '1' {
		return header, false, true
	}
	if size < size_of(Menuet_Header) {
		return header, true, true
	}
	loader_read_words(
		&cursor,
		&header.tls_map,
		&header.import_start,
		&header.import_end,
		&header.entry_point,
	) or_return
	return header, false, true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [8]u8
	if !buffer_read(buffer, 0, &magic) || util.rz_buf_size(buffer) < SMALLEST_SIZE || !has_magic(magic) {
		return false
	}
	switch magic[7] {
	case '0' ..= '2':
		return true
	}
	log_error("Unsupported MENUET version header\n", "check_buffer")
	return false
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return check_buffer(buffer)
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.buf != nil) {
		return nil
	}
	header, is_truncated, ok := read_header(file.buf)
	if !ok {
		return nil
	}
	result, root := loader_new_structure("menuet")
	if result == nil {
		return nil
	}
	version := header.magic[7]
	loader_add_bytes(root, "magic", &header.magic)
	loader_add_number(root, "version", u64(version - '0'), .Decimal)
	loader_add_number(root, "program_start", u64(header.program_start), .Hexadecimal)
	loader_add_number(root, "image_size", u64(header.image_size), .Hexadecimal)
	loader_add_number(root, "memory_size", u64(header.memory_size), .Hexadecimal)
	if version == '0' {
		loader_add_number(root, "required_os", u64(header.header_version), .Decimal)
		loader_add_number(root, "reserved", u64(header.stack_pointer), .Hexadecimal)
		return result
	}
	if is_truncated {
		util.rz_structured_data_map_add_boolean(root, "truncated", true)
		return result
	}
	loader_add_number(root, "header_version", u64(header.header_version), .Decimal)
	loader_add_number(root, "stack_pointer", u64(header.stack_pointer), .Hexadecimal)
	loader_add_number(root, "parameters" if version == '1' else "cmdline", u64(header.parameters), .Hexadecimal)
	loader_add_number(root, "path", u64(header.path), .Hexadecimal)
	if version == '2' {
		loader_add_number(root, "tls_map", u64(header.tls_map), .Hexadecimal)
		loader_add_number(root, "import_start", u64(header.import_start), .Hexadecimal)
		loader_add_number(root, "import_end", u64(header.import_end), .Hexadecimal)
		loader_add_number(root, "entry_point", u64(header.entry_point), .Hexadecimal)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := read_partial_header(file)
	switch header.magic[7] {
	case '0' ..= '2':
		start := u64(header.program_start)
		return loader_new_entry(start, start)
	}
	return nil
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if file.o.info == nil {
		return nil
	}
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	add_part :: proc "contextless" (result: ^util.Pointer_Vector, name: cstring, start, size: u64, perm: u32) -> bool {
		vsize := loader_padded_size(size, LOADER_PAGE_SIZE)
		return loader_add_section(result, name, start, start, size, vsize, perm) != nil
	}
	header := read_partial_header(file)
	if !add_part(result, "text", u64(header.program_start), u64(header.image_size), io.PERM_RX) {
		return result
	}
	if header.magic[7] == '2' {
		size := max(header.import_end, header.import_start) - header.import_start
		add_part(result, "idata", u64(header.import_start), u64(size), io.PERM_R)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("program")
	result.rclass = util.rz_str_dup("menuet")
	result.os = util.rz_str_dup("MenuetOS")
	result.arch = util.rz_str_dup("x86")
	result.machine = util.rz_str_dup("x86")
	result.subsystem = util.rz_str_dup("kolibri")
	result.type = util.rz_str_dup("EXEC")
	result.bits = 32
	result.has_va = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
size :: proc "c" (file: ^Bin_File) -> u64 {
	if file.o.info == nil {
		file.o.info = info(file)
	}
	if file.o.info == nil {
		return 0
	}
	image_size: u32
	util.rz_buf_read_at(file.buf, u64(offset_of(Menuet_Header, image_size)), ([^]u8)(&image_size), size_of(image_size))
	return u64(image_size)
}

@(private = "file")
create :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	header := Menuet_Header {
		magic          = "MENUET01",
		header_version = 1,
		program_start  = u32(SIZE_OF_VERSION_1),
		image_size     = 0x1000,
		memory_size    = 0x1000,
		stack_pointer  = 0x1000,
	}
	buffer := util.rz_buf_new_with_bytes(nil, 0)
	util.rz_buf_append_bytes(buffer, ([^]u8)(&header), u64(SIZE_OF_VERSION_1))
	util.rz_buf_append_bytes(buffer, code, u64(code_length))
	return buffer
}

@(export)
rz_bin_plugin_menuet: Bin_Plugin = {
	name          = "menuet",
	desc          = "Menuet/KolibriOS binary",
	license       = "LGPL3",
	author        = "pancake",
	load_buffer   = load_buffer,
	size          = size,
	check_buffer  = check_buffer,
	baddr         = baddr,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	info          = info,
	bin_structure = structure,
	create        = create,
}
