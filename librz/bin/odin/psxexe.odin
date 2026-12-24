// SPDX-FileCopyrightText: 2015-2018 Dax89 <trogu.davide@gmail.com>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the executables of the PlayStation 1.

@(private = "file")
MAGIC :: [8]u8{'P', 'S', '-', 'X', ' ', 'E', 'X', 'E'}

@(private = "file")
TEXT_OFFSET :: 0x800

@(private = "file")
Header :: struct {
	id:            [8]u8,
	text:          u32le,
	data:          u32le,
	pc:            u32le,
	gp:            u32le,
	text_address:  u32le,
	text_size:     u32le,
	data_address:  u32le,
	data_size:     u32le,
	bss_address:   u32le,
	bss_size:      u32le,
	stack_address: u32le,
	stack_size:    u32le,
	saved_sp:      u32le,
	saved_fp:      u32le,
	saved_gp:      u32le,
	saved_ra:      u32le,
	saved_s0:      u32le,
}
#assert(size_of(Header) == 76)

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return console_has_magic(buffer, 0, MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !check_buffer(buffer) {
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
	header := console_object(file, Header)
	if header != nil {
		util.free(header)
		file.o.bin_obj = nil
	}
}

// Read the header again from the file, which can have been changed.
@(private = "file")
read_header :: proc "contextless" (file: ^Bin_File, procedure: cstring) -> (header: Header, ok: bool) {
	ok = console_read(file.buf, 0, &header)
	if !ok {
		log_error("Truncated Header\n", procedure)
	}
	return
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if _, ok := read_header(file, "info"); !ok {
		return nil
	}
	result := console_new_file_info(
		file,
		{"Sony PlayStation 1 Executable", "Sony PlayStation 1", "psx", "mips", 32},
	)
	if result != nil {
		result.cpu = util.rz_str_dup("mips3")
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header, ok := read_header(file, "sections")
	if !ok {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	size := util.rz_buf_size(file.buf)
	console_append(
		result,
		Bin_Section {
			name = util.rz_str_dup("TEXT"),
			paddr = TEXT_OFFSET,
			size = size - TEXT_OFFSET if size > TEXT_OFFSET else 0,
			vaddr = u64(header.text_address),
			vsize = u64(header.text_size),
			perm = CONSOLE_PERM_RX,
			has_strings = true,
		},
	)
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header, ok := read_header(file, "entries")
	if !ok {
		return nil
	}
	return console_new_entry(
		{paddr = u64(header.pc - header.text_address + TEXT_OFFSET), vaddr = u64(header.pc)},
	)
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Raw_Binary
	options.min_length = 20
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	header := console_object(file, Header)
	if !util.precondition(header != nil) {
		return nil
	}
	root, fields := console_new_structure("psxexe")
	if root == nil {
		return nil
	}
	console_add_text(fields, "id", header.id[:])
	console_add_hex(fields, "text", header.text)
	console_add_hex(fields, "data", header.data)
	console_add_hex(fields, "pc0", header.pc)
	console_add_hex(fields, "gp0", header.gp)
	console_add_hex(fields, "t_addr", header.text_address)
	console_add_hex(fields, "t_size", header.text_size)
	console_add_hex(fields, "d_addr", header.data_address)
	console_add_hex(fields, "d_size", header.data_size)
	console_add_hex(fields, "b_addr", header.bss_address)
	console_add_hex(fields, "b_size", header.bss_size)
	console_add_hex(fields, "s_addr", header.stack_address)
	console_add_hex(fields, "s_size", header.stack_size)
	console_add_hex(fields, "saved_sp", header.saved_sp)
	console_add_hex(fields, "saved_fp", header.saved_fp)
	console_add_hex(fields, "saved_gp", header.saved_gp)
	console_add_hex(fields, "saved_ra", header.saved_ra)
	console_add_hex(fields, "saved_s0", header.saved_s0)
	return root
}

@(export)
rz_bin_plugin_psxexe: Bin_Plugin = {
	name          = "psxexe",
	desc          = "Sony PlayStation 1 executable",
	license       = "LGPL3",
	author        = "Dax89",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	info          = info,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	entries       = entries,
	strings       = strings,
	bin_structure = structure,
	destroy       = destroy,
}
