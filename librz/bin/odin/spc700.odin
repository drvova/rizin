// SPDX-FileCopyrightText: 2015-2019 - maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

// Loader for the sound files with the memory of the SPC700 of the Super Nintendo.

@(private = "file")
MAGIC :: "SNES-SPC700 Sound File Data"

@(private = "file")
Header :: struct {
	signature:  [33]u8,
	signature2: [2]u8,
	// 0x1a if there is an ID666 tag.
	id666:      u8,
	version:    u8,
}
#assert(size_of(Header) == 37)

@(private = "file")
RAM_OFFSET :: 0x100
@(private = "file")
RAM_SIZE :: 0x10000

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [len(MAGIC)]u8
	return buffer_read(buffer, 0, &magic) && string(magic[:]) == MAGIC
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return check_buffer(buffer)
}

@(private = "file")
has_header :: proc "contextless" (file: ^Bin_File) -> bool {
	header: Header
	if !buffer_read(file.buf, 0, &header) {
		libc.fprintf(libc.stderr, "Truncated Header\n")
		return false
	}
	return true
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !has_header(file) {
		return nil
	}
	return console_new_file_info(file, {"Sound File Data", "SPC700", "spc700", "spc700", 16})
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_header(file) {
		return nil
	}
	result := console_new_sections()
	if result != nil {
		console_add_section(result, "RAM", RAM_OFFSET, RAM_SIZE, 0, RAM_SIZE, io.PERM_R)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return console_new_entry({paddr = RAM_OFFSET})
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.buf != nil) {
		return nil
	}
	header: Header
	if !buffer_read(file.buf, 0, &header) {
		return nil
	}
	root, fields := console_new_structure("spc700")
	if root == nil {
		return nil
	}
	console_add_text(fields, "signature", header.signature[:])
	util.rz_structured_data_map_add_bytes(
		fields,
		"signature2",
		&header.signature2[0],
		len(header.signature2),
		.Default,
	)
	console_add_boolean(fields, "has_id666", header.id666 == 0x1a)
	console_add_hex(fields, "version", header.version)
	return root
}

@(export)
rz_bin_plugin_spc700: Bin_Plugin = {
	name          = "spc700",
	desc          = "SNES SPC700 sound data",
	license       = "LGPL3",
	author        = "maijin",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	info          = info,
	bin_structure = structure,
}
