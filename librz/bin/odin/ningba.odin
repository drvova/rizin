// SPDX-FileCopyrightText: 2014-2019 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Game Boy Advance.
// See https://problemkaputt.de/gbatek-gba-cartridge-header.htm

@(private = "file")
LOGO_OFFSET :: 4

@(private = "file")
LOGO :: [156]u8 {
	0x24, 0xff, 0xae, 0x51, 0x69, 0x9a, 0xa2, 0x21, 0x3d, 0x84, 0x82, 0x0a, 0x84, 0xe4, 0x09, 0xad,
	0x11, 0x24, 0x8b, 0x98, 0xc0, 0x81, 0x7f, 0x21, 0xa3, 0x52, 0xbe, 0x19, 0x93, 0x09, 0xce, 0x20,
	0x10, 0x46, 0x4a, 0x4a, 0xf8, 0x27, 0x31, 0xec, 0x58, 0xc7, 0xe8, 0x33, 0x82, 0xe3, 0xce, 0xbf,
	0x85, 0xf4, 0xdf, 0x94, 0xce, 0x4b, 0x09, 0xc1, 0x94, 0x56, 0x8a, 0xc0, 0x13, 0x72, 0xa7, 0xfc,
	0x9f, 0x84, 0x4d, 0x73, 0xa3, 0xca, 0x9a, 0x61, 0x58, 0x97, 0xa3, 0x27, 0xfc, 0x03, 0x98, 0x76,
	0x23, 0x1d, 0xc7, 0x61, 0x03, 0x04, 0xae, 0x56, 0xbf, 0x38, 0x84, 0x00, 0x40, 0xa7, 0x0e, 0xfd,
	0xff, 0x52, 0xfe, 0x03, 0x6f, 0x95, 0x30, 0xf1, 0x97, 0xfb, 0xc0, 0x85, 0x60, 0xd6, 0x80, 0x25,
	0xa9, 0x63, 0xbe, 0x03, 0x01, 0x4e, 0x38, 0xe2, 0xf9, 0xa2, 0x34, 0xff, 0xbb, 0x3e, 0x03, 0x44,
	0x78, 0x00, 0x90, 0xcb, 0x88, 0x11, 0x3a, 0x94, 0x65, 0xc0, 0x7c, 0x63, 0x87, 0xf0, 0x3c, 0xaf,
	0xd6, 0x25, 0xe4, 0x8b, 0x38, 0x0a, 0xac, 0x72, 0x21, 0xd4, 0xf8, 0x07,
}

@(private = "file")
ROM_ADDRESS :: 0x8000000
@(private = "file")
ROM_SIZE :: 0x2000000

@(private = "file")
Header :: struct {
	// An ARM branch instruction.
	entry_point:      u32le,
	logo:             [156]u8,
	title:            [12]u8,
	game_code:        [4]u8,
	maker_code:       [2]u8,
	// Must be 0x96.
	fixed_value:      u8,
	main_unit_code:   u8,
	device_type:      u8,
	reserved_area_1:  [7]u8,
	software_version: u8,
	complement_check: u8,
	reserved_area_2:  [2]u8,
}
#assert(size_of(Header) == 0xc0)

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return util.precondition(buffer != nil) && console_has_magic(buffer, LOGO_OFFSET, LOGO)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(buffer != nil) || util.rz_buf_size(buffer) < size_of(Header) {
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

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if file == nil || file.buf == nil {
		return util.rz_pvector_new(util.free)
	}
	return console_new_entry({paddr = ROM_ADDRESS, vaddr = ROM_ADDRESS})
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	result := console_new_info({nil, "GameBoy Advance", "any", "arm", 32})
	if result != nil {
		result.file = console_text(header.title[:])
		result.type = console_text(header.game_code[:])
		result.dbg_info = BIN_DBG_STRIPPED
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_sections()
	if result == nil {
		return nil
	}
	console_add_section(result, "ROM", 0, util.rz_buf_size(file.buf), ROM_ADDRESS, ROM_SIZE, CONSOLE_PERM_RX)
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	header := console_object(file, Header)
	if !util.precondition(header != nil) {
		return nil
	}
	root, fields := console_new_structure("gba")
	if root == nil {
		return nil
	}
	console_add_hex(fields, "entry_point", header.entry_point)
	console_add_text(fields, "title", header.title[:])
	console_add_text(fields, "game_code", header.game_code[:])
	console_add_text(fields, "maker_code", header.maker_code[:])
	console_add_hex(fields, "fixed_value", header.fixed_value)
	console_add_hex(fields, "main_unit_code", header.main_unit_code)
	console_add_hex(fields, "device_type", header.device_type)
	console_add_hexdump(fields, "reserved_area_1", header.reserved_area_1[:])
	console_add_hex(fields, "software_version", header.software_version)
	console_add_hex(fields, "complement_check", header.complement_check)
	console_add_hexdump(fields, "reserved_area_2", header.reserved_area_2[:])
	return root
}

@(export)
rz_bin_plugin_ningba: Bin_Plugin = {
	name          = "ningba",
	desc          = "Nintendo Game Boy Advance",
	license       = "LGPL3",
	author        = "condret",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	entries       = entries,
	info          = info,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	bin_structure = structure,
}
