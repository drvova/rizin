// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The end of the image is at the end of the first MiB of the memory, which has
// segments of 64 KiB.
@(private = "file")
SEGMENT_SIZE :: 0x10000
@(private = "file")
BOOT_SEGMENT_ADDRESS :: 0xf0000
@(private = "file")
EXTENSION_SEGMENT_ADDRESS :: 0xe0000

// The CPU starts at F000:FFF0.
@(private = "file")
RESET_VECTOR :: 0xfff0

@(private = "file")
FAR_JUMP :: 0xea
@(private = "file")
NEAR_JUMP :: 0xe9

// Returns the first byte at the reset vector of an image with at least one segment.
@(private = "file")
read_first_opcode :: proc "contextless" (buffer: ^util.Buffer) -> (opcode: u8, ok: bool) {
	ok = buffer_read(buffer, util.rz_buf_size(buffer) - SEGMENT_SIZE + RESET_VECTOR, &opcode)
	return
}

@(private = "file")
has_extension :: #force_inline proc "contextless" (file: ^Bin_File) -> bool {
	return file.size >= 2 * SEGMENT_SIZE
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	if util.rz_buf_size(buffer) < SEGMENT_SIZE {
		return false
	}
	// A file of one of these formats can have the opcode at this offset by chance.
	start: [3]u8
	if !buffer_read(buffer, 0, &start) {
		return false
	}
	if start[0] == 0xcf || start[0] == 0x7f || start == "dex" || start[0] == 'M' && start[1] == 'Z' {
		return false
	}
	opcode, ok := read_first_opcode(buffer)
	return c.bool(ok && (opcode == FAR_JUMP || opcode == NEAR_JUMP))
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
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("bios")
	result.bclass = util.rz_str_dup("1.0")
	result.rclass = util.rz_str_dup("bios")
	result.os = util.rz_str_dup("any")
	result.subsystem = util.rz_str_dup("unknown")
	result.machine = util.rz_str_dup("pc")
	result.arch = util.rz_str_dup("x86")
	result.has_va = true
	result.bits = 16
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	size := util.rz_buf_size(file.buf)
	add_segment :: proc "contextless" (result: ^util.Pointer_Vector, name: cstring, paddr, vaddr: u64) {
		loader_add_section(result, name, paddr, vaddr, SEGMENT_SIZE, SEGMENT_SIZE, io.PERM_RWX)
	}
	add_segment(result, "bootblk", size - SEGMENT_SIZE, BOOT_SEGMENT_ADDRESS)
	if has_extension(file) {
		add_segment(result, "_e000", size - 2 * SEGMENT_SIZE, EXTENSION_SEGMENT_ADDRESS)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return loader_new_entry(0, BOOT_SEGMENT_ADDRESS + RESET_VECTOR)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	result, root := loader_new_structure("bios")
	if result == nil {
		return nil
	}
	if entry := util.rz_structured_data_map_add_map(root, "entry_point"); entry != nil {
		if opcode, ok := read_first_opcode(file.buf); ok {
			loader_add_number(entry, "opcode", u64(opcode), .Hexadecimal)
			switch opcode {
			case FAR_JUMP:
				util.rz_structured_data_map_add_string(entry, "type", "far jump")
			case NEAR_JUMP:
				util.rz_structured_data_map_add_string(entry, "type", "near jump")
			}
		}
	}
	array := util.rz_structured_data_map_add_array(root, "sections")
	if array == nil {
		return result
	}
	add_segment :: proc "contextless" (array: ^util.Structured_Data, name: cstring, address: u64) {
		segment := util.rz_structured_data_array_add_map(array)
		if segment == nil {
			return
		}
		util.rz_structured_data_map_add_string(segment, "name", name)
		loader_add_number(segment, "address", address, .Hexadecimal)
		loader_add_number(segment, "size", SEGMENT_SIZE, .Hexadecimal)
	}
	add_segment(array, "bootblk", BOOT_SEGMENT_ADDRESS)
	if has_extension(file) {
		add_segment(array, "_e000", EXTENSION_SEGMENT_ADDRESS)
	}
	return result
}

@(export)
rz_bin_plugin_bios: Bin_Plugin = {
	name          = "bios",
	desc          = "BIOS binary",
	license       = "LGPL",
	author        = "pancake",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	baddr         = baddr,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	info          = info,
	bin_structure = structure,
}
