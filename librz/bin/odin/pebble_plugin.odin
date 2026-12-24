// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The loader for apps of Pebble watches, see https://pebbledev.org/wiki/Applications

@(private = "file")
MAGIC :: "PBLAPP\x00\x00"

// The start of a file, all numbers are little endian.
@(private = "file")
Pebble_Header :: struct {
	magic:            [8]u8,
	// The versions of the structure, of the SDK and of the app: major, then minor.
	versions:         [6]u8,
	// Without the relocations.
	size:             u16,
	entry:            u32,
	// Of the app without this structure and the relocations.
	crc:              u32,
	// Both are not terminated if they use all bytes.
	name:             [32]u8,
	company:          [32]u8,
	icon_resource_id: u32,
	// The system writes the address when it loads the app.
	symbol_table:     u32,
	flags:            u32,
	relocs_start:     u32,
	reloc_count:      u32,
	uuid:             [16]u8,
}
#assert(size_of(Pebble_Header) == 124)

@(private = "file")
TEXT_START :: 0x80

@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, header: ^Pebble_Header) -> bool {
	cursor := Loader_Cursor {
		buffer = buffer,
	}
	loader_read(&cursor, &header.magic) or_return
	for &version in header.versions {
		loader_read(&cursor, &version) or_return
	}
	loader_read(&cursor, &header.size) or_return
	loader_read_words(&cursor, &header.entry, &header.crc) or_return
	loader_read(&cursor, &header.name) or_return
	loader_read(&cursor, &header.company) or_return
	loader_read_words(
		&cursor,
		&header.icon_resource_id,
		&header.symbol_table,
		&header.flags,
		&header.relocs_start,
		&header.reloc_count,
	) or_return
	return loader_read(&cursor, &header.uuid)
}

// Returns the header, or nil if the file is not loaded.
@(private = "file")
header_of :: proc "contextless" (file: ^Bin_File) -> ^Pebble_Header {
	header := (^Pebble_Header)(file.o.bin_obj)
	if header == nil {
		log_error("Invalid PebbleAppInfo header\n", "header_of")
	}
	return header
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [8]u8
	return c.bool(buffer_read(buffer, 0, &magic) && magic == MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	header := new_zeroed(Pebble_Header)
	if header == nil || !read_header(buffer, header) {
		util.free(header)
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
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	header := header_of(file)
	if header == nil {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		log_error("Failed to allocate Pebble RzBinInfo\n", "info")
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("pebble")
	result.bclass = util.rz_str_ndup(&header.name[0], len(header.name))
	result.rclass = util.rz_str_ndup(&header.company[0], len(header.company))
	result.os = util.rz_str_dup("rtos")
	result.subsystem = util.rz_str_dup("pebble")
	result.machine = util.rz_str_dup("watch")
	// The apps have only code for Thumb.
	result.arch = util.rz_str_dup("arm")
	result.bits = 16
	result.has_va = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := header_of(file)
	if header == nil {
		return nil
	}
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	add_part :: proc "contextless" (result: ^util.Pointer_Vector, name: cstring, start, size: u64, perm: u32) {
		loader_add_section(result, name, start, start, size, size, perm)
	}
	relocs := u64(header.relocs_start)
	symbols := u64(header.symbol_table)
	text_end := max(min(relocs, symbols), TEXT_START)
	add_part(result, "relocs", relocs, u64(header.reloc_count) * size_of(u32), io.PERM_RW)
	add_part(result, "symtab", symbols, 0, io.PERM_R)
	add_part(result, "text", TEXT_START, text_end - TEXT_START, io.PERM_RWX)
	add_part(result, "header", 0, size_of(Pebble_Header), io.PERM_R)
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := header_of(file)
	if header == nil {
		return nil
	}
	return loader_new_entry(u64(header.entry), u64(header.entry))
}

@(export)
rz_bin_plugin_pebble: Bin_Plugin = {
	name         = "pebble",
	desc         = "Pebble Watch App",
	license      = "LGPL",
	author       = "pancake",
	load_buffer  = load_buffer,
	destroy      = destroy,
	check_buffer = check_buffer,
	baddr        = baddr,
	entries      = entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = sections,
	info         = info,
}
