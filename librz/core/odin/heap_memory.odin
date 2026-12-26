// SPDX-FileCopyrightText: 2016 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads the memory of heaps and prints colored text, for the commands of all allocators.
package rz_core

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

HEAP_COLOR_RESET :: "\x1b[0m"

// Fails unless all bytes are mapped.
heap_read :: #force_inline proc "contextless" (io_handle: ^io.Io, addr: u64, buffer: []u8) -> bool {
	return bool(io.rz_io_read_at_mapped(io_handle, addr, raw_data(buffer), c.size_t(len(buffer))))
}

// Like heap_read(), but the caller owns the result and frees it with util.free(raw_data()).
heap_read_new :: proc "contextless" (io_handle: ^io.Io, addr: u64, size: u32) -> (bytes: []u8, ok: bool) {
	memory := ([^]u8)(util.calloc(1, c.size_t(size)))
	if memory == nil {
		return nil, false
	}
	bytes = memory[:size]
	if !heap_read(io_handle, addr, bytes) {
		util.free(memory)
		return nil, false
	}
	return bytes, true
}

heap_load16 :: #force_inline proc "contextless" (bytes: []u8, offset: u32) -> u16 {
	return u16(intrinsics.unaligned_load((^u16le)(raw_data(bytes[offset:][:2]))))
}

heap_load32 :: #force_inline proc "contextless" (bytes: []u8, offset: u32) -> u32 {
	return u32(intrinsics.unaligned_load((^u32le)(raw_data(bytes[offset:][:4]))))
}

heap_load64 :: #force_inline proc "contextless" (bytes: []u8, offset: u32) -> u64 {
	return u64(intrinsics.unaligned_load((^u64le)(raw_data(bytes[offset:][:8]))))
}

// Loads a value of 8 bytes if ptr_size is 8, else one of 4 bytes.
heap_load_word :: #force_inline proc "contextless" (bytes: []u8, offset: u32, ptr_size: u8) -> u64 {
	return heap_load64(bytes, offset) if ptr_size == 8 else u64(heap_load32(bytes, offset))
}

heap_read_word :: proc "contextless" (io_handle: ^io.Io, addr: u64, ptr_size: u8) -> (value: u64, ok: bool) {
	buffer: [8]u8
	bytes := buffer[:8 if ptr_size == 8 else 4]
	if !heap_read(io_handle, addr, bytes) {
		return 0, false
	}
	return heap_load_word(bytes, 0, ptr_size), true
}

heap_config_int :: proc "contextless" (core: ^Core, name: cstring) -> c.int {
	return c.int(config.rz_config_get_i(core.config, name))
}

heap_palette :: #force_inline proc "contextless" (core: ^Core) -> ^cons.Printable_Palette {
	return &core.cons.current.pal
}

// A file which was loaded for a moment only.
Heap_File :: struct {
	file:    ^binary.Bin_File,
	// The file to select again, can be nil.
	current: ^binary.Bin_File,
}

// Loads and selects a file.
heap_open_file :: proc "contextless" (core: ^Core, path: cstring) -> (opened: Heap_File, ok: bool) {
	opened.current = binary.rz_bin_cur(core.bin)
	options: binary.Bin_Options
	binary.rz_bin_options_init(&options, -1, 0, 0, false)
	load := &options.obj_opts
	load.elf_load_sections = config.rz_config_get_bool(core.config, "elf.load.sections")
	load.elf_checks_sections = config.rz_config_get_bool(core.config, "elf.checks.sections")
	load.elf_checks_segments = config.rz_config_get_bool(core.config, "elf.checks.segments")
	opened.file = binary.rz_bin_open(core.bin, path, &options)
	return opened, opened.file != nil
}

// Closes the file and selects the previous one.
heap_close_file :: proc "contextless" (core: ^Core, opened: Heap_File) {
	binary.rz_bin_file_delete(core.bin, opened.file)
	if opened.current != nil {
		binary.rz_bin_file_set_obj(opened.current, opened.current.o)
		binary.rz_bin_set_cur_binfile(core.bin, opened.current)
	}
}

@(private = "file")
find_symbol_address :: proc "contextless" (object: ^binary.Bin_Object, name: cstring) -> (address: u64, ok: bool) {
	symbols := binary.rz_bin_object_get_symbols(object)
	if symbols == nil {
		return 0, false
	}
	for symbol in binary.elements(symbols, binary.Bin_Symbol) {
		if symbol.name == name {
			return symbol.vaddr, true
		}
	}
	return 0, false
}

// Finds a symbol in a file, which is not part of the project. The address is final unless the
// file is position independent.
heap_symbol_address :: proc "contextless" (core: ^Core, path, name: cstring) -> (address: u64, is_pie, ok: bool) {
	opened := heap_open_file(core, path) or_return
	defer heap_close_file(core, opened)
	object := binary.rz_bin_cur_object(core.bin)
	if object != nil {
		address, ok = find_symbol_address(object, name)
		is_pie = object.info != nil && bool(object.info.has_pie)
	}
	return
}

@(private = "file")
end_color :: proc "contextless" (core: ^Core, is_colored: bool) {
	if is_colored {
		cons.rz_cons_strcat(core.cons, HEAP_COLOR_RESET)
	}
}

@(private = "file")
begin_color :: proc "contextless" (core: ^Core, color: cstring) -> bool {
	if color == nil || config.rz_config_get_i(core.config, "scr.color") == 0 {
		return false
	}
	cons.rz_cons_strcat(core.cons, color)
	return true
}

// Prints the text in the color, which can be nil, if colors are enabled.
heap_print :: proc "contextless" (core: ^Core, color: cstring, text: cstring) {
	is_colored := begin_color(core, color)
	cons.rz_cons_strcat(core.cons, text)
	end_color(core, is_colored)
}

// Like heap_print(), with a line feed in the color.
heap_print_line :: proc "contextless" (core: ^Core, color: cstring, text: cstring) {
	is_colored := begin_color(core, color)
	cons.rz_cons_strcat(core.cons, text)
	cons.rz_cons_strcat(core.cons, "\n")
	end_color(core, is_colored)
}

// Like heap_print() for a format with up to three conversions, which all take 64 bits.
heap_print_values :: proc "contextless" (core: ^Core, color: cstring, format: cstring, values: ..u64) {
	padded: [3]u64
	copy(padded[:], values)
	is_colored := begin_color(core, color)
	cons.rz_cons_printf(core.cons, format, padded[0], padded[1], padded[2])
	end_color(core, is_colored)
}
