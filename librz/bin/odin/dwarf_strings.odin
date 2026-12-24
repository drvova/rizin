// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The strings which the functions of this file return are borrowed from the section.

// Takes ownership of the reader.
@(export)
rz_bin_dwarf_str_new :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Str {
	if !util.precondition(reader != nil) {
		return nil
	}
	str := (^Dwarf_Str)(util.calloc(1, size_of(Dwarf_Str)))
	if str == nil {
		return nil
	}
	str.R = reader
	return str
}

@(export)
rz_bin_dwarf_str_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Str {
	if !util.precondition(file != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_str")
	return rz_bin_dwarf_str_new(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_str_free :: proc "c" (str: ^Dwarf_Str) {
	if str == nil {
		return
	}
	reader_free(str.R)
	util.free(str)
}

@(export)
rz_bin_dwarf_str_get :: proc "c" (str: ^Dwarf_Str, offset: u64) -> cstring {
	if !util.precondition(str != nil) || !reader_seek(str.R, offset) {
		return nil
	}
	text, _ := reader_read_string(str.R)
	return text
}

// Takes ownership of the reader.
@(export)
rz_bin_dwarf_line_str_new :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Line_Str {
	return rz_bin_dwarf_str_new(reader)
}

@(export)
rz_bin_dwarf_line_str_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Line_Str {
	reader := dwarf_reader_from_file(file, ".debug_line_str")
	return rz_bin_dwarf_str_new(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_line_str_free :: proc "c" (str: ^Dwarf_Line_Str) {
	rz_bin_dwarf_str_free(str)
}

@(export)
rz_bin_dwarf_line_str_get :: proc "c" (str: ^Dwarf_Line_Str, offset: u64) -> cstring {
	return rz_bin_dwarf_str_get(str, offset)
}

@(private = "file")
read_str_offsets_header :: proc "contextless" (str_offsets: ^Dwarf_Str_Offsets) -> (ok: bool) {
	reader := str_offsets.R
	length, is_64bit := reader_read_initial_length(reader) or_return
	str_offsets.unit_length = length
	str_offsets.encoding.is_64bit = c.bool(is_64bit)
	str_offsets.encoding.version = reader_read(reader, u16) or_return
	str_offsets.padding = reader_read(reader, u16) or_return
	return true
}

// Takes ownership of the reader, also if it returns nil.
@(export)
rz_bin_dwarf_str_offsets_from_buf :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Str_Offsets {
	if !util.precondition(reader != nil) {
		return nil
	}
	str_offsets := (^Dwarf_Str_Offsets)(util.calloc(1, size_of(Dwarf_Str_Offsets)))
	if str_offsets == nil {
		return nil
	}
	str_offsets.R = reader
	if !read_str_offsets_header(str_offsets) {
		rz_bin_dwarf_str_offsets_free(str_offsets)
		return nil
	}
	return str_offsets
}

@(export)
rz_bin_dwarf_str_offsets_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Str_Offsets {
	if !util.precondition(file != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_str_offsets")
	return rz_bin_dwarf_str_offsets_from_buf(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_str_offsets_free :: proc "c" (str_offsets: ^Dwarf_Str_Offsets) {
	if str_offsets == nil {
		return
	}
	reader_free(str_offsets.R)
	util.free(str_offsets)
}

// base is the offset of the first entry of the unit in .debug_str_offsets.
@(export)
rz_bin_dwarf_str_offsets_get :: proc "c" (
	str: ^Dwarf_Str,
	str_offsets: ^Dwarf_Str_Offsets,
	base, index: u64,
) -> cstring {
	if !util.precondition(str != nil && str_offsets != nil) {
		return nil
	}
	is_64bit := bool(str_offsets.encoding.is_64bit)
	if !reader_seek(str_offsets.R, base + index * (8 if is_64bit else 4)) {
		return nil
	}
	offset, ok := reader_read_offset(str_offsets.R, is_64bit)
	return rz_bin_dwarf_str_get(str, offset) if ok else nil
}
