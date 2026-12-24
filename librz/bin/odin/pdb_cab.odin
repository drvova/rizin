// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

// Mirrors mscabd_file in mspack.h. Members behind attributes are not used.
@(private = "file")
Cab_File :: struct {
	next:       ^Cab_File,
	filename:   cstring,
	length:     c.uint,
	attributes: c.int,
}

// Set in the attributes if the name of the file is UTF-8.
@(private = "file")
CAB_UTF8_NAME :: 0x80

// Mirrors mscabd_cabinet. Members behind files are not used.
@(private = "file")
Cabinet :: struct {
	next:          ^Cabinet,
	filename:      cstring,
	base_offset:   posix.off_t,
	length:        c.uint,
	previous:      ^Cabinet,
	following:     ^Cabinet,
	previous_name: cstring,
	next_name:     cstring,
	previous_info: cstring,
	next_info:     cstring,
	files:         ^Cab_File,
}

// Mirrors mscab_decompressor.
@(private = "file")
Decompressor :: struct {
	open:       proc "c" (self: ^Decompressor, filename: cstring) -> ^Cabinet,
	close:      proc "c" (self: ^Decompressor, cabinet: ^Cabinet),
	search:     proc "c" (self: ^Decompressor, filename: cstring) -> ^Cabinet,
	append:     proc "c" (self: ^Decompressor, cabinet, next: ^Cabinet) -> c.int,
	prepend:    proc "c" (self: ^Decompressor, cabinet, previous: ^Cabinet) -> c.int,
	extract:    proc "c" (self: ^Decompressor, file: ^Cab_File, filename: cstring) -> c.int,
	set_param:  proc "c" (self: ^Decompressor, param, value: c.int) -> c.int,
	last_error: proc "c" (self: ^Decompressor) -> c.int,
}

// The offsets in subprojects/libmspack.
when size_of(rawptr) == 8 {
	#assert(offset_of(Cab_File, attributes) == 20)
	#assert(offset_of(Cabinet, files) == 80)
	#assert(offset_of(Decompressor, extract) == 40)
	#assert(offset_of(Decompressor, last_error) == 56)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From libmspack. The default system is used if system is nil.
	mspack_create_cab_decompressor :: proc(system: rawptr) -> ^Decompressor ---
	mspack_destroy_cab_decompressor :: proc(self: ^Decompressor) ---
}

@(private = "file")
is_separator :: #force_inline proc "contextless" (character: u8) -> bool {
	return character == '/' || character == '\\'
}

// Returns the first directory of the path with its separator, or nil.
@(private = "file")
first_directory :: proc "contextless" (path: []u8) -> []u8 {
	for character, i in path {
		if is_separator(character) {
			return path[:i + 1]
		}
	}
	return nil
}

// Guess by the names of all files whether the slash separates directories. In a
// cabinet of Windows it is the backslash.
@(private = "file")
uses_unix_paths :: proc "contextless" (files: ^Cab_File) -> bool {
	has_slash, has_backslash: bool
	for file := files; file != nil; file = file.next {
		for character in util.str_slice(file.filename) {
			has_slash |= character == '/'
			has_backslash |= character == '\\'
		}
	}
	if !has_slash || !has_backslash {
		return has_slash
	}

	if files.next == nil {
		directory := first_directory(util.str_slice(files.filename))
		return directory[len(directory) - 1] == '/'
	}
	// Two files in a row in the same directory show the separator.
	previous: []u8
	for file := files; file != nil; file = file.next {
		directory := first_directory(util.str_slice(file.filename))
		if len(directory) > 0 && string(directory) == string(previous) {
			return directory[len(directory) - 1] != '\\'
		}
		previous = directory
	}
	return false
}

@(private = "file")
is_valid_code_point :: proc "contextless" (code_point: util.Code_Point) -> bool {
	switch code_point {
	case 0, 0xd800 ..= 0xdfff, 0xfffe, 0xffff:
		return false
	}
	return code_point <= util.LAST_CODE_POINT
}

// Write name with '/' as the separator. Returns its length. Invalid
// UTF-8 is replaced byte by byte.
@(private = "file")
convert_name :: proc "contextless" (output: [^]u8, name: []u8, is_utf8, is_unix: bool) -> int {
	separator, other: util.Code_Point = '\\', '/'
	if is_unix {
		separator, other = other, separator
	}
	written := 0
	for rest := name; len(rest) > 0; {
		code_point := util.Code_Point(rest[0])
		length := 1
		if is_utf8 {
			length = int(util.rz_utf8_decode(raw_data(rest), c.size_t(len(rest)), &code_point, true))
			if length == 0 || !is_valid_code_point(code_point) {
				length = 1
				code_point = 0xfffd
			}
		}
		rest = rest[length:]
		switch code_point {
		case separator:
			code_point = '/'
		case other:
			code_point = '\\'
		}
		if is_utf8 {
			written += int(util.rz_utf8_encode(output[written:], code_point))
		} else {
			output[written] = u8(code_point)
			written += 1
		}
	}
	return written
}

// Returns the path in directory for a file, which cannot be outside of it. It is
// released with free().
@(private = "file")
output_path :: proc "contextless" (file: ^Cab_File, directory: cstring, is_unix: bool) -> [^]u8 {
	prefix := util.str_slice(directory)
	name := util.str_slice(file.filename)
	// A code point has up to four bytes.
	path := ([^]u8)(util.malloc(c.size_t(len(prefix) + 1 + 4 * len(name) + 2)))
	if path == nil {
		log_error("Cannot allocate sanitized name\n", #procedure)
		return nil
	}
	if len(prefix) > 0 {
		intrinsics.mem_copy_non_overlapping(path, raw_data(prefix), len(prefix))
	}
	path[len(prefix)] = '/'
	converted := path[len(prefix) + 1:]
	length := convert_name(converted, name, file.attributes & CAB_UTF8_NAME != 0, is_unix)

	leading := 0
	for leading < length && is_separator(converted[leading]) {
		leading += 1
	}
	if leading > 0 && leading == length {
		converted[0] = '_'
		length = 1
	} else {
		length -= leading
		intrinsics.mem_copy(converted, converted[leading:], length)
	}
	converted[length] = 0

	for i := 0; i + 2 < length; i += 1 {
		if converted[i] == '.' && converted[i + 1] == '.' && is_separator(converted[i + 2]) {
			converted[i] = '_'
			converted[i + 1] = '_'
			i += 2
		}
	}
	return path
}

@(private = "file")
last_error :: proc "contextless" (decompressor: ^Decompressor) -> cstring {
	switch decompressor.last_error(decompressor) {
	case 2:
		return "MSPACK_ERR_OPEN"
	case 3:
		return "MSPACK_ERR_READ"
	case 4:
		return "MSPACK_ERR_WRITE"
	case 5:
		return "MSPACK_ERR_SEEK"
	case 6:
		return "MSPACK_ERR_NOMEMORY"
	case 7:
		return "MSPACK_ERR_SIGNATURE"
	case 8:
		return "MSPACK_ERR_DATAFORMAT"
	case 9:
		return "MSPACK_ERR_CHECKSUM"
	case 11:
		return "MSPACK_ERR_DECRUNCH"
	}
	util.warn_if_reached()
	return "unknown"
}

@(private = "file")
extract_file :: proc "contextless" (
	decompressor: ^Decompressor,
	file: ^Cab_File,
	directory: cstring,
	is_unix: bool,
) -> bool {
	path := output_path(file, directory, is_unix)
	if path == nil {
		return false
	}
	defer util.free(path)
	if decompressor.extract(decompressor, file, cstring(path)) != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"cab_extract: %s: %s\n",
			path,
			last_error(decompressor),
		)
		return false
	}
	util.rz_log(#procedure, #file, #line, .Info, nil, "cab_extract: extracted %s\n", path)
	return true
}

// Extract all files of a cabinet, as which symbol servers store PDB files.
@(export)
rz_bin_pdb_extract_in_folder :: proc "c" (cabinet_path, directory: cstring) -> c.bool {
	if !util.precondition(cabinet_path != nil && directory != nil) {
		return false
	}
	if !util.rz_file_exists(cabinet_path) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"%s is not a file or does not exist.\n",
			cabinet_path,
		)
		return false
	}
	if !util.rz_file_is_directory(directory) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"%s is not a directory or does not exist.\n",
			directory,
		)
		return false
	}
	decompressor := mspack_create_cab_decompressor(nil)
	if decompressor == nil {
		log_error("Cannot allocate mscab_decompressor.\n", #procedure)
		return false
	}
	defer mspack_destroy_cab_decompressor(decompressor)
	cabinet := decompressor.open(decompressor, cabinet_path)
	if cabinet == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid compressed cab file: %s\n",
			cabinet_path,
		)
		return false
	}
	defer decompressor.close(decompressor, cabinet)
	is_unix := uses_unix_paths(cabinet.files)
	for file := cabinet.files; file != nil; file = file.next {
		if !extract_file(decompressor, file, directory, is_unix) {
			return false
		}
	}
	return true
}
