// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file")
HOME_VARIABLE :: "USERPROFILE" when ODIN_OS == .Windows else "HOME"
@(private = "file")
DIRECTORY_SEPARATOR :: '\\' when ODIN_OS == .Windows else '/'

// Longer results of format_new() are formatted twice.
@(private = "file")
FORMAT_STACK_SIZE :: 256

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sys_getenv :: proc(name: cstring) -> [^]u8 ---
	rz_file_tmpdir :: proc() -> [^]u8 ---
	strdup :: proc(text: cstring) -> cstring ---
	strnlen :: proc(text: [^]u8, max_length: c.size_t) -> c.size_t ---
	write :: proc(fd: c.int, data: rawptr, size: c.size_t) -> int ---
}

// View the string without its NUL.
str_slice :: #force_inline proc "contextless" (text: cstring) -> []u8 {
	return ([^]u8)(text)[:strlen(text)]
}

// Returns a new string with length bytes of data, or nil if there is no memory.
str_new :: proc "contextless" (data: [^]u8, length: c.size_t) -> [^]u8 {
	text := ([^]u8)(malloc(length + 1))
	if text != nil {
		intrinsics.mem_copy_non_overlapping(text, data, int(length))
		text[length] = 0
	}
	return text
}

@(private = "file")
format_new :: proc "contextless" (format: cstring, arguments: ^c.va_list) -> [^]u8 {
	again: c.va_list
	intrinsics.c_va_copy(&again, arguments)
	defer intrinsics.c_va_end(&again)

	short: [FORMAT_STACK_SIZE]u8 = ---
	length := vsnprintf(raw_data(&short), size_of(short), format, va_list_argument(arguments))
	// Fails if the result is longer than an int can express.
	if length < 0 || length == max(c.int) {
		return nil
	}
	if length < size_of(short) {
		return str_new(raw_data(&short), c.size_t(length))
	}
	long := ([^]u8)(malloc(c.size_t(length) + 1))
	if long != nil {
		vsnprintf(long, c.size_t(length) + 1, format, va_list_argument(&again))
	}
	return long
}

// The following four functions have different names here, because abi.odin
// declares them for the files which use them.

// Returns a copy of source, or nil if source is nil.
@(export, link_name = "rz_str_dup")
str_dup :: proc "c" (source: cstring) -> cstring {
	return strdup(source) if source != nil else nil
}

// Returns a copy of at most length bytes, or nil if source is nil or length is
// negative.
@(export, link_name = "rz_str_ndup")
str_ndup :: proc "c" (source: [^]u8, length: int) -> cstring {
	if source == nil || length < 0 {
		return nil
	}
	return cstring(str_new(source, strnlen(source, c.size_t(length))))
}

@(export, link_name = "rz_str_newf")
str_newf :: proc "c" (format: cstring, #c_vararg args: ..any) -> cstring {
	// Report the exported name.
	if !precondition(format != nil, location = {#file, #line, 0, "rz_str_newf"}) {
		return nil
	}
	if libc.strchr(format, '%') == nil {
		return strdup(format)
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return cstring(format_new(format, &arguments))
}

// Returns a copy of exactly length bytes. source may only be nil if length is 0.
@(export)
rz_str_newlen :: proc "c" (source: cstring, length: c.int) -> [^]u8 {
	if length < 0 || (source == nil && length > 0) {
		return nil
	}
	return str_new(([^]u8)(source), c.size_t(length))
}

// Returns a copy which is cut to length bytes, of which the last 4 become "..."
// and a NUL if there are more than 4.
@(export)
rz_str_trunc_ellipsis :: proc "c" (source: cstring, length: c.int) -> [^]u8 {
	if source == nil {
		return nil
	}
	// A negative length does not limit the size.
	if strlen(source) < c.size_t(length) {
		return ([^]u8)(strdup(source))
	}
	text := rz_str_newlen(source, length)
	if text != nil && length > 4 {
		tail := text[length - 4:]
		tail[0], tail[1], tail[2], tail[3] = '.', '.', '.', 0
	}
	return text
}

// Same as strlcpy(). Returns the length of source.
@(export)
rz_str_ncpy :: proc "c" (destination: [^]u8, source: cstring, size: c.size_t) -> c.size_t {
	if !precondition(destination != nil && source != nil) || size == 0 {
		return 0
	}
	length := strlen(source)
	copied := min(length, size - 1)
	intrinsics.mem_copy(destination, rawptr(source), int(copied))
	destination[copied] = 0
	return length
}

// Same as strlcat(). Returns the length which the complete result would have.
@(export)
rz_str_ncat :: proc "c" (destination: [^]u8, source: cstring, size: c.size_t) -> c.size_t {
	if !precondition(destination != nil && source != nil) || size == 0 {
		return 0
	}
	length := strnlen(destination, size)
	return length + (strlen(source) if length == size else rz_str_ncpy(destination[length:], source, size - length))
}

@(export)
rz_str_nlen :: proc "c" (text: [^]u8, max_length: c.size_t) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	return strnlen(text, max_length)
}

// Same as snprintf(), but ends string with a NUL even on failure.
@(export)
rz_snprintf :: proc "c" (output: [^]u8, size: c.int, format: cstring, #c_vararg args: ..any) -> c.int {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	result := vsnprintf(output, c.size_t(max(size, 0)), format, va_list_argument(&arguments))
	if size > 0 {
		output[size - 1] = 0
	}
	return result
}

// The functions which extend a string consume it: use the returned pointer from
// there on.

@(export)
rz_str_prepend :: proc "c" (destination: [^]u8, source: cstring) -> [^]u8 {
	if destination == nil {
		return ([^]u8)(str_dup(source))
	}
	old_length := int(strlen(cstring(destination)))
	length := int(strlen(source))
	text := ([^]u8)(realloc(destination, c.size_t(old_length + length + 1)))
	if text == nil {
		return nil
	}
	intrinsics.mem_copy(text[length:], text, old_length + 1)
	intrinsics.mem_copy(text, rawptr(source), length)
	return text
}

// Append source, which may be nil. destination is released on failure.
@(export)
rz_str_append :: proc "c" (destination: [^]u8, source: cstring) -> [^]u8 {
	if destination == nil {
		return ([^]u8)(str_dup(source))
	}
	if source == nil || ([^]u8)(source)[0] == 0 {
		return destination
	}
	old_length, length := strlen(cstring(destination)), strlen(source)
	text := ([^]u8)(realloc(destination, old_length + length + 1))
	if text == nil {
		free(destination)
		return nil
	}
	intrinsics.mem_copy_non_overlapping(text[old_length:], rawptr(source), int(length) + 1)
	return text
}

@(export)
rz_str_appendlen :: proc "c" (destination: [^]u8, source: cstring, length: c.int) -> [^]u8 {
	piece := rz_str_newlen(source, length)
	defer free(piece)
	return rz_str_append(destination, cstring(piece))
}

// Same as rz_str_append(), but also consumes source.
@(export)
rz_str_append_owned :: proc "c" (destination, source: [^]u8) -> [^]u8 {
	if destination == nil {
		return source
	}
	defer free(source)
	return rz_str_append(destination, cstring(source))
}

// Append the formatted arguments. destination is kept if formatting fails.
@(export)
rz_str_appendf :: proc "c" (destination: [^]u8, format: cstring, #c_vararg args: ..any) -> [^]u8 {
	if !precondition(format != nil) {
		return nil
	}
	if libc.strchr(format, '%') == nil {
		return rz_str_append(destination, format)
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	piece := format_new(format, &arguments)
	if piece == nil {
		return destination
	}
	defer free(piece)
	return rz_str_append(destination, cstring(piece))
}

@(export)
rz_str_appendch :: proc "c" (destination: [^]u8, character: i8) -> [^]u8 {
	piece := [2]u8{u8(character), 0}
	return rz_str_append(destination, cstring(raw_data(&piece)))
}

// Returns a string of length times character. A negative length counts as 0.
@(export)
rz_str_pad :: proc "c" (character: i8, length: int) -> [^]u8 {
	size := max(length, 0)
	text := ([^]u8)(malloc(c.size_t(size) + 1))
	if text != nil {
		memset(text, c.int(character), c.size_t(size))
		text[size] = 0
	}
	return text
}

@(export)
rz_str_repeat :: proc "c" (text: cstring, times: u16) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	length := int(strlen(text))
	repeated := ([^]u8)(malloc(c.size_t(length * int(times)) + 1))
	if repeated == nil {
		return nil
	}
	for i in 0 ..< int(times) {
		intrinsics.mem_copy_non_overlapping(repeated[i * length:], rawptr(text), length)
	}
	repeated[length * int(times)] = 0
	return repeated
}

// Put prefix in front of every line. Either argument may be nil, then the result
// is a copy of the other one.
@(export)
rz_str_prefix_all :: proc "c" (text, prefix: cstring) -> [^]u8 {
	if text == nil {
		return ([^]u8)(str_dup(prefix))
	}
	if prefix == nil {
		return ([^]u8)(strdup(text))
	}
	input, start := str_slice(text), str_slice(prefix)
	lines := 1
	for value in input {
		if value == '\n' {
			lines += 1
		}
	}
	size := len(input) + lines * len(start) + 1
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	intrinsics.mem_copy_non_overlapping(output, raw_data(start), len(start))
	used := len(start)
	for value, i in input {
		output[used] = value
		used += 1
		if value == '\n' && i + 1 < len(input) {
			intrinsics.mem_copy_non_overlapping(output[used:], raw_data(start), len(start))
			used += len(start)
		}
	}
	output[used] = 0
	return output
}

// Join the strings of the list. There is no separator after leading empty
// strings.
@(export)
rz_str_list_join :: proc "c" (list: ^List, separator: cstring) -> [^]u8 {
	joined: String_Buffer
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		if joined.length != 0 {
			rz_strbuf_append(&joined, separator)
		}
		rz_strbuf_append(&joined, cstring(node.val))
	}
	return rz_strbuf_drain_nofree(&joined)
}

@(export)
rz_str_array_join :: proc "c" (strings: [^]cstring, count: c.size_t, separator: cstring) -> [^]u8 {
	joined: String_Buffer
	for i in 0 ..< count {
		if i > 0 {
			rz_strbuf_append(&joined, separator)
		}
		rz_strbuf_append(&joined, strings[i])
	}
	return rz_strbuf_drain_nofree(&joined)
}

// Returns the path of text in the home directory, or the directory itself if
// text is nil.
@(export)
rz_str_home :: proc "c" (text: cstring) -> [^]u8 {
	home := rz_sys_getenv(HOME_VARIABLE)
	if home == nil {
		home = rz_file_tmpdir()
		if home == nil {
			return nil
		}
	}
	defer free(home)
	home_length := strlen(cstring(home))
	length := strlen(text) + 1 if text != nil else 0
	path := ([^]u8)(malloc(home_length + length + 1))
	if path == nil {
		return nil
	}
	intrinsics.mem_copy_non_overlapping(path, home, int(home_length))
	if text != nil {
		path[home_length] = DIRECTORY_SEPARATOR
		intrinsics.mem_copy_non_overlapping(path[home_length + 1:], rawptr(text), int(length) - 1)
	}
	path[home_length + length] = 0
	return path
}

// Returns a string with the bytes of value in memory order up to the first 0.
@(export)
rz_str_from_ut64 :: proc "c" (value: u64) -> [^]u8 {
	bytes := [9]u8{}
	(^u64)(&bytes)^ = value
	return ([^]u8)(strdup(cstring(raw_data(&bytes))))
}

@(export)
rz_str_write :: proc "c" (fd: c.int, text: cstring) -> c.int {
	return c.int(write(fd, rawptr(text), strlen(text)))
}
