// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Bytes which would be changed by a transfer in text mode, "\x19\x93\r\n\x1a\n".
@(private = "file")
CHECK_BYTES_SIZE :: 6

@(private = "file")
Number_Check :: struct {
	integer: u64,
	number:  f64,
}

@(private = "file")
LUA_5_0_NUMBER :: 3.14159265358979323846e7
@(private = "file")
LUA_5_3_CHECK :: Number_Check{0x5678, 370.5}
@(private = "file")
LUA_5_5_CHECK :: Number_Check{0x12345678, -370.5}

@(private = "file")
report_wrong_size :: proc "contextless" (r: ^Luac_Reader, expected: u8, what: cstring) -> (ok: bool) {
	size := luac_read8(r) or_return
	if size != expected {
		log_text(.Error, "Wrong size of %s\n", what, "report_wrong_size")
	}
	return true
}

// Read the size of a type and skip the test value of this type, which Lua 5.5
// stores after it.
@(private = "file")
read_type_size :: proc "contextless" (r: ^Luac_Reader, size: ^u8) -> (test_offset: u64, ok: bool) {
	if r.minor != 5 {
		size^ = luac_read8(r) or_return
		return 0, true
	}
	size^ = u8(luac_read_int(r) or_return)
	test_offset = r.offset
	r.offset += u64(size^)
	return test_offset, luac_remaining(r) > 0
}

@(private = "file")
check_integer :: proc "contextless" (r: ^Luac_Reader, offset: u64, expected: $T) -> bool {
	value: T
	if buffer_read(r.buffer, offset, &value) && value == expected {
		return true
	}
	log_error("Integer format does not match with the expected integer\n", "check_integer")
	return false
}

@(private = "file")
check_number :: proc "contextless" (r: ^Luac_Reader, offset: u64, expected: f64) -> bool {
	value: f64
	if !buffer_read(r.buffer, offset, &value) {
		value = 0
	}
	if value == expected {
		return true
	}
	util.rz_log(
		"check_number",
		#file,
		#line,
		.Error,
		nil,
		"Number format does not match with the expected number (expected: %f, actual: %f)\n",
		expected,
		value,
	)
	return false
}

@(private = "file")
read_type_sizes :: proc "contextless" (r: ^Luac_Reader, header: ^Lua_Header_Info) -> (ok: bool) {
	header.int_size = 4
	header.integer_size = 4
	if r.minor != 4 {
		read_type_size(r, &header.int_size) or_return
	}
	if r.minor <= 3 {
		header.size_t_size = luac_read8(r) or_return
	}
	test_offset := read_type_size(r, &header.instruction_size) or_return
	if r.minor == 5 {
		check_integer(r, test_offset, u32(LUA_5_5_CHECK.integer)) or_return
	}
	if r.minor == 0 {
		report_wrong_size(r, 6, "SIZE_OP") or_return
		report_wrong_size(r, 8, "SIZE_A") or_return
		report_wrong_size(r, 9, "SIZE_B") or_return
		report_wrong_size(r, 9, "SIZE_C") or_return
	}
	if r.minor >= 3 {
		read_type_size(r, &header.integer_size) or_return
	}
	test_offset = read_type_size(r, &header.number_size) or_return
	return r.minor != 5 || check_number(r, test_offset, LUA_5_5_CHECK.number)
}

// Read what follows the sizes: test values, or the flag for integral numbers.
@(private = "file")
read_test_values :: proc "contextless" (r: ^Luac_Reader, header: ^Lua_Header_Info) -> (ok: bool) {
	switch r.minor {
	case 0:
		check_number(r, r.offset, LUA_5_0_NUMBER) or_return
		r.offset += u64(header.number_size)
	case 1, 2:
		header.is_number_integral = luac_read8(r) or_return
		if header.is_number_integral > 1 {
			header.is_openwrt = true
			header.is_number_integral = luac_read8(r) or_return
		}
		if r.minor == 2 {
			r.offset += CHECK_BYTES_SIZE
		}
	case 3, 4:
		check_integer(r, r.offset, LUA_5_3_CHECK.integer) or_return
		r.offset += u64(header.integer_size)
		check_number(r, r.offset, LUA_5_3_CHECK.number) or_return
		r.offset += u64(header.number_size)
	}
	return true
}

@(private = "file")
read_members :: proc "contextless" (r: ^Luac_Reader, header: ^Lua_Header_Info) -> (ok: bool) {
	if r.minor > 0 {
		header.format = luac_read8(r) or_return
	}
	if r.minor > 2 {
		r.offset += CHECK_BYTES_SIZE
	} else {
		header.endianness = luac_read8(r) or_return
	}
	read_type_sizes(r, header) or_return
	read_test_values(r, header) or_return
	header.psize = c.size_t(r.offset)
	// The number of upvalues of the main function follows.
	switch r.minor {
	case 3, 4:
		luac_read8(r) or_return
	case 5:
		luac_read_varint(r) or_return
	}
	return true
}

// Read the header and return the offset of the main function.
luac_read_header :: proc "contextless" (file: ^Bin_File, header: ^Lua_Header_Info) -> (offset: u64, ok: bool) {
	reader := Luac_Reader {
		buffer = file.buf,
		offset = len(LUAC_MAGIC),
		size   = u64(file.size),
	}
	version, has_version := luac_read8(&reader)
	if !has_version {
		log_error("Truncated Header\n", "luac_read_header")
		return
	}
	header.major = version >> 4
	header.minor = version & 0x0f
	if header.major != 5 {
		log_error("currently support lua 5.x only\n", "luac_read_header")
		return
	}
	if header.minor > 5 {
		util.rz_log("luac_read_header", #file, #line, .Error, nil, "lua 5.%u not support now\n", c.uint(header.minor))
		return
	}
	reader.minor = header.minor
	read_members(&reader, header) or_return
	if luac_remaining(&reader) == 0 {
		log_error("Truncated Header\n", "luac_read_header")
		return
	}
	return reader.offset, true
}

// Whether the sizes of the types are the ones of a usual build of Lua.
@(private = "file")
has_expected_sizes :: proc "contextless" (header: ^Lua_Header_Info) -> bool {
	if header.minor == 0 && (header.instruction_size != 8 || header.number_size != 8) {
		log_error("Size definition does not match with the expected size (minor = 0)\n", "has_expected_sizes")
		return false
	}
	has_type_sizes :=
		header.minor == 0 ||
		header.instruction_size == 4 && header.integer_size == 8 && header.number_size == 8
	if !has_type_sizes || header.minor < 4 && header.size_t_size != size_of(c.size_t) {
		log_error("Size definition does not match with the expected size\n", "has_expected_sizes")
		return false
	}
	return true
}

luac_make_info :: proc "contextless" (file: ^Bin_File, header: ^Lua_Header_Info) -> ^Bin_Info {
	info := new_zeroed(Bin_Info)
	if info == nil {
		return nil
	}
	major := c.int(header.major)
	minor := c.int(header.minor)
	info.has_va = true
	info.file = util.rz_str_dup(file.file)
	info.type = util.rz_str_newf("Lua %d.%d compiled file", major, minor)
	info.bclass = util.rz_str_dup("Lua compiled file")
	info.rclass = util.rz_str_dup("luac")
	info.arch = util.rz_str_dup("luac")
	info.machine = util.rz_str_newf("Lua %d.%d VM%s", major, minor, cstring(" (openwrt)" if header.is_openwrt else ""))
	info.os = util.rz_str_newf("%d.%d", major, minor)
	info.cpu = util.rz_str_newf("%d.%d", major, minor)
	info.bits = 32
	if header.format != 0 {
		info.compiler = util.rz_str_dup("Unofficial Lua Compiler")
		return info
	}
	info.compiler = util.rz_str_dup("Official Lua Compiler")
	if header.minor == 1 || header.minor == 2 || !has_expected_sizes(header) {
		return info
	}
	// The first character of the name tells if it is a file or the source itself.
	name: cstring = "stripped"
	if !util.str_is_empty(header.src_file_name) {
		name = cstring(([^]u8)(header.src_file_name)[1:])
	}
	info.guid = util.rz_str_dup(name)
	return info
}
