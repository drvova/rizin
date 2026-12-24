// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Nested functions, the compiler itself stops at 200 levels.
@(private = "file")
MAX_DEPTH :: 256
// Bytes which repeated strings can take.
@(private = "file")
COPY_BUDGET :: 16 << 20
// The line of such an instruction is in the absolute line info.
@(private = "file")
ABSOLUTE_LINE :: -0x80
// Floats from -INTEGER_LIMIT up to it are in the range of i64.
@(private = "file")
INTEGER_LIMIT :: 9223372036854775808.0

// A string of a Lua 5.5 file, which later strings can refer to by its number.
@(private = "file")
Saved_String :: struct {
	// Borrowed from the constant or the name.
	text:     cstring,
	length:   c.int,
	// The constant which the string belongs to, or nil.
	constant: ^Lua_Const_Entry,
}

// Reads the numbers and strings in the encoding of one Lua version.
Luac_Reader :: struct {
	buffer:      ^util.Buffer,
	// Position of the next read.
	offset:      u64,
	size:        u64,
	minor:       u8,
	size_t_size: u8,
	depth:       u32,
	header:      ^Lua_Header_Info,
	// Elements are of type Saved_String, only used by Lua 5.5.
	saved:       util.Vector,
	copy_budget: u64,
}

@(private = "file")
Text :: struct {
	// Owned by the receiver, nil if there is no string.
	text:     cstring,
	length:   c.int,
	// Set if this repeats the string of a constant.
	constant: ^Lua_Const_Entry,
}

luac_remaining :: #force_inline proc "contextless" (r: ^Luac_Reader) -> u64 {
	return r.size - r.offset if r.offset < r.size else 0
}

@(private = "file")
read :: #force_inline proc "contextless" (r: ^Luac_Reader, $T: typeid) -> (value: T, ok: bool) {
	if luac_remaining(r) < size_of(T) || !buffer_read(r.buffer, r.offset, &value) {
		return
	}
	r.offset += size_of(T)
	return value, true
}

luac_read8 :: proc "contextless" (r: ^Luac_Reader) -> (value: u8, ok: bool) {
	return read(r, u8)
}

@(private = "file")
read32 :: proc "contextless" (r: ^Luac_Reader) -> (value: u32, ok: bool) {
	value, ok = read(r, u32)
	if !ok {
		util.rz_log("read32", #file, #line, .Error, nil, "file truncated, offset: %llu, data size: %llu\n", r.offset, r.size)
	}
	return
}

// Read an integer of 7 bits per byte, the most significant ones first. Lua 5.4
// marks the last byte, Lua 5.5 all the others.
luac_read_varint :: proc "contextless" (r: ^Luac_Reader) -> (value: u64, ok: bool) {
	last: u8 = 0x80 if r.minor == 4 else 0
	for {
		if value > max(u64) >> 7 {
			return
		}
		byte := luac_read8(r) or_return
		value = value << 7 | u64(byte & 0x7f)
		if byte & 0x80 == last {
			return value, true
		}
	}
}

// Read an int: 4 bytes until Lua 5.3, a varint which must not be negative later.
luac_read_int :: proc "contextless" (r: ^Luac_Reader) -> (value: c.int, ok: bool) {
	if r.minor <= 3 {
		return c.int(read32(r) or_return), true
	}
	number := luac_read_varint(r) or_return
	return c.int(number), number <= u64(max(c.int))
}

// Read the number of elements which follow and take at least min_size bytes each.
@(private = "file")
read_count :: proc "contextless" (r: ^Luac_Reader, min_size: u64) -> (count: u32, ok: bool) {
	value := luac_read_int(r) or_return
	return u32(value), value >= 0 && u64(value) <= luac_remaining(r) / min_size
}

// Read the size of a string with its terminator, 0 if there is no string.
@(private = "file")
read_string_size :: proc "contextless" (r: ^Luac_Reader) -> (size: u64, ok: bool) {
	if r.minor >= 4 {
		return luac_read_varint(r)
	}
	if r.minor == 3 {
		small := luac_read8(r) or_return
		if small != 0xff {
			return u64(small), true
		}
	}
	if r.size_t_size == 4 {
		return u64(read32(r) or_return), true
	}
	return read(r, u64)
}

@(private = "file")
report_at :: #force_no_inline proc "contextless" (format: cstring, offset: u64, location := #caller_location) {
	util.rz_log("luac_parse", #file, u32(location.line), .Error, nil, format, offset)
}

@(private = "file")
repeat_string :: proc "contextless" (r: ^Luac_Reader) -> (text: Text, ok: bool) {
	number := luac_read_varint(r) or_return
	if number == 0 {
		return {}, true
	}
	saved := vector_elements(&r.saved, Saved_String)
	if number > u64(len(saved)) {
		util.rz_log(
			"repeat_string",
			#file,
			#line,
			.Error,
			nil,
			"Invalid string reference %llu at [0x%llx]\n",
			number,
			r.offset,
		)
		return
	}
	original := &saved[number - 1]
	if u64(original.length) >= r.copy_budget {
		report_at("Too many repeated strings at [0x%llx]\n", r.offset)
		return
	}
	r.copy_budget -= u64(original.length) + 1
	text.text = cstring(util.rz_mem_dup(rawptr(original.text), original.length + 1))
	text.length = original.length
	text.constant = original.constant
	return text, text.text != nil
}

// Read a string of a constant, or a name if the constant is nil.
@(private = "file")
read_string :: proc "contextless" (r: ^Luac_Reader, constant: ^Lua_Const_Entry) -> (text: Text, ok: bool) {
	start := r.offset
	size := read_string_size(r) or_return
	if size == 0 {
		if r.minor == 5 {
			return repeat_string(r)
		}
		return {}, true
	}
	// Lua 5.3 and 5.4 count the terminator, but do not store it.
	is_terminated := r.minor <= 2 || r.minor == 5
	stored := size if is_terminated else size - 1
	if stored > luac_remaining(r) || size > u64(max(c.int)) {
		report_at("Truncated String at [0x%llx]\n", start)
		return
	}
	length := c.int(size - 1)
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return
	}
	if length != 0 && !buffer_read_slice(r.buffer, r.offset, data[:length]) {
		util.free(data)
		return
	}
	data[length] = 0
	r.offset += stored
	if r.minor == 5 {
		saved := Saved_String{cstring(data), length, constant}
		if util.rz_vector_push(&r.saved, &saved) == nil {
			util.free(data)
			return
		}
	}
	return {text = cstring(data), length = length}, true
}

@(private = "file")
read_name :: proc "contextless" (r: ^Luac_Reader, name: ^cstring, length: ^c.int) -> (ok: bool) {
	text := read_string(r, nil) or_return
	name^ = text.text
	length^ = text.length
	return true
}

@(private = "file")
read_lines_defined :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	proto.line_defined = u32(luac_read_int(r) or_return)
	if r.minor > 0 {
		proto.lastline_defined = u32(luac_read_int(r) or_return)
	}
	return true
}

@(private = "file")
align_4 :: #force_inline proc "contextless" (offset: u64) -> u64 {
	return (offset + 3) &~ 3
}

@(private = "file")
read_code :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	start := r.offset
	proto.code_offset = start
	count := luac_read_int(r) or_return
	if r.minor == 5 {
		r.offset = align_4(r.offset)
	}
	instruction_size: u64 = 8 if r.minor == 0 else 4
	if count < 0 || u64(count) > luac_remaining(r) / instruction_size {
		report_at("Truncated Code at [0x%llx]\n", start)
		return false
	}
	proto.code_skipped = r.offset - start
	proto.code_size = u64(count) * instruction_size
	r.offset += proto.code_size
	return true
}

@(private = "file")
set_data :: proc "contextless" (entry: ^Lua_Const_Entry, value: $T) -> bool {
	value := value
	entry.data = util.rz_mem_dup(&value, size_of(T))
	entry.data_len = size_of(T)
	return entry.data != nil
}

// Read a number and give the constant the tag which Lua 5.4 has for its type.
@(private = "file")
read_number :: proc "contextless" (r: ^Luac_Reader, entry: ^Lua_Const_Entry) -> (ok: bool) {
	is_float: bool
	switch r.minor {
	case 0 ..= 2:
		is_float = true
	case 3:
		// The tags are the other way around.
		is_float = entry.tag == LUA_VNUMINT
	case:
		is_float = entry.tag == LUA_VNUMFLT
	}
	if is_float {
		number := read(r, f64) or_return
		// All numbers are floats until Lua 5.2, the integers are easier to read.
		if r.minor <= 2 && number >= -INTEGER_LIMIT && number < INTEGER_LIMIT && number == f64(i64(number)) {
			entry.tag = LUA_VNUMINT
			return set_data(entry, i64(number))
		}
		entry.tag = LUA_VNUMFLT
		return set_data(entry, number)
	}
	entry.tag = LUA_VNUMINT
	if r.minor < 5 {
		return set_data(entry, read(r, u64) or_return)
	}
	// The lowest bit is the sign.
	number := luac_read_varint(r) or_return
	return set_data(entry, ~(number >> 1) if number & 1 != 0 else number >> 1)
}

@(private = "file")
read_constant_string :: proc "contextless" (r: ^Luac_Reader, entry: ^Lua_Const_Entry) -> (ok: bool) {
	text := read_string(r, entry) or_return
	entry.data = rawptr(text.text)
	entry.data_len = text.length
	if original := text.constant; original != nil {
		// Show the constant which has the characters.
		entry.tag = original.tag
		entry.offset = original.offset
		entry.prev_offset = original.prev_offset
		entry.voffset = original.voffset
		entry.string_start = original.string_start
	}
	return true
}

@(private = "file")
read_constant :: proc "contextless" (r: ^Luac_Reader, entry: ^Lua_Const_Entry) -> (ok: bool) {
	entry.tag = luac_read8(r) or_return
	switch entry.tag {
	case LUA_VNUMINT, LUA_VNUMFLT:
		return read_number(r, entry)
	case LUA_VSHRSTR, LUA_VLNGSTR:
		return read_constant_string(r, entry)
	case LUA_VFALSE, LUA_VTRUE:
		is_true := entry.tag == LUA_VTRUE
		if r.minor <= 3 {
			is_true = (luac_read8(r) or_return) != 0
		}
		return set_data(entry, is_true)
	case LUA_OPENWRT_INT32:
		return set_data(entry, read32(r) or_return)
	case LUA_VNIL:
		return true
	}
	util.rz_log(
		"read_constant",
		#file,
		#line,
		.Error,
		nil,
		"Unknown constant type 0x%02x at [0x%llx]\n",
		c.uint(entry.tag),
		entry.offset,
	)
	return false
}

// Allocate the next element of a vector, which owns it even if reading it fails.
@(private = "file")
add_element :: proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> (element: ^T, ok: bool) {
	element = new_zeroed(T)
	if element != nil && !append_pointer(vector, element) {
		util.free(element)
		return nil, false
	}
	return element, element != nil
}

@(private = "file")
append_element :: proc "contextless" (list: ^util.List, $T: typeid) -> (element: ^T, ok: bool) {
	element = new_zeroed(T)
	if element != nil && util.rz_list_append(list, element) == nil {
		util.free(element)
		return nil, false
	}
	return element, element != nil
}

@(private = "file")
read_constants :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	start := r.offset
	proto.const_offset = start if r.minor == 0 else start + 1
	count := read_count(r, 1) or_return
	first := r.offset
	for _ in 0 ..< count {
		entry := add_element(proto.const_entries, Lua_Const_Entry) or_return
		entry.offset = r.offset
		entry.prev_offset = r.offset - first
		entry.voffset = luac_proto_address(proto.index) + LUAC_CONST_OFFSET + entry.prev_offset
		entry.string_start = entry.voffset + 2
		read_constant(r, entry) or_return
	}
	proto.const_size = r.offset - (start + 1)
	return true
}

@(private = "file")
read_upvalues :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	start := r.offset
	proto.upvalue_offset = start
	has_kind := r.minor > 3
	count := read_count(r, 3 if has_kind else 2) or_return
	for _ in 0 ..< count {
		entry := add_element(proto.upvalue_entries, Lua_Upvalue_Entry) or_return
		entry.offset = r.offset
		entry.voffset = luac_proto_address(proto.index) + LUAC_UPVALUE_OFFSET
		entry.instack = luac_read8(r) or_return
		entry.idx = luac_read8(r) or_return
		if has_kind {
			entry.kind = luac_read8(r) or_return
		}
	}
	proto.upvalue_size = r.offset - start + 1
	if r.minor == 2 {
		proto.upvalue_size += 1
	}
	return true
}

// Read the line of each instruction, or since Lua 5.4 the difference to the one
// before.
@(private = "file")
read_line_info :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	is_delta := r.minor >= 4
	count := read_count(r, 1 if is_delta else 4) or_return
	for i in 0 ..< count {
		entry := append_element(proto.line_info_entries, Lua_Lineinfo_Entry) or_return
		if is_delta {
			entry.info_data = u32(i8(luac_read8(r) or_return))
			entry.offset = luac_proto_address(proto.index) + u64(i) * 4
		} else {
			entry.offset = r.offset
			entry.info_data = read32(r) or_return
		}
	}
	return true
}

@(private = "file")
read_absolute_line_info :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	is_varint := r.minor == 4
	count := read_count(r, 2) or_return
	if count != 0 && !is_varint {
		r.offset = align_4(r.offset)
	}
	for _ in 0 ..< count {
		entry := append_element(proto.abs_line_info_entries, Lua_Abs_Lineinfo_Entry) or_return
		entry.offset = r.offset
		if is_varint {
			entry.pc = luac_read_int(r) or_return
			entry.line = luac_read_int(r) or_return
		} else {
			entry.pc = c.int(read32(r) or_return)
			entry.line = c.int(read32(r) or_return)
		}
	}
	return true
}

// Replace the differences in the line info by the line numbers.
@(private = "file")
resolve_line_info :: proc "contextless" (proto: ^Lua_Proto) {
	line := proto.line_defined
	absolute := proto.abs_line_info_entries.head
	for node := proto.line_info_entries.head; node != nil; node = node.next {
		entry := (^Lua_Lineinfo_Entry)(node.val)
		if i32(entry.info_data) != ABSOLUTE_LINE {
			line += entry.info_data
		} else if absolute != nil {
			line = u32((^Lua_Abs_Lineinfo_Entry)(absolute.val).line)
			absolute = absolute.next
		}
		entry.info_data = line
	}
}

@(private = "file")
read_local_vars :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	count := read_count(r, 3) or_return
	start := r.offset
	proto.local_var_offset = start
	for _ in 0 ..< count {
		entry := add_element(proto.local_var_info_entries, Lua_Local_Var_Entry) or_return
		entry.offset = r.offset
		entry.voffset = luac_proto_address(proto.index) + LUAC_LOCALS_OFFSET + (r.offset - start)
		read_name(r, &entry.varname, &entry.varname_len) or_return
		entry.start_pc = luac_read_int(r) or_return
		entry.end_pc = luac_read_int(r) or_return
		entry.var_size = c.size_t(r.offset - entry.offset)
	}
	proto.local_var_size = r.offset - start
	return true
}

// Read the names of the upvalues. Lua 5.0 and 5.1 have no other list of upvalues,
// so there are names without an entry.
@(private = "file")
read_upvalue_names :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	count := read_count(r, 1) or_return
	upvalues := elements(proto.upvalue_entries, Lua_Upvalue_Entry)
	for i in 0 ..< int(count) {
		if i < len(upvalues) {
			entry := upvalues[i]
			entry.name_offset = r.offset
			read_name(r, &entry.upvalue_name, &entry.name_len) or_return
			continue
		}
		entry := add_element(proto.dbg_upvalue_entries, Lua_Dbg_Upvalue_Entry) or_return
		entry.offset = r.offset
		read_name(r, &entry.upvalue_name, &entry.name_len) or_return
	}
	return true
}

@(private = "file")
read_debug :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	start := r.offset
	proto.debug_offset = start
	read_line_info(r, proto) or_return
	if r.minor >= 4 {
		read_absolute_line_info(r, proto) or_return
		resolve_line_info(proto)
	}
	read_local_vars(r, proto) or_return
	read_upvalue_names(r, proto) or_return
	proto.debug_size = r.offset - start + 1
	return true
}

@(private = "file")
read_inner_protos :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	start := r.offset
	proto.inner_proto_offset = start
	count := read_count(r, 1) or_return
	for _ in 0 ..< count {
		inner := read_proto(r)
		if inner == nil {
			return false
		}
		if util.rz_list_append(proto.proto_entries, inner) == nil {
			luac_free_proto(inner)
			return false
		}
	}
	proto.inner_proto_size = r.offset - start
	return true
}

// Read the members of a function in the order of the Lua version.
@(private = "file")
read_proto_members :: proc "contextless" (r: ^Luac_Reader, proto: ^Lua_Proto) -> (ok: bool) {
	is_name_first := r.minor != 2 && r.minor != 5
	if is_name_first {
		read_name(r, &proto.proto_name, &proto.name_size) or_return
	}
	read_lines_defined(r, proto) or_return
	if r.minor <= 1 {
		proto.nups = luac_read8(r) or_return
	}
	proto.num_params = luac_read8(r) or_return
	proto.is_vararg = luac_read8(r) or_return
	proto.max_stack_size = luac_read8(r) or_return
	if r.minor == 0 {
		read_debug(r, proto) or_return
		read_constants(r, proto) or_return
		read_inner_protos(r, proto) or_return
		return read_code(r, proto)
	}
	read_code(r, proto) or_return
	read_constants(r, proto) or_return
	// Lua 5.2 stores the upvalues after the inner functions, 5.1 has none.
	if r.minor > 2 {
		read_upvalues(r, proto) or_return
	}
	read_inner_protos(r, proto) or_return
	if r.minor == 2 {
		read_upvalues(r, proto) or_return
	}
	if !is_name_first {
		read_name(r, &proto.proto_name, &proto.name_size) or_return
	}
	return read_debug(r, proto)
}

@(private = "file")
read_proto :: proc "contextless" (r: ^Luac_Reader) -> ^Lua_Proto {
	if r.depth >= MAX_DEPTH {
		report_at("Too many nested functions at [0x%llx]\n", r.offset)
		return nil
	}
	proto := luac_new_proto()
	if proto == nil {
		return nil
	}
	proto.index = u32(r.header.proto_count)
	r.header.proto_count += 1
	proto.num_size = r.size_t_size
	proto.offset = r.offset

	r.depth += 1
	ok := read_proto_members(r, proto)
	r.depth -= 1
	if !ok {
		luac_free_proto(proto)
		return nil
	}
	proto.size = r.offset - proto.offset + 1
	return proto
}

// Read the main function with all functions in it. The caller owns the result.
luac_read_body :: proc "contextless" (buffer: ^util.Buffer, header: ^Lua_Header_Info, offset, size: u64) -> ^Lua_Proto {
	reader := Luac_Reader {
		buffer      = buffer,
		offset      = offset,
		size        = size,
		minor       = header.minor,
		size_t_size = 4 if header.is_openwrt || header.size_t_size == 4 else 8,
		header      = header,
		copy_budget = COPY_BUDGET,
	}
	util.rz_vector_init(&reader.saved, size_of(Saved_String), nil, nil)
	defer util.rz_vector_fini(&reader.saved)
	proto := read_proto(&reader)
	if proto != nil && proto.proto_name != nil && header.minor != 2 {
		util.free(rawptr(header.src_file_name))
		header.src_file_name = util.rz_str_dup(proto.proto_name)
	}
	return proto
}
