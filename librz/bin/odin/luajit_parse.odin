// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Nested functions, the compiler itself stops at 200 levels.
@(private = "file")
MAX_DEPTH :: 256
// Names below are numbers of internal variables.
@(private = "file")
FIRST_NAME_CHARACTER :: 7

@(private = "file")
VERSION_OFFSET :: 3
@(private = "file")
FLAGS_OFFSET :: 4
@(private = "file")
NAME_OFFSET :: 5

@(private = "file")
FLAG_BIG_ENDIAN :: 0x01
@(private = "file")
FLAG_STRIPPED :: 0x02

// The types of constants. A larger one is a string, whose length is added to it.
Luajit_Value_Type :: enum u8 {
	Nil,
	False,
	True,
	Int,
	Float,
	String,
}

// The types of the objects of a function, the same applies to the last one.
Luajit_Object_Type :: enum u8 {
	Child,
	Table,
	Int,
	Uint,
	Complex,
	String,
}

// A constant or the key or value of a table.
Luajit_Value :: struct {
	type:   Luajit_Value_Type,
	size:   u32,
	offset: u64,
	// The number.
	bits:   u64,
	// The characters in the data of the function.
	text:   []u8,
}

Luajit_Object :: struct {
	type:   Luajit_Object_Type,
	// Bytes of the object with its type.
	size:   u32,
	offset: u64,
	// The number, or the two parts of a complex one.
	bits:   [2]u64,
	text:   []u8,
}

// The values of a table are the elements of the array part, followed by a key and
// a value for each element of the hash part.
Luajit_Table :: struct {
	offset:      u64,
	size:        u32,
	first_value: u32,
	array_count: u32,
	hash_count:  u32,
}

Luajit_Variable :: struct {
	offset: u64,
	// Bytes with the range of instructions in which it is used.
	size:   u32,
	// Without the terminator.
	name:   []u8,
}

Luajit_Range :: struct {
	offset: u64,
	size:   u32,
}

// The slices of the elements refer to data.
Luajit_Proto :: struct {
	data:          [^]u8,
	offset:        u64,
	header_size:   u32,
	// Where the function is in the source, part of the header.
	header_debug:  Luajit_Range,
	code:          Luajit_Range,
	upvalues:      Luajit_Range,
	// The line numbers.
	debug:         Luajit_Range,
	upvalue_names: Luajit_Range,
	// Elements are of type Luajit_Object.
	objects:       util.Vector,
	// Elements are of type Luajit_Table.
	tables:        util.Vector,
	// The values of all tables, elements are of type Luajit_Value.
	table_values:  util.Vector,
	// Elements are of type Luajit_Value.
	constants:     util.Vector,
	// Elements are of type Luajit_Variable.
	variables:     util.Vector,
	// Elements are ^Luajit_Proto.
	children:      util.Pointer_Vector,
	// Levels of functions below this one.
	depth:         int,
}

// What the plugin keeps of a file.
Luajit_Info :: struct {
	cpu:         c.int,
	is_stripped: bool,
	baddr:       u64,
	// The source, nil if the file is stripped.
	file_name:   cstring,
	name_offset: u64,
	// Offset of the first function.
	header_end:  u64,
	// Elements are ^Bin_Section.
	sections:    ^util.Pointer_Vector,
	// Elements are ^Bin_Symbol.
	symbols:     ^util.Pointer_Vector,
	// Elements are ^Bin_Addr.
	entries:     ^util.Pointer_Vector,
	// Elements are ^Bin_String.
	strings:     ^util.Pointer_Vector,
	// Belongs to the user of the plugin.
	bin_info:    ^Bin_Info,
}

#assert(offset_of(Luajit_Info, cpu) == 0)

// The bytes of one function.
@(private = "file")
Reader :: struct {
	data:   []u8,
	pos:    int,
	// Offset of data in the file.
	offset: u64,
}

@(private = "file")
free_proto :: proc "c" (pointer: rawptr) {
	proto := (^Luajit_Proto)(pointer)
	if proto == nil {
		return
	}
	util.rz_pvector_fini(&proto.children)
	util.rz_vector_fini(&proto.objects)
	util.rz_vector_fini(&proto.tables)
	util.rz_vector_fini(&proto.table_values)
	util.rz_vector_fini(&proto.constants)
	util.rz_vector_fini(&proto.variables)
	util.free(proto.data)
	util.free(proto)
}

@(private = "file")
new_proto :: proc "contextless" () -> ^Luajit_Proto {
	proto := new_zeroed(Luajit_Proto)
	if proto == nil {
		return nil
	}
	util.rz_vector_init(&proto.objects, size_of(Luajit_Object), nil, nil)
	util.rz_vector_init(&proto.tables, size_of(Luajit_Table), nil, nil)
	util.rz_vector_init(&proto.table_values, size_of(Luajit_Value), nil, nil)
	util.rz_vector_init(&proto.constants, size_of(Luajit_Value), nil, nil)
	util.rz_vector_init(&proto.variables, size_of(Luajit_Variable), nil, nil)
	util.rz_pvector_init(&proto.children, free_proto)
	return proto
}

@(private = "file")
push :: #force_inline proc "contextless" (vector: ^util.Vector, value: $T) -> bool {
	value := value
	return util.rz_vector_push(vector, &value) != nil
}

@(private = "file")
report_malformed :: #force_no_inline proc "contextless" () {
	log_error("malformed ULEB128\n", "luajit_parse")
}

@(private = "file")
position :: #force_inline proc "contextless" (r: ^Reader) -> u64 {
	return r.offset + u64(r.pos)
}

@(private = "file")
range_from :: #force_inline proc "contextless" (r: ^Reader, start: int) -> Luajit_Range {
	return {r.offset + u64(start), u32(r.pos - start)}
}

@(private = "file")
read_byte :: #force_inline proc "contextless" (r: ^Reader) -> (value: u8, ok: bool) {
	if r.pos >= len(r.data) {
		return
	}
	value = r.data[r.pos]
	r.pos += 1
	return value, true
}

@(private = "file")
read_bytes :: proc "contextless" (r: ^Reader, size: u64) -> (bytes: []u8, ok: bool) {
	if size > u64(len(r.data) - r.pos) {
		return
	}
	bytes = r.data[r.pos:][:size]
	r.pos += int(size)
	return bytes, true
}

@(private = "file")
read_uleb :: proc "contextless" (r: ^Reader) -> (value: u64, ok: bool) {
	for shift: u64 = 0; shift <= 63; shift += 7 {
		byte, has_byte := read_byte(r)
		slice := u64(byte & 0x7f)
		if !has_byte || slice << shift >> shift != slice {
			break
		}
		value |= slice << shift
		if byte < 0x80 {
			return value, true
		}
	}
	report_malformed()
	return 0, false
}

@(private = "file")
read_u32 :: proc "contextless" (r: ^Reader) -> (value: u32, ok: bool) {
	number := read_uleb(r) or_return
	return u32(number), true
}

// Read the number of elements which follow and take at least min_size bytes each.
@(private = "file")
read_count :: proc "contextless" (r: ^Reader, min_size: int) -> (count: u32, ok: bool) {
	number := read_uleb(r) or_return
	return u32(number), number <= u64((len(r.data) - r.pos) / min_size)
}

@(private = "file")
read_u64_halves :: proc "contextless" (r: ^Reader) -> (value: u64, ok: bool) {
	low := read_u32(r) or_return
	high := read_u32(r) or_return
	return u64(high) << 32 | u64(low), true
}

// Read a type which is a string if it is at least the last one of the enumeration.
@(private = "file")
read_type :: proc "contextless" (r: ^Reader, $T: typeid) -> (type: T, length: u64, ok: bool) {
	number := read_u32(r) or_return
	if number > u32(max(i32)) {
		return
	}
	if number < u32(T.String) {
		return T(number), 0, true
	}
	return .String, u64(number - u32(T.String)), true
}

@(private = "file")
read_value :: proc "contextless" (r: ^Reader) -> (value: Luajit_Value, ok: bool) {
	length: u64
	value.type, length = read_type(r, Luajit_Value_Type) or_return
	value.offset = position(r)
	start := r.pos
	switch value.type {
	case .Nil, .False, .True:
		// It has no bytes after the type, but a symbol needs a size.
		value.size = 1
		return value, true
	case .Int:
		value.bits = u64(read_u32(r) or_return)
	case .Float:
		value.bits = read_u64_halves(r) or_return
	case .String:
		value.text = read_bytes(r, length) or_return
	}
	value.size = u32(r.pos - start)
	return value, true
}

@(private = "file")
read_table :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto) -> (size: u32, ok: bool) {
	start := r.pos
	table := Luajit_Table {
		offset      = position(r),
		first_value = u32(proto.table_values.len),
	}
	table.array_count = read_count(r, 1) or_return
	table.hash_count = read_count(r, 2) or_return
	table.size = u32(r.pos - start)
	for _ in 0 ..< table.array_count {
		type_offset := position(r)
		value := read_value(r) or_return
		// The size of the type is only counted for the array part.
		table.size += u32(value.offset - type_offset) + value.size
		push(&proto.table_values, value) or_return
	}
	for _ in 0 ..< 2 * table.hash_count {
		value := read_value(r) or_return
		table.size += value.size
		push(&proto.table_values, value) or_return
	}
	return table.size, push(&proto.tables, table)
}

// Make the function which was parsed last a child of proto.
@(private = "file")
adopt_child :: proc "contextless" (proto: ^Luajit_Proto, finished: ^util.Pointer_Vector) -> bool {
	if vector_length(finished) == 0 {
		return false
	}
	child := (^Luajit_Proto)(util.rz_pvector_pop(finished))
	if child.depth + 1 > MAX_DEPTH {
		util.rz_log("adopt_child", #file, #line, .Error, nil, "Too many nested functions at [0x%llx]\n", proto.offset)
		free_proto(child)
		return false
	}
	proto.depth = max(proto.depth, child.depth + 1)
	if !append_pointer(&proto.children, child) {
		free_proto(child)
		return false
	}
	return true
}

@(private = "file")
read_object :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto, finished: ^util.Pointer_Vector) -> (object: Luajit_Object, ok: bool) {
	start := r.pos
	length: u64
	object.offset = position(r)
	object.type, length = read_type(r, Luajit_Object_Type) or_return
	switch object.type {
	case .Child:
		adopt_child(proto, finished) or_return
	case .Table:
		type_size := u32(r.pos - start)
		object.size = type_size + (read_table(r, proto) or_return)
		return object, true
	case .Int, .Uint:
		object.bits[0] = read_u64_halves(r) or_return
	case .Complex:
		object.bits[0] = read_u64_halves(r) or_return
		object.bits[1] = read_u64_halves(r) or_return
	case .String:
		object.text = read_bytes(r, length) or_return
	}
	object.size = u32(r.pos - start)
	return object, true
}

@(private = "file")
read_constant :: proc "contextless" (r: ^Reader) -> (constant: Luajit_Value, ok: bool) {
	start := r.pos
	constant.offset = position(r)
	// The lowest bit tells if the upper half of a double follows.
	low := read_uleb(r) or_return
	constant.type = .Int
	constant.bits = u64(u32(low >> 1))
	if low & 1 != 0 {
		constant.type = .Float
		constant.bits |= u64(read_u32(r) or_return) << 32
	}
	constant.size = u32(r.pos - start)
	return constant, true
}

// Read a string without its terminator.
@(private = "file")
read_terminated :: proc "contextless" (r: ^Reader) -> (text: []u8, ok: bool) {
	rest := r.data[r.pos:]
	terminator := libc.memchr(raw_data(rest), 0, len(rest))
	if terminator == nil {
		return
	}
	text = rest[:uintptr(terminator) - uintptr(raw_data(rest))]
	r.pos += len(text) + 1
	return text, true
}

@(private = "file")
read_variables :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto) -> (ok: bool) {
	for r.pos < len(r.data) && r.data[r.pos] != 0 {
		variable := Luajit_Variable {
			offset = position(r),
		}
		start := r.pos
		// The variables of the compiler, like the state of a loop, have no name.
		has_name := r.data[r.pos] >= FIRST_NAME_CHARACTER
		if has_name {
			variable.name = read_terminated(r) or_return
		} else {
			r.pos += 1
		}
		read_u32(r) or_return
		read_u32(r) or_return
		variable.size = u32(r.pos - start)
		if has_name {
			push(&proto.variables, variable) or_return
		}
	}
	return true
}

@(private = "file")
Counts :: struct {
	objects:       u32,
	constants:     u32,
	instructions:  u32,
	upvalues:      u8,
	has_debug:     bool,
	// Bytes of each line number.
	line_size:     u64,
}

@(private = "file")
read_header :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto, is_stripped: bool) -> (counts: Counts, ok: bool) {
	FLAGS_PARAMETERS_FRAME_SIZE :: 3
	read_bytes(r, FLAGS_PARAMETERS_FRAME_SIZE) or_return
	counts.upvalues = read_byte(r) or_return
	counts.objects = read_count(r, 1) or_return
	counts.constants = read_count(r, 1) or_return
	counts.instructions = read_count(r, 4) or_return
	start := r.pos
	lines: u32
	if !is_stripped {
		debug_size := read_uleb(r) or_return
		counts.has_debug = debug_size != 0
		if counts.has_debug {
			read_u32(r) or_return // The first line
			lines = read_u32(r) or_return
		}
	}
	proto.header_debug = range_from(r, start)
	proto.header_size += u32(r.pos)
	counts.line_size = 1 if lines < 1 << 8 else 2 if lines < 1 << 16 else 4
	return counts, true
}

@(private = "file")
read_block :: proc "contextless" (r: ^Reader, size: u64, block: ^Luajit_Range) -> (ok: bool) {
	start := r.pos
	read_bytes(r, size) or_return
	block^ = range_from(r, start)
	return true
}

@(private = "file")
read_debug :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto, counts: ^Counts) -> (ok: bool) {
	if !counts.has_debug {
		return true
	}
	read_block(r, u64(counts.instructions) * counts.line_size, &proto.debug) or_return
	start := r.pos
	for _ in 0 ..< counts.upvalues {
		read_terminated(r) or_return
		proto.upvalue_names = range_from(r, start)
	}
	return read_variables(r, proto)
}

@(private = "file")
read_body :: proc "contextless" (r: ^Reader, proto: ^Luajit_Proto, counts: ^Counts, finished: ^util.Pointer_Vector) -> (ok: bool) {
	read_block(r, u64(counts.instructions) * 4, &proto.code) or_return
	read_block(r, u64(counts.upvalues) * 2, &proto.upvalues) or_return
	for _ in 0 ..< counts.objects {
		object := read_object(r, proto, finished) or_return
		push(&proto.objects, object) or_return
	}
	for _ in 0 ..< counts.constants {
		constant := read_constant(r) or_return
		push(&proto.constants, constant) or_return
	}
	return read_debug(r, proto, counts)
}

// Parse the function of size bytes after its size, which has length_size bytes.
// The part of a damaged function in front of the damage is kept. finished are the
// functions which are waiting for their parent.
@(private = "file")
read_proto :: proc "contextless" (
	buffer: ^util.Buffer,
	offset, length_size, size: u64,
	is_stripped: bool,
	finished: ^util.Pointer_Vector,
) -> ^Luajit_Proto {
	proto := new_proto()
	if proto == nil {
		return nil
	}
	proto.data = ([^]u8)(util.malloc(c.size_t(size)))
	if proto.data == nil || !buffer_read_slice(buffer, offset + length_size, proto.data[:size]) {
		free_proto(proto)
		return nil
	}
	reader := Reader {
		data   = proto.data[:size],
		offset = offset + length_size,
	}
	proto.offset = offset
	proto.header_size = u32(length_size)
	counts, ok := read_header(&reader, proto, is_stripped)
	if !ok {
		free_proto(proto)
		return nil
	}
	if !read_body(&reader, proto, &counts, finished) {
		util.rz_log("read_proto", #file, #line, .Error, nil, "Damaged luajit function at [0x%llx]\n", offset)
	}
	return proto
}

// Read a number and the bytes it takes, which moves the cursor of the buffer.
@(private = "file")
read_uleb_at :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> (value: u64, size: u64, ok: bool) {
	util.rz_buf_seek(buffer, i64(offset), util.BUFFER_SEEK_SET)
	length := util.rz_buf_uleb128(buffer, &value)
	if length == -1 {
		report_malformed()
		return
	}
	return value, u64(length), true
}

@(private = "file")
read_finished :: proc "contextless" (buffer: ^util.Buffer, first_offset: u64, is_stripped: bool, finished: ^util.Pointer_Vector) -> (ok: bool) {
	offset := first_offset
	buffer_size := util.rz_buf_size(buffer)
	// The last byte is the end marker.
	for offset < buffer_size && (buffer_size - offset > 1 || vector_length(finished) == 0) {
		size, length_size := read_uleb_at(buffer, offset) or_return
		if size == 0 {
			break
		}
		if size > u64(max(i32)) || size > buffer_size - offset - length_size {
			return false
		}
		proto := read_proto(buffer, offset, length_size, size, is_stripped, finished)
		if proto == nil {
			return false
		}
		if !append_pointer(finished, proto) {
			free_proto(proto)
			return false
		}
		offset += length_size + size
	}
	return vector_length(finished) != 0
}

// Parse all functions and return the main one. A function is stored after its
// children, so the main function is the last one. Functions without a parent are
// added to it.
@(private = "file")
read_protos :: proc "contextless" (buffer: ^util.Buffer, offset: u64, is_stripped: bool) -> ^Luajit_Proto {
	finished: util.Pointer_Vector
	util.rz_pvector_init(&finished, free_proto)
	defer util.rz_pvector_fini(&finished)
	if !read_finished(buffer, offset, is_stripped, &finished) {
		return nil
	}
	main := (^Luajit_Proto)(util.rz_pvector_pop(&finished))
	if vector_length(&finished) != 0 && !util.rz_pvector_join(&main.children, &finished) {
		free_proto(main)
		return nil
	}
	return main
}

@(private = "file")
read_file_name :: proc "contextless" (buffer: ^util.Buffer, info: ^Luajit_Info) -> (ok: bool) {
	length, length_size := read_uleb_at(buffer, NAME_OFFSET) or_return
	offset := NAME_OFFSET + length_size
	size := util.rz_buf_size(buffer)
	if offset > size || length > min(size - offset, u64(max(i32) - 1)) {
		log_error("Truncated luajit header\n", "read_file_name")
		return false
	}
	name := new_zeroed_array(u8, length + 1)
	if name == nil || !buffer_read_slice(buffer, offset, name[:length]) {
		util.free(name)
		return false
	}
	info.file_name = cstring(name)
	info.name_offset = offset
	info.header_end = offset + length
	return true
}

@(private = "file")
read_file_header :: proc "contextless" (file: ^Bin_File, info: ^Luajit_Info) -> (ok: bool) {
	flags: u8
	if !buffer_read(file.buf, FLAGS_OFFSET, &flags) {
		flags = 0
	}
	info.is_stripped = flags & FLAG_STRIPPED != 0
	info.header_end = NAME_OFFSET
	if !info.is_stripped {
		read_file_name(file.buf, info) or_return
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return false
	}
	info.bin_info = result
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("luajit 2.1 compiled file")
	result.bclass = util.rz_str_dup("luajit compiled file")
	result.rclass = util.rz_str_dup("luajit")
	result.bits = 32
	result.lang = "lua"
	result.arch = util.rz_str_dup("luac")
	result.cpu = util.rz_str_dup("luajit 2.1")
	result.compiler = util.rz_str_dup("luajit 2.1 compiler")
	result.big_endian = flags & FLAG_BIG_ENDIAN != 0
	if info.file_name != nil {
		result.guid = util.rz_str_dup(info.file_name)
		result.dbg_info |= BIN_DBG_LINENUMS | BIN_DBG_SYMS
	}
	return true
}

@(private = "file")
new_info :: proc "contextless" () -> ^Luajit_Info {
	info := new_zeroed(Luajit_Info)
	if info == nil {
		return nil
	}
	info.cpu = LUAJIT_CPU
	info.sections = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	info.symbols = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	info.entries = util.rz_pvector_new(util.free)
	info.strings = util.rz_pvector_new(rz_bin_string_free)
	if info.sections == nil || info.symbols == nil || info.entries == nil || info.strings == nil {
		luajit_free_info(info)
		return nil
	}
	return info
}

// The information about the file belongs to the user of the plugin.
luajit_free_info :: proc "contextless" (info: ^Luajit_Info) {
	if info == nil {
		return
	}
	util.free(rawptr(info.file_name))
	util.rz_pvector_free(info.sections)
	util.rz_pvector_free(info.symbols)
	util.rz_pvector_free(info.entries)
	util.rz_pvector_free(info.strings)
	util.free(info)
}

luajit_load :: proc "contextless" (file: ^Bin_File, buffer: ^util.Buffer, baddr: u64) -> ^Luajit_Info {
	version: u8
	if !buffer_read(buffer, VERSION_OFFSET, &version) {
		version = 0
	}
	if version != 2 {
		if version == 1 {
			log_error("luaJIT 2.0 not supported\n", "luajit_load")
		} else {
			util.rz_log("luajit_load", #file, #line, .Error, nil, "luaJIT version %u not supported\n", c.uint(version))
		}
		log_error("Invalid luajit file\n", "luajit_load")
		return nil
	}
	info := new_info()
	if info == nil {
		return nil
	}
	info.baddr = baddr
	proto: ^Luajit_Proto
	if read_file_header(file, info) {
		proto = read_protos(buffer, info.header_end, info.is_stripped)
	}
	if proto == nil {
		log_error("Invalid luajit file\n", "luajit_load")
		rz_bin_info_free(info.bin_info)
		luajit_free_info(info)
		return nil
	}
	luajit_describe(info, proto)
	free_proto(proto)
	return info
}
