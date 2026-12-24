// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 Tardy
// SPDX-FileCopyrightText: 2016-2020 l0stb1t
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Nested objects, the same limit as in CPython.
@(private = "file")
MAX_DEPTH :: 2000
// Bytes for all names of the functions, which contain the names of their parents.
@(private = "file")
NAMES_BUDGET :: 64 << 20
// Elements of the lists of all functions, or the size of the file if it is bigger.
@(private = "file")
LISTS_BUDGET :: 1 << 20

// Kinds of the variables of a function since Python 3.11.
@(private = "file")
KIND_LOCAL :: 0x20
@(private = "file")
KIND_CELL :: 0x40
@(private = "file")
KIND_FREE :: 0x80

// How a number of a code object is stored.
@(private = "file")
Number_Size :: enum u8 {
	None,
	Short,
	Long,
}

// How a code object is stored in the version of the file.
@(private = "file")
Layout :: struct {
	argcount:          Number_Size,
	posonlyargcount:   Number_Size,
	kwonlyargcount:    Number_Size,
	nlocals:           Number_Size,
	stacksize:         Number_Size,
	flags:             Number_Size,
	firstlineno:       Number_Size,
	has_varnames:      bool,
	has_closure:       bool,
	// Since Python 3.11 one list has the names of all variables.
	has_localsplus:    bool,
	has_lnotab:        bool,
	// The parts of a complex number have an 8 bit size.
	has_short_complex: bool,
}

@(private = "file")
Reader :: struct {
	pyc:          ^Pyc_Context,
	buffer:       ^util.Buffer,
	// Position of the next read.
	offset:       u64,
	size:         u64,
	depth:        u32,
	layout:       Layout,
	none:         ^Pyc_Object,
	empty_tuple:  ^Pyc_Object,
	names_budget: u64,
	lists_budget: u64,
}

@(private = "file")
remaining :: #force_inline proc "contextless" (r: ^Reader) -> u64 {
	return r.size - r.offset if r.offset < r.size else 0
}

@(private = "file")
read :: #force_inline proc "contextless" (r: ^Reader, $T: typeid) -> (value: T, ok: bool) {
	if !buffer_read(r.buffer, r.offset, &value) {
		return
	}
	r.offset += size_of(T)
	return value, true
}

// Read the number of elements which follow and take at least one byte each.
@(private = "file")
read_size :: proc "contextless" (r: ^Reader, what: cstring) -> (size: u32, ok: bool) {
	size = read(r, u32) or_return
	if size > u32(max(i32)) || u64(size) > remaining(r) {
		log_text(.Error, "bad marshal data (%s size out of range)\n", what, "pyc_marshal")
		return
	}
	return size, true
}

// The result has a NUL byte at its end.
@(private = "file")
read_text :: proc "contextless" (r: ^Reader, size: u32) -> cstring {
	if u64(size) > remaining(r) {
		return nil
	}
	text := ([^]u8)(util.malloc(c.size_t(size) + 1))
	if text == nil {
		return nil
	}
	if size != 0 && !buffer_read_slice(r.buffer, r.offset, text[:size]) {
		util.free(text)
		return nil
	}
	text[size] = 0
	r.offset += u64(size)
	return cstring(text)
}

// Create an object which owns the data, which is released on failure.
@(private = "file")
new_object :: proc "contextless" (r: ^Reader, type: Pyc_Type, data: rawptr) -> ^Pyc_Object {
	if data == nil {
		return nil
	}
	object := new_zeroed(Pyc_Object)
	if object == nil {
		pyc_free_data(type, data)
		return nil
	}
	object.type = type
	object.data = data
	if !append_pointer(r.pyc.objects, object) {
		pyc_free_object(object)
		return nil
	}
	return object
}

@(private = "file")
new_text :: #force_inline proc "contextless" (r: ^Reader, type: Pyc_Type, text: cstring) -> ^Pyc_Object {
	return new_object(r, type, rawptr(text))
}

@(private = "file")
report_range :: #force_no_inline proc "contextless" (what: cstring) {
	log_text(.Error, "bad marshal data (%s out of range)\n", what, "pyc_marshal")
}

// Read a number of any size, which is stored in digits of 15 bits. The lowest one
// comes first, so the text is written from its end.
@(private = "file")
read_long :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	DIGIT_BITS :: 15
	HEX_DIGITS := "0123456789abcdef"
	value, ok := read(r, i32)
	if !ok {
		return nil
	}
	if value == 0 {
		return new_text(r, .Long, util.rz_str_dup("0x0"))
	}
	count := abs(i64(value))
	if u64(count) > remaining(r) / size_of(u16) {
		report_range("long size")
		return nil
	}
	prefix: string = "-0x" if value < 0 else "0x"
	hex_size := int(count * DIGIT_BITS + 3) / 4
	text_size := len(prefix) + hex_size + 1
	text := ([^]u8)(util.malloc(c.size_t(text_size)))
	if text == nil {
		return nil
	}
	digits := text[len(prefix):][:hex_size + 1]
	first := hex_size
	digits[first] = 0
	bits, bits_count: u32
	for _ in 0 ..< count {
		digit, has_digit := read(r, u16)
		if !has_digit {
			util.free(text)
			return nil
		}
		bits |= u32(digit & 0x7fff) << bits_count
		for bits_count += DIGIT_BITS; bits_count >= 4; bits_count -= 4 {
			first -= 1
			digits[first] = HEX_DIGITS[bits & 0xf]
			bits >>= 4
		}
	}
	if bits != 0 {
		first -= 1
		digits[first] = HEX_DIGITS[bits & 0xf]
	}
	copy(digits, digits[first:])
	copy(text[:len(prefix)], prefix)
	return new_text(r, .Long, cstring(text))
}

@(private = "file")
read_string_ref :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	index, ok := read(r, u32)
	if !ok {
		return nil
	}
	table := elements(r.pyc.interned_table, Pyc_Object)
	if int(index) >= len(table) {
		report_range("string ref")
		return nil
	}
	interned := table[index]
	object := new_object(r, .String_Ref, interned.data)
	if object != nil {
		object.size = interned.size
	}
	return object
}

@(private = "file")
read_complex_part :: proc "contextless" (r: ^Reader) -> cstring {
	size: u32
	ok: bool
	if r.layout.has_short_complex {
		short: u8
		short, ok = read(r, u8)
		size = u32(short)
	} else {
		size, ok = read(r, u32)
	}
	return read_text(r, size) if ok else nil
}

// Read a complex number which is stored as text.
@(private = "file")
read_complex :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	real := read_complex_part(r)
	defer util.free(rawptr(real))
	if real == nil {
		return nil
	}
	imaginary := read_complex_part(r)
	defer util.free(rawptr(imaginary))
	if imaginary == nil {
		return nil
	}
	return new_text(r, .Complex, util.rz_str_newf("%s+%sj", real, imaginary))
}

@(private = "file")
read_binary_complex :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	real, has_real := read(r, f64)
	if !has_real {
		return nil
	}
	imaginary, has_imaginary := read(r, f64)
	if !has_imaginary {
		return nil
	}
	return new_text(r, .Binary_Complex, util.rz_str_newf("%.15g+%.15gj", real, imaginary))
}

@(private = "file")
read_string :: proc "contextless" (r: ^Reader, type: Pyc_Type, size: u32) -> ^Pyc_Object {
	object := new_text(r, type, read_text(r, size))
	if object != nil {
		object.size = size
	}
	return object
}

// Read a string which is shown to the user, unless it is empty.
@(private = "file")
read_listed_string :: proc "contextless" (r: ^Reader, type: Pyc_Type, size: u32) -> ^Pyc_Object {
	offset := r.offset
	object := read_string(r, type, size)
	if object == nil || size == 0 {
		return object
	}
	listed := new_zeroed(Bin_String)
	if listed == nil {
		return nil
	}
	listed.paddr = offset
	listed.vaddr = offset
	listed.size = size
	if type == .Unicode {
		listed.type = .Utf8
		listed.length = u32(util.rz_utf8_strlen(([^]u8)(object.data)))
	} else {
		listed.type = .Ascii
		listed.length = size
	}
	listed.string = util.rz_str_dup(cstring(object.data))
	if listed.string == nil || !append_pointer(r.pyc.strings_cache, listed) {
		rz_bin_string_free(listed)
		return nil
	}
	return object
}

@(private = "file")
read_list :: proc "contextless" (r: ^Reader, type: Pyc_Type, size: u32) -> ^Pyc_Object {
	list := util.rz_list_new()
	object := new_object(r, type, list)
	if object == nil {
		return nil
	}
	for _ in 0 ..< size {
		element, ok := read_object(r)
		if !ok || element == nil || util.rz_list_append(list, element) == nil {
			return nil
		}
	}
	return object
}

// Read keys and values up to a null object.
@(private = "file")
read_dict :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	list := util.rz_list_new()
	dict := new_object(r, .Dict, list)
	if dict == nil {
		return nil
	}
	for {
		object, ok := read_object(r)
		if !ok {
			return nil
		}
		if object == nil {
			return dict
		}
		if util.rz_list_append(list, object) == nil {
			return nil
		}
	}
}

@(private = "file")
read_ref :: proc "contextless" (r: ^Reader) -> ^Pyc_Object {
	index, ok := read(r, u32)
	if !ok {
		return nil
	}
	refs := elements(r.pyc.refs, Pyc_Object)
	if int(index) >= len(refs) {
		report_range("object ref")
		return nil
	}
	return refs[index]
}

// Count the elements of a list which is read for a function. Many functions can
// refer to the same list, only such files reach the limit.
@(private = "file")
take_list :: proc "contextless" (r: ^Reader, list: ^util.List) -> bool {
	if u64(list.length) > r.lists_budget {
		log_error("Lists of the code objects are too long\n", "take_list")
		return false
	}
	r.lists_budget -= u64(list.length)
	return true
}

// Split the names of all variables of a function by their kind.
@(private = "file")
split_variables :: proc "contextless" (r: ^Reader, code: ^Pyc_Code_Object) -> bool {
	names := code.localsplusnames
	kinds := code.localspluskinds
	if names == nil || !pyc_is_list(names.type) || kinds == nil || kinds.type != .String {
		return false
	}
	take_list(r, (^util.List)(names.data)) or_return
	varnames := util.rz_list_new()
	freevars := util.rz_list_new()
	cellvars := util.rz_list_new()
	code.varnames = new_object(r, names.type, varnames)
	code.freevars = new_object(r, names.type, freevars)
	code.cellvars = new_object(r, names.type, cellvars)
	if code.varnames == nil || code.freevars == nil || code.cellvars == nil {
		return false
	}
	node := (^util.List)(names.data).head
	for kind in ([^]u8)(kinds.data)[:kinds.size] {
		if node == nil {
			break
		}
		if kind & KIND_LOCAL != 0 {
			util.rz_list_append(varnames, node.val)
		}
		if kind & KIND_CELL != 0 {
			util.rz_list_append(cellvars, node.val)
		}
		if kind & KIND_FREE != 0 {
			util.rz_list_append(freevars, node.val)
		}
		node = node.next
	}
	return true
}

// Return the object if it is a list of names, an empty one otherwise. Users of the
// code objects read the lists without looking at the types. The result is nil if the
// lists of all code objects are too long.
@(private = "file")
checked_names :: proc "contextless" (r: ^Reader, object: ^Pyc_Object) -> ^Pyc_Object {
	if object == nil || !pyc_is_list(object.type) {
		return r.empty_tuple
	}
	names := (^util.List)(object.data)
	if !take_list(r, names) {
		return nil
	}
	for node := names.head; node != nil; node = node.next {
		if !pyc_is_string((^Pyc_Object)(node.val).type) {
			return r.empty_tuple
		}
	}
	return object
}

@(private = "file")
checked_name :: proc "contextless" (r: ^Reader, object: ^Pyc_Object) -> ^Pyc_Object {
	if object != nil && pyc_is_string(object.type) {
		return object
	}
	return new_text(r, .Unknown, util.rz_str_dup("?"))
}

@(private = "file")
read_number :: proc "contextless" (r: ^Reader, size: Number_Size, number: ^u32) -> (ok: bool) {
	switch size {
	case .None:
	case .Short:
		number^ = u32(read(r, u16) or_return)
	case .Long:
		number^ = read(r, u32) or_return
	}
	return true
}

// Read the numbers in front of the objects of a code object and return the offset
// of the instructions, which are in a string.
@(private = "file")
read_code_header :: proc "contextless" (r: ^Reader, code: ^Pyc_Code_Object) -> (instructions: u64, ok: bool) {
	TYPE_AND_SIZE :: 5
	layout := &r.layout
	read_number(r, layout.argcount, &code.argcount) or_return
	read_number(r, layout.posonlyargcount, &code.posonlyargcount) or_return
	read_number(r, layout.kwonlyargcount, &code.kwonlyargcount) or_return
	read_number(r, layout.nlocals, &code.nlocals) or_return
	read_number(r, layout.stacksize, &code.stacksize) or_return
	read_number(r, layout.flags, &code.flags) or_return
	return r.offset + TYPE_AND_SIZE, true
}

@(private = "file")
read_code_members :: proc "contextless" (r: ^Reader, code: ^Pyc_Code_Object) -> (ok: bool) {
	layout := &r.layout
	code.start_offset = i64(read_code_header(r, code) or_return)
	code.code = read_object(r) or_return
	code.end_offset = i64(r.offset)
	code.consts = read_object(r) or_return
	code.names = read_object(r) or_return
	if layout.has_localsplus {
		code.localsplusnames = read_object(r) or_return
		code.localspluskinds = read_object(r) or_return
	}
	if layout.has_varnames {
		code.varnames = read_object(r) or_return
	}
	if layout.has_closure {
		code.freevars = read_object(r) or_return
		code.cellvars = read_object(r) or_return
	}
	code.filename = read_object(r) or_return
	code.name = read_object(r) or_return
	if layout.has_localsplus {
		code.qualname = read_object(r) or_return
	}
	read_number(r, layout.firstlineno, &code.firstlineno) or_return
	if layout.has_lnotab {
		code.lnotab = read_object(r) or_return
	}
	if layout.has_localsplus {
		code.exceptiontable = read_object(r) or_return
		return split_variables(r, code)
	}
	return true
}

@(private = "file")
read_code :: proc "contextless" (r: ^Reader, type: Pyc_Type) -> ^Pyc_Object {
	code := new_zeroed(Pyc_Code_Object)
	object := new_object(r, type, code)
	if object == nil || !read_code_members(r, code) {
		return nil
	}
	if code.consts == nil || !pyc_is_list(code.consts.type) {
		code.consts = r.empty_tuple
	}
	code.names = checked_names(r, code.names)
	code.varnames = checked_names(r, code.varnames)
	code.freevars = checked_names(r, code.freevars)
	code.cellvars = checked_names(r, code.cellvars)
	code.filename = checked_name(r, code.filename)
	code.name = checked_name(r, code.name)
	is_complete :=
		code.names != nil &&
		code.varnames != nil &&
		code.freevars != nil &&
		code.cellvars != nil &&
		code.filename != nil &&
		code.name != nil
	return object if is_complete else nil
}

@(private = "file")
read_sized_string :: proc "contextless" (r: ^Reader, type: Pyc_Type) -> (object: ^Pyc_Object, ok: bool) {
	#partial switch type {
	case .String:
		return read_string(r, .String, read_size(r, "string") or_return), true
	case .Interned:
		object = read_string(r, .Interned, read_size(r, "string") or_return)
		return object, object != nil && append_pointer(r.pyc.interned_table, object)
	case .Unicode:
		return read_listed_string(r, .Unicode, read_size(r, "unicode") or_return), true
	case .Ascii, .Ascii_Interned:
		return read_listed_string(r, .Ascii, read_size(r, "string") or_return), true
	case .Short_Ascii, .Short_Ascii_Interned:
		return read_listed_string(r, .Ascii, u32(read(r, u8) or_return)), true
	}
	return
}

@(private = "file")
read_number_object :: proc "contextless" (r: ^Reader, type: Pyc_Type) -> (object: ^Pyc_Object, ok: bool) {
	#partial switch type {
	case .Int:
		return new_text(r, .Int, util.rz_str_newf("%d", read(r, i32) or_return)), true
	case .Int64:
		return new_text(r, .Int64, util.rz_str_newf("%lld", read(r, i64) or_return)), true
	case .Long:
		return read_long(r), true
	case .Float:
		// It is stored as text.
		return new_text(r, .Float, read_text(r, u32(read(r, u8) or_return))), true
	case .Binary_Float:
		return new_text(r, .Float, util.rz_str_newf("%.15g", read(r, f64) or_return)), true
	case .Complex:
		return read_complex(r), true
	case .Binary_Complex:
		return read_binary_complex(r), true
	}
	return
}

// Return the object, or nil if it is damaged.
@(private = "file")
read_object_of_type :: proc "contextless" (r: ^Reader, type: Pyc_Type) -> (object: ^Pyc_Object, ok: bool) {
	switch type {
	case .True:
		return new_text(r, .True, util.rz_str_dup("True")), true
	case .False:
		return new_text(r, .False, util.rz_str_dup("False")), true
	case .None:
		return r.none, true
	case .Stop_Iteration:
		return new_text(r, .Stop_Iteration, util.rz_str_dup("StopIteration")), true
	case .Ellipsis:
		return new_text(r, .Ellipsis, util.rz_str_dup("Ellipsis")), true
	case .Ref:
		return read_ref(r), true
	case .String_Ref:
		return read_string_ref(r), true
	case .Small_Tuple:
		return read_list(r, .Small_Tuple, u32(read(r, u8) or_return)), true
	case .Tuple:
		return read_list(r, .Tuple, read_size(r, "tuple") or_return), true
	case .List:
		return read_list(r, .List, read_size(r, "list") or_return), true
	case .Set, .Frozenset:
		return read_list(r, .Set, read_size(r, "set") or_return), true
	case .Slice:
		START_STOP_STEP :: 3
		return read_list(r, .Slice, START_STOP_STEP), true
	case .Dict:
		return read_dict(r), true
	case .Code_V0, .Code:
		return read_code(r, type), true
	case .String, .Interned, .Unicode, .Ascii, .Ascii_Interned, .Short_Ascii, .Short_Ascii_Interned:
		return read_sized_string(r, type)
	case .Int, .Int64, .Long, .Float, .Binary_Float, .Complex, .Binary_Complex:
		return read_number_object(r, type)
	case .Null, .Unknown:
	}
	util.rz_log("read_object_of_type", #file, #line, .Error, nil, "Undefined type in get_object (0x%x)\n", c.uint(type))
	return
}

// Read the next object, which is nil for the null object at the end of a dictionary.
// It fails if the data is damaged.
@(private = "file")
read_object :: proc "contextless" (r: ^Reader) -> (object: ^Pyc_Object, ok: bool) {
	refs := r.pyc.refs
	code := read(r, u8) or_return
	type := Pyc_Type(code &~ PYC_FLAG_REF)
	is_referenced := code & PYC_FLAG_REF != 0
	ref_index := vector_length(refs)
	// Inside of the object itself the reference is None.
	if is_referenced && !append_pointer(refs, r.none) {
		return
	}
	if type == .Null {
		return nil, true
	}
	if r.depth >= MAX_DEPTH {
		log_error("bad marshal data (too many nested objects)\n", "read_object")
		return
	}
	r.depth += 1
	object = read_object_of_type(r, type) or_else nil
	r.depth -= 1
	if object == nil {
		return nil, false
	}
	if is_referenced && type != .Ref {
		elements(refs, Pyc_Object)[ref_index] = object
	}
	return object, true
}

@(private = "file")
layout_of :: proc "contextless" (release: int, magic: u32) -> (layout: Layout) {
	V1_0 :: 39170
	V1_2 :: 16679
	V1_3 :: 11913
	V1_4 :: 20117
	V1_5 :: 20121
	V2_0 :: 50824
	V2_2 :: 60718
	V3_8 :: 3410
	V3_11 :: 3495
	LATEST :: 3627
	// The numbers of Python 3 are above this one and below the ones of Python 1.
	V3_0 :: 3020
	V2_4 :: 62061

	number := magic & 0xffff
	is_first := pyc_is_within(release, V1_0, V1_2)
	has_short_numbers := pyc_is_within(release, V1_3, V2_2)
	is_before_1_5 := pyc_is_within(release, V1_0, V1_4)
	has_localsplus := pyc_is_within(release, V3_11, LATEST)

	if !is_first {
		layout.argcount = .Short if has_short_numbers else .Long
		layout.flags = layout.argcount
		if !has_localsplus {
			layout.nlocals = layout.argcount
			layout.has_varnames = true
			layout.has_closure = !pyc_is_within(release, V1_3, V2_0)
		}
	}
	if !is_before_1_5 {
		layout.firstlineno = .Short if pyc_is_within(release, V1_5, V2_2) else .Long
		layout.has_lnotab = true
		if !is_first {
			layout.stacksize = layout.firstlineno
		}
	}
	if pyc_is_within(release, V3_8, LATEST) {
		layout.posonlyargcount = .Long
	}
	if number > V3_0 && number < V1_5 && !is_before_1_5 {
		layout.kwonlyargcount = .Long
	}
	layout.has_localsplus = has_localsplus
	layout.has_short_complex = number <= V2_4
	return
}

// Start at the cursor of the buffer.
@(private = "file")
new_reader :: proc "contextless" (pyc: ^Pyc_Context, buffer: ^util.Buffer) -> (reader: Reader, ok: bool) {
	magic := pyc.version.magic
	pyc.magic_int = magic
	release, is_known := pyc_find_release(magic)
	if !is_known {
		log_error("Cannot find pyc target_magic.\n", "new_reader")
		return
	}
	reader = {
		pyc          = pyc,
		buffer       = buffer,
		offset       = util.rz_buf_tell(buffer),
		size         = util.rz_buf_size(buffer),
		layout       = layout_of(release, magic),
		names_budget = NAMES_BUDGET,
		lists_budget = max(util.rz_buf_size(buffer), LISTS_BUDGET),
	}
	return reader, true
}

// Return the offset of the instructions of the code object at the cursor of the
// buffer, which is after its type.
pyc_find_instructions :: proc "contextless" (pyc: ^Pyc_Context, buffer: ^util.Buffer) -> (offset: u64, ok: bool) {
	reader := new_reader(pyc, buffer) or_return
	code: Pyc_Code_Object
	return read_code_header(&reader, &code)
}

@(private = "file")
add_section :: proc "contextless" (pyc: ^Pyc_Context, name: cstring, offset, size: u64) {
	section := new_zeroed(Bin_Section)
	if section == nil {
		return
	}
	section.name = util.rz_str_dup(name)
	section.paddr = offset
	section.vaddr = offset
	section.size = size
	section.vsize = size
	if !append_pointer(pyc.sections_cache, section) {
		rz_bin_section_free(section)
	}
}

@(private = "file")
add_symbol :: proc "contextless" (pyc: ^Pyc_Context, name: cstring, offset, size: u64) {
	symbol := rz_bin_symbol_new(name, offset, offset)
	if symbol == nil {
		return
	}
	symbol.type = BIN_TYPE_FUNC_STR
	symbol.size = u32(size)
	symbol.ordinal = pyc.symbols_ordinal
	pyc.symbols_ordinal += 1
	if !append_pointer(pyc.symbols_cache, symbol) {
		rz_bin_symbol_free(symbol)
	}
}

// Add a section and a symbol for a code object and for the ones in its constants.
// prefix is the name of the code object around this one, or nil.
@(private = "file")
list_code :: proc "contextless" (r: ^Reader, object: ^Pyc_Object, codes: ^util.List, prefix: cstring) -> bool {
	if object == nil || !pyc_is_code(object.type) {
		return false
	}
	code := (^Pyc_Code_Object)(object.data)
	// A code object can be referenced more than once.
	if code.is_listed || !pyc_is_string(code.name.type) {
		return false
	}
	code.is_listed = true
	own_name := cstring(code.name.data)
	name_size := u64(util.strlen(own_name)) + 1
	if prefix != nil {
		name_size += u64(util.strlen(prefix)) + 1
	}
	if name_size > r.names_budget {
		log_error("Names of the code objects are too long\n", "list_code")
		return false
	}
	r.names_budget -= name_size

	name := own_name
	if prefix != nil {
		name = util.rz_str_newf("%s.%s", prefix, own_name)
		if name == nil {
			return false
		}
	}
	defer if prefix != nil {
		util.free(rawptr(name))
	}
	if util.rz_list_append(codes, code) == nil {
		return false
	}
	size := u64(max(code.end_offset - code.start_offset, 0))
	add_section(r.pyc, name, u64(code.start_offset), size)
	add_symbol(r.pyc, name, u64(code.start_offset), size)
	constants := (^util.List)(code.consts.data)
	if !take_list(r, constants) {
		return true
	}
	for node := constants.head; node != nil; node = node.next {
		list_code(r, (^Pyc_Object)(node.val), codes, name)
	}
	return true
}

// Parse the object at the cursor of the buffer and add the sections, symbols and
// strings of all code objects to the context, which also owns the objects.
pyc_parse :: proc "contextless" (pyc: ^Pyc_Context, buffer: ^util.Buffer, codes: ^util.List) -> (ok: bool) {
	reader := new_reader(pyc, buffer) or_return
	reader.none = new_text(&reader, .None, util.rz_str_dup("None"))
	reader.empty_tuple = new_object(&reader, .Tuple, util.rz_list_new())
	if reader.none == nil || reader.empty_tuple == nil {
		return false
	}
	return list_code(&reader, read_object(&reader) or_return, codes, nil)
}
