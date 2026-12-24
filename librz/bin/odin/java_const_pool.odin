// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Valid constants need less than half of it.
@(private = "file")
MAX_DEPTH :: 8

@(rodata, private = "file")
tag_names := #sparse[Java_Tag]cstring {
	.Zero             = "Zero",
	.Utf8             = "Utf8",
	.Unicode          = "Unicode",
	.Integer          = "Integer",
	.Float            = "Float",
	.Long             = "Long",
	.Double           = "Double",
	.Class            = "Class",
	.String           = "String",
	.Field_Ref        = "Fieldref",
	.Method_Ref       = "Methodref",
	.Interface_Method = "InterfaceMethodref",
	.Name_And_Type    = "NameAndType",
	.Method_Handle    = "MethodHandle",
	.Method_Type      = "MethodType",
	.Dynamic          = "Dynamic",
	.Invoke_Dynamic   = "InvokeDynamic",
	.Module           = "Module",
	.Package          = "Package",
}

java_constant_name :: #force_inline proc "contextless" (constant: ^Java_Constant) -> cstring {
	return tag_names[constant.tag]
}

java_constant_free :: proc "contextless" (constant: ^Java_Constant) {
	if constant != nil {
		util.free(constant.buffer)
		util.free(constant)
	}
}

// Whether one read of several values gives the same result as a read of each of
// them. A read of a sparse buffer succeeds with a gap in it, but not with one at
// its end.
buffer_reads_records :: #force_inline proc "contextless" (buffer: ^util.Buffer) -> bool {
	return buffer.type == .Bytes || buffer.type == .Mmap
}

// Read big endian values at the cursor. On failure, the cursor is behind the last
// value that could be read, or in it. Hot path of the parser.
java_read_values :: proc "contextless" (buffer: ^util.Buffer, values: []$T) -> bool {
	if len(values) == 0 {
		return true
	}
	if len(values) == 1 {
		ok := util.rz_buf_read(buffer, ([^]u8)(raw_data(values)), size_of(T)) == size_of(T)
		values[0] = intrinsics.byte_swap(values[0])
		return ok
	}
	if buffer_reads_records(buffer) {
		start := util.rz_buf_tell(buffer)
		size := u64(len(values)) * size_of(T)
		if util.rz_buf_read(buffer, ([^]u8)(raw_data(values)), size) == i64(size) {
			for &value in values {
				value = intrinsics.byte_swap(value)
			}
			return true
		}
		// Another part of the parser can continue at the position of the failure.
		if util.rz_buf_seek(buffer, i64(start), util.BUFFER_SEEK_SET) < 0 {
			return false
		}
	}
	for &value in values {
		if util.rz_buf_read(buffer, ([^]u8)(&value), size_of(T)) != size_of(T) {
			return false
		}
		value = intrinsics.byte_swap(value)
	}
	return true
}

// Returns a constant without data, which follows an 8 byte constant.
java_constant_null_new :: proc "contextless" (offset: u64) -> ^Java_Constant {
	constant := cache_new(Java_Constant)
	if constant != nil {
		constant.offset = offset
	}
	return constant
}

// Read the constant at the cursor. The cursor stays at the start of a constant
// with an unknown tag.
java_constant_new :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> ^Java_Constant {
	tag: u8
	if !util.rz_buf_read8(buffer, &tag) {
		return nil
	}
	size: u32
	switch Java_Tag(tag) {
	case .Zero:
		size = 0
	case .Utf8, .Unicode:
		length: [1]u16
		if !java_read_values(buffer, length[:]) {
			return nil
		}
		size = u32(length[0])
	case .Long, .Double:
		size = 8
	case .Integer, .Float, .Field_Ref, .Method_Ref, .Interface_Method, .Name_And_Type, .Dynamic, .Invoke_Dynamic:
		size = 4
	case .Method_Handle:
		size = 3
	case .Method_Type, .Class, .String, .Module, .Package:
		size = 2
	case:
		util.rz_log(
			"java_constant_pool_new",
			#file,
			#line,
			.Error,
			nil,
			"java bin: invalid constant pool tag: %u at 0x%lx\n",
			u32(tag),
			offset,
		)
		util.rz_buf_seek(buffer, i64(offset), util.BUFFER_SEEK_SET)
		return nil
	}
	constant := java_constant_null_new(offset)
	if constant == nil {
		return nil
	}
	constant.tag = Java_Tag(tag)
	constant.size = size
	if size == 0 {
		return constant
	}
	constant.buffer = ([^]u8)(util.malloc(c.size_t(size)))
	if constant.buffer == nil || util.rz_buf_read(buffer, constant.buffer, u64(size)) != i64(size) {
		java_constant_free(constant)
		util.warn_if_reached()
		return nil
	}
	return constant
}

java_constant_is_string :: #force_inline proc "contextless" (constant: ^Java_Constant) -> bool {
	return constant.tag == .Utf8 || constant.tag == .Unicode
}

java_constant_is_number :: #force_inline proc "contextless" (constant: ^Java_Constant) -> bool {
	return constant.tag >= .Integer && constant.tag <= .Double
}

java_constant_is_import :: #force_inline proc "contextless" (constant: ^Java_Constant) -> bool {
	return constant.tag >= .Field_Ref && constant.tag <= .Interface_Method
}

// Whether the constant takes two entries of the pool.
java_constant_is_wide :: #force_inline proc "contextless" (constant: ^Java_Constant) -> bool {
	return constant.tag == .Long || constant.tag == .Double
}

@(private = "file")
load :: #force_inline proc "contextless" (constant: ^Java_Constant, $T: typeid, offset := 0) -> T {
	return intrinsics.byte_swap(intrinsics.unaligned_load((^T)(constant.buffer[offset:])))
}

// Returns the description of a constant for the caller to free, or nil. The value
// of a string is escaped for JSON.
java_constant_text :: proc "contextless" (constant: ^Java_Constant) -> cstring {
	switch constant.tag {
	case .Utf8, .Unicode:
		if constant.size == 0 {
			return nil
		}
		return cstring(util.rz_str_escape_mutf8_for_json(cstring(constant.buffer), c.int(constant.size)))
	case .Long:
		return util.rz_str_newf("0x%lx", load(constant, u64))
	case .Double:
		return util.rz_str_newf("%.16lgd", transmute(f64)load(constant, u64))
	case .Integer:
		return util.rz_str_newf("0x%x", load(constant, u32))
	case .Float:
		return util.rz_str_newf("%6gf", f64(transmute(f32)load(constant, u32)))
	case .Method_Handle:
		return util.rz_str_newf("%u:#%u", u32(constant.buffer[0]), u32(load(constant, u16, 1)))
	case .Field_Ref, .Method_Ref, .Interface_Method, .Name_And_Type, .Dynamic, .Invoke_Dynamic:
		return util.rz_str_newf("#%u:#%u", u32(load(constant, u16)), u32(load(constant, u16, 2)))
	case .Method_Type, .Class, .String, .Module, .Package:
		return util.rz_str_newf("#%u", u32(load(constant, u16)))
	case .Zero:
	}
	return nil
}

// Returns the number of indices which a constant has, and the indices.
java_constant_references :: proc "contextless" (constant: ^Java_Constant) -> (count: int, first, second: u16) {
	#partial switch constant.tag {
	case .Method_Handle:
		return 1, load(constant, u16, 1), 0
	case .Field_Ref, .Method_Ref, .Interface_Method, .Name_And_Type, .Dynamic, .Invoke_Dynamic:
		return 2, load(constant, u16), load(constant, u16, 2)
	case .Method_Type, .Class, .String, .Module, .Package:
		return 1, load(constant, u16), 0
	}
	return 0, 0, 0
}

// Returns nil if there is no such constant.
java_constant_at :: #force_inline proc "contextless" (class: ^Java_Class, index: u32) -> ^Java_Constant {
	if class.constant_pool != nil && index < u32(class.constant_pool_count) {
		return class.constant_pool[index]
	}
	return nil
}

// Same as java_constant_text() for the constant with an index, which can be nil.
java_text_at :: proc "contextless" (class: ^Java_Class, index: u16) -> cstring {
	constant := java_constant_at(class, u32(index))
	return java_constant_text(constant) if constant != nil else nil
}

// Returns the only index of the constant with an index, for example of the name
// of a class.
java_reference_at :: #force_inline proc "contextless" (class: ^Java_Class, index: u16) -> (reference: u16, ok: bool) {
	constant := java_constant_at(class, u32(index))
	if constant == nil {
		return 0, false
	}
	count, first, _ := java_constant_references(constant)
	return first, count == 1
}

java_log_index :: #force_no_inline proc "contextless" (
	format: cstring,
	index: u32,
	procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), .Error, nil, format, index)
}

// Malformed files can have cycles of constants, so depth is the number of the
// constants which led to this one.
@(private = "file")
resolve_index :: proc "contextless" (class: ^Java_Class, index: u32, depth: int) -> cstring {
	PROCEDURE :: "const_pool_resolve_index"
	UNRESOLVED :: "java bin: can't resolve constant pool index %u\n"
	constant := java_constant_at(class, index)
	if constant == nil || index == 0 {
		return nil
	}
	if depth >= MAX_DEPTH {
		java_log_index("java bin: too many references to resolve constant pool index %d\n", index, PROCEDURE)
		return nil
	}
	_, first, second := java_constant_references(constant)
	#partial switch constant.tag {
	case .Utf8, .Unicode, .Integer, .Float, .Long, .Double:
		return java_constant_text(constant)
	case .Class:
		name := resolve_index(class, u32(first), depth + 1)
		if name == nil {
			java_log_index(UNRESOLVED, index, PROCEDURE)
			return nil
		}
		if util.rz_str_startswith(name, "[L") {
			return name
		}
		defer util.free(rawptr(name))
		return util.rz_str_newf("L%s;", name)
	case .String:
		text := resolve_index(class, u32(first), depth + 1)
		defer util.free(rawptr(text))
		return util.rz_str_newf("\"%s\"", text)
	case .Field_Ref, .Method_Ref, .Interface_Method, .Name_And_Type, .Dynamic, .Invoke_Dynamic:
		// The first index can be missing.
		left := resolve_index(class, u32(first), depth + 1) if first != 0 else nil
		right := resolve_index(class, u32(second), depth + 1)
		if first == 0 && right != nil {
			return right
		}
		defer util.free(rawptr(left))
		defer util.free(rawptr(right))
		if left == nil || right == nil {
			java_log_index(UNRESOLVED, index, PROCEDURE)
			return nil
		}
		is_method := ([^]u8)(right)[0] == '('
		return util.rz_str_newf("%s%s" if is_method else "%s.%s", left, right)
	}
	return nil
}

// Returns the description of a constant with the values of all constants to which
// it refers for the caller to free, or nil.
@(export)
rz_bin_java_class_const_pool_resolve_index :: proc "c" (class: ^Java_Class, index: i32) -> cstring {
	if !util.precondition(class != nil && index >= 0) {
		return nil
	}
	return resolve_index(class, u32(index), 0)
}
