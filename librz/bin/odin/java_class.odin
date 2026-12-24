// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The parser of a class file and the properties of the class.
// See https://docs.oracle.com/javase/specs/jvms/se15/html/jvms-4.html#jvms-4.1

@(private = "file")
Reader :: struct {
	buffer: ^util.Buffer,
	size:   i64,
	// Address of the start of the buffer in the file.
	base:   u64,
}

@(private = "file")
position :: #force_inline proc "contextless" (reader: ^Reader) -> u64 {
	return util.rz_buf_tell(reader.buffer) + reader.base
}

@(private = "file")
is_at_end :: #force_inline proc "contextless" (reader: ^Reader) -> bool {
	return i64(util.rz_buf_tell(reader.buffer)) >= reader.size
}

// Read the number of elements of a table, which has none if they can't fit into
// the rest of the buffer, and return the position of the first one.
@(private = "file")
read_count :: proc "contextless" (reader: ^Reader, count: ^u16, minimum_size: u64) -> (offset: u64, ok: bool) {
	java_read_values(reader.buffer, ([^]u16)(count)[:1]) or_return
	rest := reader.size - i64(util.rz_buf_tell(reader.buffer))
	if u64(count^) * minimum_size > u64(rest) {
		count^ = 0
	}
	return position(reader), true
}

@(private = "file")
load_constants :: proc "contextless" (reader: ^Reader, class: ^Java_Class) -> bool {
	class.constant_pool = new_zeroed_array(^Java_Constant, u64(class.constant_pool_count))
	if class.constant_pool == nil {
		return false
	}
	pool := class.constant_pool[:class.constant_pool_count]
	for i := 1; i < len(pool); i += 1 {
		offset := position(reader)
		pool[i] = java_constant_new(reader.buffer, offset)
		if pool[i] == nil {
			util.rz_log(
				"java_class_parse",
				#file,
				#line,
				.Error,
				nil,
				"java bin: could not parse the constant pool value at offset %lx\n",
				offset,
			)
			break
		}
		if java_constant_is_wide(pool[i]) {
			i += 1
			if i < len(pool) {
				pool[i] = java_constant_null_new(offset)
			}
		}
	}
	return true
}

@(private = "file")
load_interfaces :: proc "contextless" (reader: ^Reader, class: ^Java_Class) -> bool {
	class.interfaces = new_zeroed_array(^Java_Interface, u64(class.interfaces_count))
	if class.interfaces == nil {
		return false
	}
	for &entry in class.interfaces[:class.interfaces_count] {
		offset := position(reader)
		index: [1]u16
		if java_read_values(reader.buffer, index[:]) {
			entry = new_zeroed(Java_Interface)
			if entry != nil {
				entry^ = {offset, index[0]}
			}
		}
	}
	return true
}

// Read a field or a method. Returns nil if it is malformed.
@(private = "file")
member_new :: proc "contextless" (reader: ^Reader, class: ^Java_Class, is_oak: bool) -> ^Java_Member {
	buffer := reader.buffer
	offset := position(reader)
	values: [4]u16
	if !java_read_values(buffer, values[:]) {
		return nil
	}
	member := Java_Member{offset, values[0], values[1], values[2], values[3], nil}
	if member.attributes_count > 0 {
		// Each attribute has at least 6 bytes.
		if u64(member.attributes_count) * 6 + util.rz_buf_tell(buffer) >= util.rz_buf_size(buffer) {
			return nil
		}
		pool := class.constant_pool[:class.constant_pool_count]
		member.attributes = java_read_attributes(buffer, pool, reader.base, member.attributes_count, is_oak)
		if member.attributes == nil {
			util.warn_if_reached()
			return nil
		}
	}
	result := new_zeroed(Java_Member)
	if result == nil {
		java_free_attributes(member.attributes, member.attributes_count)
		return nil
	}
	result^ = member
	return result
}

@(private = "file")
load_fields :: proc "contextless" (reader: ^Reader, class: ^Java_Class) -> bool {
	class.fields = new_zeroed_array(^Java_Member, u64(class.fields_count))
	if class.fields == nil {
		return false
	}
	for &field in class.fields[:class.fields_count] {
		field = member_new(reader, class, false)
	}
	return true
}

// In contrast to fields, all methods must be valid.
@(private = "file")
load_methods :: proc "contextless" (reader: ^Reader, class: ^Java_Class, is_oak: bool) -> bool {
	class.methods = new_zeroed_array(^Java_Member, u64(class.methods_count))
	if class.methods == nil {
		return false
	}
	for &method in class.methods[:class.methods_count] {
		if is_at_end(reader) {
			return false
		}
		method = member_new(reader, class, is_oak)
		if method == nil {
			return false
		}
	}
	return true
}

// A table before another one must not end at the end of the file.
@(private = "file")
has_rest :: proc "contextless" (reader: ^Reader) -> bool {
	if is_at_end(reader) {
		util.warn_if_reached()
		return false
	}
	return true
}

@(private = "file")
load :: proc "contextless" (reader: ^Reader, class: ^Java_Class) -> bool {
	if reader.size < 1 {
		log_error("java bin: invalid buffer size (size < 1)\n", "java_class_parse")
		return false
	}
	buffer := reader.buffer
	magic: [1]u32
	java_read_values(buffer, magic[:]) or_return
	class.magic = magic[0]
	version: [2]u16
	java_read_values(buffer, version[:]) or_return
	class.minor_version, class.major_version = version[0], version[1]

	class.constant_pool_offset = read_count(reader, &class.constant_pool_count, 3) or_return
	if class.constant_pool_count > 0 {
		load_constants(reader, class) or_return
		has_rest(reader) or_return
	}
	values: [3]u16
	java_read_values(buffer, values[:]) or_return
	class.access_flags, class.this_class, class.super_class = values[0], values[1], values[2]

	class.interfaces_offset = read_count(reader, &class.interfaces_count, 2) or_return
	if class.interfaces_count > 0 {
		load_interfaces(reader, class) or_return
		has_rest(reader) or_return
	}
	class.fields_offset = read_count(reader, &class.fields_count, 8) or_return
	if class.fields_count > 0 {
		load_fields(reader, class) or_return
		has_rest(reader) or_return
	}
	class.methods_offset = read_count(reader, &class.methods_count, 8) or_return
	if class.methods_count > 0 {
		load_methods(reader, class, is_oak(class)) or_return
	}
	class.attributes_offset = read_count(reader, &class.attributes_count, 6) or_return
	if class.attributes_count > 0 {
		pool := class.constant_pool[:class.constant_pool_count]
		class.attributes = java_read_attributes(buffer, pool, reader.base, class.attributes_count, false)
		if class.attributes == nil {
			return false
		}
	}
	class.class_end_offset = position(reader)
	return true
}

// Before version 1.0.2 the language was called oak. Its code attributes have a
// different structure.
@(private = "file")
is_oak :: proc "contextless" (class: ^Java_Class) -> bool {
	return class.major_version < 45 || class.major_version == 45 && class.minor_version < 3
}

@(private = "file")
fill_database :: proc "contextless" (database: ^util.Sdb, class: ^Java_Class, offset, size: u64) {
	util.sdb_num_set(database, "java_class.offset", offset)
	util.sdb_num_set(database, "java_class.size", size)
	util.sdb_num_set(database, "java_class.magic", u64(class.magic))
	util.sdb_num_set(database, "java_class.minor_version", u64(class.minor_version))
	util.sdb_num_set(database, "java_class.major_version", u64(class.major_version))
	util.sdb_set(database, "java_class.version", version_name(class))
	util.sdb_num_set(database, "java_class.constant_pool_count", u64(class.constant_pool_count))
	if class.constant_pool != nil {
		for constant, i in class.constant_pool[:class.constant_pool_count] {
			text := java_constant_text(constant) if constant != nil else nil
			if text == nil {
				continue
			}
			key: [64]u8
			util.snprintf(&key[0], len(key), "java_class.constant_pool_%d", c.int(i))
			util.sdb_set(database, cstring(&key[0]), text)
			util.free(rawptr(text))
		}
	}
	util.sdb_num_set(database, "java_class.fields_count", u64(class.fields_count))
	util.sdb_num_set(database, "java_class.methods_count", u64(class.methods_count))
	util.sdb_num_set(database, "java_class.attributes_count", u64(class.attributes_count))
}

@(private = "file")
free_members :: proc "contextless" (members: [^]^Java_Member, count: u16) {
	if members == nil {
		return
	}
	for member in members[:count] {
		if member != nil {
			java_free_attributes(member.attributes, member.attributes_count)
			util.free(member)
		}
	}
	util.free(members)
}

@(export)
rz_bin_java_class_free :: proc "c" (class: ^Java_Class) {
	if class == nil {
		return
	}
	if class.constant_pool != nil {
		for constant in class.constant_pool[:class.constant_pool_count] {
			java_constant_free(constant)
		}
		util.free(class.constant_pool)
	}
	if class.interfaces != nil {
		for entry in class.interfaces[:class.interfaces_count] {
			util.free(entry)
		}
		util.free(class.interfaces)
	}
	free_members(class.fields, class.fields_count)
	free_members(class.methods, class.methods_count)
	java_free_attributes(class.attributes, class.attributes_count)
	util.free(class)
}

// Parse the class at the cursor of a buffer and describe it in a database. All
// offsets of the result are relative to offset. Returns nil if it is malformed.
@(export)
rz_bin_java_class_new :: proc "c" (buffer: ^util.Buffer, offset: u64, database: ^util.Sdb) -> ^Java_Class {
	class := new_zeroed(Java_Class)
	if !util.precondition(class != nil) {
		return nil
	}
	reader := Reader{buffer, i64(util.rz_buf_size(buffer)), offset}
	if !load(&reader, class) {
		rz_bin_java_class_free(class)
		return nil
	}
	fill_database(database, class, offset, util.rz_buf_tell(buffer))
	return class
}

@(private = "file")
version_name :: proc "contextless" (class: ^Java_Class) -> cstring {
	@(static, rodata)
	names := [?]cstring {
		"Java SE 1.2",
		"Java SE 1.3",
		"Java SE 1.4",
		"Java SE 1.5",
		"Java SE 1.6",
		"Java SE 1.7",
		"Java SE 1.8",
		"Java SE 1.9",
		"Java SE 10",
		"Java SE 11",
		"Java SE 12",
		"Java SE 13",
		"Java SE 14",
		"Java SE 15",
		"Java SE 16",
	}
	FIRST :: 46
	if is_oak(class) {
		return "Java SE 1.0.2"
	}
	if class.major_version < FIRST {
		return "Java SE 1.1"
	}
	index := int(class.major_version) - FIRST
	return names[index] if index < len(names) else "unknown"
}

// Returns the version of the language for the caller to free, or nil.
@(export)
rz_bin_java_class_version :: proc "c" (class: ^Java_Class) -> cstring {
	return util.rz_str_dup(version_name(class)) if class != nil else nil
}

// Returns the BIN_DBG_* flags.
@(export)
rz_bin_java_class_debug_info :: proc "c" (class: ^Java_Class) -> u64 {
	if class == nil {
		return 0
	}
	if class.methods == nil {
		return BIN_DBG_SYMS
	}
	for method in class.methods[:class.methods_count] {
		if method == nil {
			continue
		}
		for attribute in method.attributes[:method.attributes_count] {
			if attribute == nil || attribute.type != .Code {
				continue
			}
			code := (^Java_Code)(attribute.info)
			for entry in code.attributes[:code.attributes_count] {
				if entry != nil && entry.type == .Line_Number_Table {
					return BIN_DBG_LINENUMS | BIN_DBG_SYMS
				}
			}
		}
	}
	return BIN_DBG_SYMS
}

// Returns the borrowed name of the language by the libraries which are used.
@(export)
rz_bin_java_class_language :: proc "c" (class: ^Java_Class) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	if class.constant_pool == nil {
		return "java"
	}
	for constant in class.constant_pool[:class.constant_pool_count] {
		if constant == nil || !java_constant_is_string(constant) {
			continue
		}
		text := java_constant_text(constant)
		if text == nil {
			continue
		}
		defer util.free(rawptr(text))
		if util.rz_str_startswith(text, "kotlin/jvm") {
			return "kotlin"
		}
		if util.rz_str_startswith(text, "org/codehaus/groovy/runtime") {
			return "groovy"
		}
	}
	return "java"
}

// Returns the name of the class as a type for the caller to free, or
// "unknown_class".
@(export)
rz_bin_java_class_name :: proc "c" (class: ^Java_Class) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	index, ok := java_reference_at(class, class.this_class)
	if !ok {
		java_log_index("java bin: unknown class name at constant pool index %u\n", u32(class.this_class), "rz_bin_java_class_name")
		return util.rz_str_dup("unknown_class")
	}
	name := java_text_at(class, index)
	defer util.free(rawptr(name))
	return util.rz_str_newf("L%s;", name)
}

// Returns the name of the superclass as a type for the caller to free, nil if it
// has none, or "unknown_super".
@(export)
rz_bin_java_class_super :: proc "c" (class: ^Java_Class) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	index, ok := java_reference_at(class, class.super_class)
	if !ok {
		java_log_index("java bin: unknown super name at constant pool index %u\n", u32(class.this_class), "rz_bin_java_class_super")
		return util.rz_str_dup("unknown_super")
	}
	name := java_text_at(class, index)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	return util.rz_str_newf("L%s;", name)
}

@(export)
rz_bin_java_class_access_flags :: proc "c" (class: ^Java_Class) -> u32 {
	return u32(class.access_flags) if util.precondition(class != nil) else max(u32)
}

// The names of the access flags by the number of their bit.
@(rodata, private = "file")
class_flag_names := [16]cstring {
	"public",
	"private",
	"protected",
	"static",
	"final",
	"super",
	"bridge",
	"varargs",
	"native",
	"interface",
	"abstract",
	"strict",
	"synthetic",
	"annotation",
	"enum",
	"module",
}

// Returns the names of the flags for the caller to free, or nil if there is none.
// A nil name is ignored.
java_flag_names :: proc "contextless" (flags: u16, names: ^[16]cstring) -> cstring {
	// All names together have less than 256 characters.
	text: [256]u8
	length := 0
	for i in 0 ..< len(names) {
		if flags & (1 << uint(i)) == 0 || names[i] == nil {
			continue
		}
		if length > 0 {
			text[length] = ' '
			length += 1
		}
		length += copy(text[length:], string(names[i]))
	}
	return util.rz_str_ndup(&text[0], length) if length > 0 else nil
}

// Returns the names of the flags in mask for the caller to free, or nil if there
// is none.
@(export)
rz_bin_java_class_access_flags_readable :: proc "c" (class: ^Java_Class, mask: u16) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	return java_flag_names(class.access_flags & mask, &class_flag_names)
}
